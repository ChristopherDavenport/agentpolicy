package agentpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// Outcome is a reviewer's answer to a deferred call. The zero value is
// Refused, so a [Review] left unset refuses the call.
type Outcome int

const (
	// Refused answers the call with a refusal the model reads.
	Refused Outcome = iota
	// Approved runs the call, with Review.Args in place of the model's
	// arguments when set.
	Approved
	// TimedOut means the reviewer gave no answer in time. The call does
	// not run, and the record says why, distinct from a refusal.
	TimedOut
	// LeftToPerson means the reviewer does not settle the call: a person
	// does, as if it had not been asked. Under [WithReviewer] the
	// policy's ask stands; [Engine.Answers] returns no answer for the
	// call, and [ErrUnanswered]. It is no refusal, and is not counted
	// toward the [DenialBound].
	LeftToPerson
)

// String returns "refused", "approved", "timed_out" or
// "left_to_person".
func (o Outcome) String() string {
	switch o {
	case Approved:
		return "approved"
	case TimedOut:
		return "timed_out"
	case LeftToPerson:
		return "left_to_person"
	}
	return "refused"
}

// Review is a reviewer's answer.
type Review struct {
	Outcome Outcome
	// Reason is shown to the model on a refusal and recorded on every
	// outcome.
	Reason string
	// Args, for an approval, replaces the arguments the tool receives.
	// nil keeps the call's own.
	Args json.RawMessage
	// Note is what the reviewer tells the model with the result, on an
	// approval or a refusal: the loop appends it after the outputs in
	// the reviewer's voice, a developer message for an answer by
	// [ByAgent] or [ByPolicy] and a user message for one by [ByHuman],
	// as agentturn says every answer's note, so the model reads the
	// result and the note together.
	Note string
	// By names who answered, for the record: [ByAgent] for a model,
	// which is what the classify package's reviewer sets, [ByHuman]
	// for a person a reviewer asked on the front's behalf. Empty is
	// read as ByAgent, since a Reviewer answers where a human would.
	// [Engine.Answers] puts it on the verdict and on the answer, as
	// agentturn.Answer.By, which the session recorder writes as the
	// decision's decider; the engine's own fail-closed answers, a
	// timeout and a review that failed, are [ByPolicy].
	By string
	// JudgedBy says where the judgement can be read, for the record: the
	// ID of the judge's own session, say. The engine reads nothing into
	// it and puts it on [Verdict.JudgedBy] whatever the outcome.
	JudgedBy string
}

// Reviewer answers a deferred call without a human: Codex's
// auto-review, a rule of the product's, a front that asks a person, or
// a test double. It is asked about the policy's own asks, never about one
// that is the person's own. It receives the call as the hook saw it and the
// verdict that deferred it, and says who answered through Review.By. A
// model-backed one lives in the classify package; the engine never
// calls a model itself. One reviewer serves both ways to use it:
// [WithReviewer], while the run goes on, and [Engine.Answers], on a
// run that ended waiting.
type Reviewer interface {
	Review(ctx context.Context, info agentturn.ToolCallInfo, v Verdict) (Review, error)
}

// ReviewerFunc adapts a function to [Reviewer].
type ReviewerFunc func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error)

// Review calls f.
func (f ReviewerFunc) Review(ctx context.Context, info agentturn.ToolCallInfo, v Verdict) (Review, error) {
	return f(ctx, info, v)
}

// DenialBound is when a reviewer stops being the one to answer: after
// Consecutive refusals in a row, or Total refusals within the last
// Window reviews. A zero field means no bound on that axis. The count is
// a conversation's, the grant scope its calls are decided under
// ([ContextWithGrantScope]), so one agent's refusals never send another
// agent's calls to the person; a host that sets no scope has one count.
//
// [Engine.Answers] counts every answer that is not an approval as a
// refusal, a timeout and a failed review included. A [WithReviewer]
// reviewer's timeout or failure leaves the call to the person, refuses
// nothing and is not counted.
type DenialBound struct {
	Consecutive int
	Total       int
	Window      int
}

// DefaultDenialBound is Codex's: three consecutive refusals, or ten
// within the last fifty reviews.
var DefaultDenialBound = DenialBound{Consecutive: 3, Total: 10, Window: 50}

// WithDenialBound replaces [DefaultDenialBound].
func WithDenialBound(b DenialBound) Option {
	return func(e *Engine) { e.bound = b }
}

// WithNeverStarted tells [Engine.Answers] which cut-off calls the
// session's record says never started: no dispatch and no output, in
// a file that records dispatches, agentsession's CallNeverStarted. The
// loop reports such a call from a seeded transcript as unknown, and
// without this Answers tells the model it may have run. fn is called
// with the run and the call and reports true only for a call the
// record shows never started. Such a call is refused as one that did
// not run, not approved for the loop to decide as a call pending as
// agentturn.PendingUndispatched is: the loop lists it as unknown and
// would hold an approval of it to the replay rule, and refuse it.
func WithNeverStarted(fn func(ctx context.Context, runID, callID string) bool) Option {
	return func(e *Engine) { e.neverStarted = fn }
}

// ErrDenialBound is returned by [Engine.Answers], with the answers,
// when the [DenialBound] was reached.
var ErrDenialBound = errors.New("agentpolicy: reviewer denial bound reached")

// reviewLog is the state behind the denial bound.
type reviewLog struct {
	// refused records the last Window reviews, true for a refusal.
	refused     []bool
	consecutive int
}

// What the model reads when a reviewer does not approve, and for a
// call no reviewer sees. A timeout and a failure say the call did not
// run; for a call that may have run, [notRun] gives way to cutOffText.
const (
	reviewerTimedOutText = "The reviewer did not answer in time"
	reviewerFailedText   = "The reviewer could not evaluate the call"
	didNotRunText        = "; the call did not run."
	cutOffText           = "The call was cut off before it finished and may have run; it was not run again."
	neverStartedText     = "The call was cut off before it started; it did not run."
	rejectedText         = "The call was refused before it ran; it did not run."
	rejectedWhyText      = "The call was refused before it ran; it did not run: "
	noWorkaroundText     = "Do not pursue the same outcome through a workaround, indirect execution or policy circumvention."
)

// Reasons of the answers the engine makes on its own for a cut-off
// call, which the session recorder writes on the decision.
const (
	decidedOnResumeReason = "not started: decided on resume"
	neverStartedReason    = "not run: the call never started"
	rejectedReason        = "not run: the call was refused before it ran"
	// ranElsewhereReason stands in for the record's word on where a
	// call ran when PendingCall.RanWhere gives none.
	ranElsewhereReason = "ran elsewhere"
)

// notRun is what the model reads when a reviewer's timeout or failure
// leaves a call unrun: text and that the call did not run, or, for a
// call that may have run, that it was cut off and was not run again.
func notRun(text string, mayHaveRun bool) string {
	if mayHaveRun {
		return cutOffText + " " + text + "."
	}
	return text + didNotRunText
}

// refusalText is what the model reads for a refusal: denied by policy
// when the reviewer says a rule answered, by reviewer otherwise.
func refusalText(reason, by string) string {
	who := "reviewer"
	if by == ByPolicy {
		who = "policy"
	}
	reason = cleanReason(reason)
	if reason == "" {
		return "Denied by " + who + ". " + noWorkaroundText
	}
	return "Denied by " + who + ": " + reason + ". " + noWorkaroundText
}

// cleanReason trims a reason's space and its closing period, so a
// sentence can end with it.
func cleanReason(reason string) string {
	return strings.TrimSuffix(strings.TrimSpace(reason), ".")
}

// Answers reviews the calls end left pending and returns one Answer
// per call for agentturn's Resume, in the order of end.Pending. An
// approval runs the call inside the loop, with the reviewer's
// arguments when it gave any, and carries the reviewer's note. A
// refusal, a timeout and a review that failed each answer the call
// with a refusal the model reads, and a refusal tells the model not to
// pursue the same outcome by another route; only a cancelled ctx
// returns an error instead of answers. Every answer is a Verdict
// through the observer: Allow for an approval, Block otherwise, with
// the reason and with Verdict.By naming who answered, the reviewer
// through Review.By or the policy for the answers the engine makes on
// its own. The answer names the same decider through
// agentturn.Answer.By, and a refusal, a timeout and a failed review
// carry the verdict's reason through agentturn.Answer.Reason, so the
// session's decision entry says who answered, and why, without the
// verdict beside it.
//
// The reviewer is asked about the policy's own asks alone, as a
// [WithReviewer] reviewer is: a call an ask rule of a source ranked above
// 0, a [WithHooks] hook or a constraint asks about is the person's, r
// itself being one that asks a person included. It sees each call as the
// hook saw it, with the verdict that deferred it; one the engine no longer
// keeps, after a restart say, with the reason and subject its decision
// carries.
// A call the engine held for an ask is not reviewed: the policy
// allowed it, and [Engine.Release] answers it from the asked calls'
// answers. A call an abort cut off or one found unanswered in a seeded
// transcript, whose tool may have run, is not reviewed either, and
// does not count toward the bound, unless the policy asks about
// running it again. When its tool says a second run is
// safe, agenttool.ReplaySafe, or safe under its first run's key,
// agenttool.ReplayKeyed, and the pending call carries that key, it is
// decided under the policy of the moment, as [Engine.Decide] decides
// it with its tool's confinement and the [WithHooks] fold but no hold:
// allowed, it is approved and runs again, with that key and any
// arguments a hook rewrote; asked about by the policy, it goes to the
// reviewer with that verdict, and counts toward the bound as any review does; and
// denied, it is refused with text that says it may have run and names
// the rule. A call a seeded transcript left may never have been
// decided, since it may have been waiting on the user when the product
// stopped, so a replay is never approved on the tool's word alone. The
// tool is the pending call's, or the one [WithTools] names for a call
// from a seeded transcript. A call the record shows ran to completion
// elsewhere, one the loop's PendingCall carries the output of as
// agentturn.PendingCall.Ran, is answered with that output before the
// replay rule, by policy, with PendingCall.RanWhere, the record's word
// on where it ran, as the reason. When the call was never handed to its tool, pending
// as agentturn.PendingUndispatched, nothing has decided it, and
// agentturn's Resume puts an approval of it to BeforeToolCall as a
// run would: it is approved, by policy, with the reason "not started:
// decided on resume", for the policy to decide there, and that answer
// is no verdict, since the decision on resume is. A call the record
// says never started, through [WithNeverStarted], but that the loop
// lists under another reason is refused with text that says it did
// not run, since Resume would hold an approval of it to the replay
// rule and refuse it. A call pending as agentturn.PendingRejected was
// refused before it ran and is owed that refusal: it is answered, by
// policy, with text that says it was refused and did not run, and the
// reason the record gives for the refusal,
// agentturn.PendingCall.Refused, when it gives one.
// Otherwise it is answered with a refusal that says it may have run,
// so the model decides whether to ask for it again, as is a call
// pending as agentturn.PendingAnswered, which is owed its output and
// cannot run again. A deferred call held after its dispatch is
// reviewed when it may run again, and refused as one that may have
// run when it may not.
//
// A reviewer's non-approval of a call that may have run, one the
// policy asked about running again, tells the model so: the text that
// says it was cut off and was not run again comes first, and a
// timeout and a failed review do not say the call did not run. An
// approval of such a call whose arguments differ from those of the
// dispatch it repeats is refused the same way, with the reason "not run again:
// the reviewer rewrote the arguments, and replay is X for the
// rewrite", unless its tool says the rewrite is agenttool.ReplaySafe,
// since Resume runs a keyed call again only with the arguments of the
// dispatch it repeats. That refusal is the engine's, not the
// reviewer's, and does not count toward the bound.
//
// When the [DenialBound] is reached, every refusal among the answers
// is built with agentturn.Refuse, so Resume appends the outputs and
// ends the run with StopRefused instead of calling the model, the
// held calls are refused with it, and the answers are returned with
// [ErrDenialBound] so the front can say why. The bound counts the
// reviews of the calls [Engine.Resumed] settled, across runs until
// [Engine.ResetReviews], and those of this end on top. They are counted
// under the grant scope the run's calls were decided under, or ctx's
// when the engine no longer keeps the run.
//
// A call that is the person's gets no answer: their own ask, one r leaves
// to them ([LeftToPerson]) and one a [WithReviewer] reviewer left to them in
// the run, for whatever cause, the bound included. Then no held call is
// released either: the answers so far are returned with [ErrUnanswered],
// naming the call, and the front asks the person and passes theirs with
// these to [Engine.Release].
//
// Whose a call is, the engine keeps with it. For one it no longer keeps it
// decides the call again, hooks and all, under the rules and the grant
// scope of the moment: when the policy's own ask comes out, for the reason
// the call's decision gives and with the arguments it gave, r is asked.
// Anything else is the person's, since it is not known who asked: a call
// with no decision, one with no tool when [WithTools] names none, and one
// the rules now decide otherwise. The reason names no source, so an ask rule
// or a constraint of the person's that is gone since is not told from an ask
// of the policy's own that now gives the same reason.
//
// Answers completes with [Engine.Release], so a pending call it could
// not answer is [ErrUnanswered], returned with the answers and joined
// with [ErrDenialBound] when both hold.
//
// The release decides again as Release does: a call r approves that the
// rules in force now deny is refused, by the policy, and r's approval of it
// is neither reported nor counted. A cut-off call the policy allowed to run
// again, before the rules changed while r judged another, is refused when
// they now deny it or ask about it.
//
// Like Release, Answers changes nothing the run's resume decides: it
// keeps each verdict it reached for a call, the reviewer's included,
// until [Engine.Resumed] reports it, once the resumed run has taken the
// call, or [Engine.Forget] drops the run. A second Answers for the same
// end, after a Resume that did not start, gives the answers the first
// gave without asking the reviewer again, whatever reviewer it is
// given, so nothing is reviewed, reported or counted twice; a kept
// answer decided under rules that have changed since is decided again.
// To ask another reviewer about the same end, escalating from a model
// to a person say, call [Engine.ForgetAnswers] first. A verdict is
// reported only when the call is resumed with the answer Answers gave
// it; a front that resumes it with an answer of its own reports its own
// decision, and the kept verdict is dropped uncounted.
func (e *Engine) Answers(ctx context.Context, r Reviewer, end *agentturn.RunEnd) ([]agentturn.Answer, error) {
	if end == nil || len(end.Pending) == 0 {
		return nil, nil
	}
	if r == nil {
		return nil, errors.New("agentpolicy: no reviewer")
	}
	ctx = inRun(ctx, end.RunID)
	// settled names the approvals the engine gave a call it decided here,
	// under the rules of gen, which the release does not decide again
	// unless they changed while a reviewer judged another call.
	settled := make(map[string]uint64)
	answers := make([]agentturn.Answer, 0, len(end.Pending))
	var (
		outcomes []bool
		left     []string
	)
	gen, conv := e.active(ctx).gen, e.conversation(ctx, end.RunID)
	for _, p := range end.Pending {
		call := p.Call
		if call == nil {
			continue
		}
		if p.Reason == agentturn.PendingUndispatched {
			// Nothing decided the call, and Resume puts an approval of
			// it to BeforeToolCall as a run would, so the policy decides
			// it there. That decision is the verdict; one here would say
			// allow for a call the policy may then block.
			answers = append(answers, agentturn.Approve(call.CallID).WithBy(ByPolicy).WithReason(decidedOnResumeReason))
			continue
		}
		if kept, ok := e.keptAnswer(end.RunID, call.CallID, gen); ok {
			// Answered for a resume that did not take it: the same answer,
			// without asking again.
			if kept.left {
				left = append(left, call.CallID+" ("+call.Name+")")
				continue
			}
			answers = append(answers, kept.answer)
			if kept.reviewed {
				outcomes = append(outcomes, kept.verdict.Action == agentturn.Allow)
			} else {
				settled[call.CallID] = gen
			}
			continue
		}
		if ans, v, ok := e.ranElsewhere(end.RunID, p); ok {
			answers = append(answers, ans)
			e.keepAnswer(end.RunID, answeredCall{answer: ans, verdict: v, gen: gen})
			continue
		}
		var (
			info agentturn.ToolCallInfo
			v    Verdict
			args json.RawMessage
			open bool
		)
		cut := e.unreviewed(ctx, p)
		if cut {
			ans, cv, ask := e.cutOff(ctx, end.RunID, p)
			if ask == nil {
				answers = append(answers, ans)
				settled[call.CallID] = gen
				e.keepAnswer(end.RunID, answeredCall{answer: ans, verdict: cv, gen: gen})
				continue
			}
			info, v, args, open = ask.info, cv, ask.args, ask.open
		} else {
			d, known := e.recall(end.RunID, p)
			if d.verdict.Held {
				continue
			}
			info, v, args = d.info, d.verdict, d.args
			open = d.open || !known && e.openAgain(ctx, end.RunID, p)
		}
		rev, err := Review{Outcome: LeftToPerson}, error(nil)
		if open {
			rev, err = r.Review(ctx, info, v)
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		if err == nil && rev.Outcome == LeftToPerson {
			left = append(left, call.CallID+" ("+call.Name+")")
			e.keepAnswer(end.RunID, answeredCall{answer: agentturn.Answer{CallID: call.CallID}, left: true, gen: gen})
			continue
		}
		if err == nil && rev.Outcome == Approved && rev.Args == nil {
			rev.Args = args
		}
		if err == nil && rev.Outcome == Approved && p.MayHaveRun() {
			// The reviewer approved a call that may have run with
			// arguments of its own. Resume runs a keyed call again only
			// with the arguments of the dispatch it repeats, so the
			// rewrite runs only when its tool says it is safe to; the
			// refusal is the engine's and does not count toward the
			// bound.
			if ans, verdict, ok := e.rewriteRefused(ctx, p, info, rev.Args); ok {
				ans, verdict = withOpenQuestion(p, ans, verdict)
				answers = append(answers, ans)
				e.keepAnswer(end.RunID, answeredCall{answer: ans, verdict: verdict, gen: gen})
				continue
			}
		}
		ans, verdict := answer(call, info, rev, err, p.MayHaveRun())
		if cut {
			ans, verdict = withOpenQuestion(p, ans, verdict)
		}
		answers = append(answers, ans)
		e.keepAnswer(end.RunID, answeredCall{answer: ans, verdict: verdict, reviewed: true, gen: gen})
		outcomes = append(outcomes, verdict.Action == agentturn.Allow)
	}
	bounded := e.wouldBound(conv, outcomes)
	if bounded {
		for i := range answers {
			if answers[i].Output != nil {
				answers[i].Terminate = true
			}
		}
	}
	stop := ""
	if bounded {
		// The bound stopped the turn, not any one call's answer.
		stop = boundStoppedReason
	}
	var err error
	if len(left) > 0 {
		// The held calls wait for the person's answer too.
		err = fmt.Errorf("%w: %s", ErrUnanswered, strings.Join(left, ", "))
	} else {
		if answers, err = e.release(ctx, end, stop, settled, answers...); answers == nil {
			// The context ended while a call was read again.
			return nil, err
		}
	}
	switch {
	case bounded && err != nil:
		return answers, errors.Join(ErrDenialBound, err)
	case bounded:
		return answers, ErrDenialBound
	}
	return answers, err
}

// unreviewed reports whether a pending call is answered by cutOff
// rather than by the reviewer: one already answered or refused, and
// one that may have run, unless it was held after its dispatch and may
// run again, which is the reviewer's to approve. A call pending as
// undispatched is approved for the loop to decide before this is
// asked.
func (e *Engine) unreviewed(ctx context.Context, p agentturn.PendingCall) bool {
	switch {
	case p.Reason == agentturn.PendingAnswered, p.Reason == agentturn.PendingRejected:
		return true
	case p.Reason == agentturn.PendingDeferred && p.Dispatched:
		_, again := e.replay(ctx, p)
		return !again
	}
	return p.MayHaveRun()
}

// ranElsewhere answers a call that may have run, a deferred call held
// after its dispatch included, when the loop's PendingCall carries the
// output it has where it ran, agentturn.PendingCall.Ran, off the path
// the agent continues: on a branch a rebase left or in the session
// this one forks. It is owed that output and must not run again, nor
// be reviewed, so it is read before the replay rule and before the
// reviewer. The call is read by Ran being set, not by RanWhere's
// words, which are the answer's reason and may be anything; an empty
// RanWhere reads as "ran elsewhere". It reports false for a call that
// carries no output.
func (e *Engine) ranElsewhere(runID string, p agentturn.PendingCall) (agentturn.Answer, Verdict, bool) {
	if p.Ran == nil || !p.MayHaveRun() {
		return agentturn.Answer{}, Verdict{}, false
	}
	call := p.Call
	where := p.RanWhere
	if where == "" {
		where = ranElsewhereReason
	}
	v := Verdict{RunID: runID, CallID: call.CallID, Tool: call.Name, Action: agentturn.Allow, Reason: where, By: ByPolicy}
	ans := agentturn.Output(&openresponses.FunctionCallOutput{CallID: call.CallID, Status: p.Ran.Status, Output: p.Ran.Output})
	return ans.WithBy(ByPolicy).WithReason(where), v, true
}

// cutOff answers a call an abort cut off or a seeded transcript left
// unanswered, without a reviewer: refused as never run when the record
// says it never started, answered as refused when a decision refused
// it before it ran, and refused as one that may have run
// when its tool does not say a second run is safe, or keyed with the
// key of its first, or when it was already answered.
//
// A call that may run again is decided first under the policy of the
// moment, as [Engine.Decide] decides it without the hold, since a call
// a seeded transcript left may never have been decided at all: it runs
// again when the policy allows it, is refused as one that may have run
// when the policy denies it, and when the policy asks it is returned
// as a review, for the reviewer to answer with the verdict, or the person
// when the ask is not the policy's own. A hook that fails reads as asking,
// and as the person's to answer. Each answer carries the verdict's reason,
// which the session recorder writes on its decision. A call a person
// was being asked under when the run was cut,
// agentturn.PendingCall.Question, says so after its reason, as
// agentturn/session's ReplayAnswers does, so the record shows the call
// was waiting on a person: on the engine's refusal, on its approval to
// run the call again, and on the verdict a reviewer is shown.
func (e *Engine) cutOff(ctx context.Context, runID string, p agentturn.PendingCall) (agentturn.Answer, Verdict, *review) {
	ans, v, ask := e.cutOffCall(ctx, runID, p)
	if ask != nil {
		if q := p.Question; q != nil {
			v.Reason += "; " + q.Reason()
		}
		return ans, v, ask
	}
	ans, v = withOpenQuestion(p, ans, v)
	return ans, v, nil
}

// withOpenQuestion names the question open under a cut-off call after
// the reason of its answer and its verdict, when one was open.
func withOpenQuestion(p agentturn.PendingCall, ans agentturn.Answer, v Verdict) (agentturn.Answer, Verdict) {
	q := p.Question
	if q == nil {
		return ans, v
	}
	v.Reason += "; " + q.Reason()
	return ans.WithReason(v.Reason), v
}

// cutOffCall is cutOff before the open question is named.
func (e *Engine) cutOffCall(ctx context.Context, runID string, p agentturn.PendingCall) (agentturn.Answer, Verdict, *review) {
	call := p.Call
	v := Verdict{RunID: runID, CallID: call.CallID, Tool: call.Name, Action: agentturn.Block, By: ByPolicy}
	refuse := func(text string) (agentturn.Answer, Verdict, *review) {
		return agentturn.Output(openresponses.NewFunctionCallOutput(call.CallID, text)).WithBy(ByPolicy).WithReason(v.Reason), v, nil
	}
	if p.Reason != agentturn.PendingAnswered {
		if p.Reason != agentturn.PendingRejected && e.neverStarted != nil && e.neverStarted(ctx, runID, call.CallID) {
			v.Reason = neverStartedReason
			return refuse(neverStartedText)
		}
		if p.Reason == agentturn.PendingRejected {
			// The call is owed the refusal a decision made before it
			// ran, in that decision's words when the loop's PendingCall
			// carries them, and in fixed text when it does not.
			v.Reason = rejectedReason
			text := rejectedText
			if why := cleanReason(p.Refused); why != "" {
				v.Reason = rejectedReason + ": " + why
				text = rejectedWhyText + why + "."
			}
			return refuse(text)
		}
		if r, again := e.replay(ctx, p); again {
			tool := p.Tool
			if tool == nil {
				tool = e.sibling(ctx, call.Name)
			}
			// The policy decides the arguments the call would run with:
			// those of the dispatch it repeats, which a decision may
			// have rewritten, as Resume runs an approval with them.
			args := pendingArgs(p)
			info := agentturn.ToolCallInfo{RunID: runID, Call: call, Tool: tool, Args: args, Index: -1}
			out, _, open, err := e.evaluate(ctx, e.active(ctx), info, &v)
			if err != nil {
				v.Action, v.Rule, v.AllowedBy, v.Subject, v.By = agentturn.Defer, nil, nil, "", ByPolicy
				v.Reason = call.Name + " hook failed: " + err.Error()
			}
			if v.Action == agentturn.Block {
				text := cutOffText + " " + refusalText(v.Reason, ByPolicy)
				ans := agentturn.Output(openresponses.NewFunctionCallOutput(call.CallID, text)).WithBy(v.By).WithReason(v.Reason)
				return ans, v, nil
			}
			if out.Args != nil && !sameArgs(out.Args, args) {
				// A hook rewrote the arguments again. Resume runs a
				// keyed call again only with the arguments of the
				// dispatch it repeats, so the rewrite runs again only
				// when its tool says the rewrite is safe to.
				if rr := agenttool.ReplayOf(ctx, tool, out.Args); rr != agenttool.ReplaySafe {
					v.Action, v.Rule, v.AllowedBy, v.Hooked, v.Subject, v.By = agentturn.Block, nil, nil, false, "", ByPolicy
					v.Reason = "not run again: a hook rewrote the arguments, and replay is " + rr.String() + " for the rewrite"
					return refuse(cutOffText)
				}
			}
			if out.Args != nil {
				// The verdict is about the rewrite, so a reviewer is
				// shown it, as Decide shows a deferred call's.
				info.Args = out.Args
			}
			if v.Action == agentturn.Defer {
				return agentturn.Answer{}, v, &review{info: info, args: out.Args, open: open}
			}
			v.Reason = "run again: replay " + r.String() + "; " + v.Reason
			ans := agentturn.Approve(call.CallID)
			if out.Args != nil {
				ans = agentturn.ApproveWith(call.CallID, out.Args)
			}
			return ans.WithNote(out.Note).WithBy(v.By).WithReason(v.Reason), v, nil
		}
	}
	v.Reason = "not reviewed: " + string(p.Reason)
	return refuse(cutOffText)
}

// review is a cut-off call the policy asks about, for the reviewer:
// the call as the policy decided it, and the arguments a hook
// rewrote, which an approval runs with unless the reviewer gives
// others. open is whether the ask is the policy's own, a reviewer's to
// answer; a hook that failed might have asked, so its call is not.
type review struct {
	info agentturn.ToolCallInfo
	args json.RawMessage
	open bool
}

// rewriteRefused refuses a reviewer's approval of a call that may have
// run when revArgs, the arguments the approval carries, differ from
// those of the dispatch it repeats and the call's tool does not say running
// the rewrite is safe: Resume would refuse a keyed
// call run again with other arguments under its dispatch's key. It
// reports false when the approval stands.
func (e *Engine) rewriteRefused(ctx context.Context, p agentturn.PendingCall, info agentturn.ToolCallInfo, revArgs json.RawMessage) (agentturn.Answer, Verdict, bool) {
	call := p.Call
	// The approval stands with the arguments of the dispatch it
	// repeats, which Resume runs under the dispatch's key, so a
	// reviewer that puts a hook's rewrite back rewrote nothing; any
	// other arguments stand only when the tool says they are safe to
	// run, a hook's rewrite the engine already let through included.
	if revArgs == nil || sameArgs(revArgs, pendingArgs(p)) {
		return agentturn.Answer{}, Verdict{}, false
	}
	tool := p.Tool
	if tool == nil {
		tool = info.Tool
	}
	if tool == nil {
		tool = e.sibling(ctx, call.Name)
	}
	rr := agenttool.ReplayUnknown
	if tool != nil {
		rr = agenttool.ReplayOf(ctx, tool, revArgs)
	}
	if rr == agenttool.ReplaySafe {
		return agentturn.Answer{}, Verdict{}, false
	}
	v := Verdict{RunID: info.RunID, Turn: info.Turn, CallID: call.CallID, Tool: call.Name, Action: agentturn.Block, By: ByPolicy}
	v.Reason = "not run again: the reviewer rewrote the arguments, and replay is " + rr.String() + " for the rewrite"
	ans := agentturn.Output(openresponses.NewFunctionCallOutput(call.CallID, cutOffText)).WithBy(ByPolicy).WithReason(v.Reason)
	return ans, v, true
}

// replay returns what the call's tool says of running it again, the
// pending call's tool or the one WithTools names, and whether
// agentturn's Resume will run it: a safe replay, or a keyed one whose
// first key the loop carries.
func (e *Engine) replay(ctx context.Context, p agentturn.PendingCall) (agenttool.Replay, bool) {
	tool := p.Tool
	if tool == nil {
		tool = e.sibling(ctx, p.Call.Name)
	}
	if tool == nil {
		return agenttool.ReplayUnknown, false
	}
	r := agenttool.ReplayOf(ctx, tool, pendingArgs(p))
	return r, r == agenttool.ReplaySafe || r == agenttool.ReplayKeyed && p.IdempotencyKey != ""
}

// pendingArgs returns the arguments a pending call runs with when it
// is approved without arguments of its own: those of the dispatch it
// repeats, which a decision may have rewritten, else the model's.
func pendingArgs(p agentturn.PendingCall) json.RawMessage {
	if len(p.Args) == 0 {
		return callArgs(p.Call)
	}
	return p.Args
}

// sameArgs reports whether two argument objects are the same JSON
// value, whatever their spelling, as Resume compares them.
func sameArgs(a, b json.RawMessage) bool {
	x, errX := decodeNumbers(a)
	y, errY := decodeNumbers(b)
	if errX != nil || errY != nil {
		return bytes.Equal(a, b)
	}
	return reflect.DeepEqual(x, y)
}

// decodeNumbers decodes raw keeping numbers as written, so two integers
// past float64's precision are not taken for the same one.
func decodeNumbers(raw json.RawMessage) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// recall returns what the engine remembers of a deferred call of the
// run, or else what the pending call says of it, reporting false. A call
// the engine does not remember, one deferred before a restart, carries the loop's own record of a rewrite on
// PendingCall.Args, and its verdict is the one its decision carries,
// PendingCall.Decision, which agentturn/session reads back from the
// record: the rule's reason, the subject, and whether the call was
// only held beside an asked one.
func (e *Engine) recall(runID string, p agentturn.PendingCall) (deferredCall, bool) {
	call := p.Call
	e.mu.Lock()
	defer e.mu.Unlock()
	if d, ok := e.deferred[runID][call.CallID]; ok {
		return d, true
	}
	args := callArgs(call)
	if p.Args != nil {
		args = p.Args
	}
	v := Verdict{RunID: runID, CallID: call.CallID, Tool: call.Name, Action: agentturn.Defer, By: ByPolicy}
	if d := p.Decision; d != nil && d.Action == agentturn.Defer {
		v.Reason, v.Subject, v.Held = d.Reason, d.Subject, d.Held
		if d.By != "" {
			v.By = d.By
		}
	}
	d := deferredCall{info: agentturn.ToolCallInfo{RunID: runID, Call: call, Args: args}, verdict: v, args: p.Args}
	if v.Held {
		// The rule, the confinement and where it was judged were the
		// engine's and are not on the decision.
		d.allowed = strings.TrimPrefix(v.Reason, heldPrefix)
		if why, ok := strings.CutPrefix(v.Reason, deniedPrefix); ok {
			d.refused = &Verdict{RunID: runID, CallID: call.CallID, Tool: call.Name, Action: agentturn.Block, By: ByPolicy, Held: true, Reason: why}
		}
	}
	return d, false
}

// openAgain reports whether a deferred call the engine no longer keeps is
// a reviewer's to answer: the policy and the hooks of the moment, given the
// call as the model made it, ask as the decision that deferred it did, in
// the same words about the same arguments, and the ask is the policy's own.
// Whatever cannot be told is the person's: a call with no tool, which the
// hooks and a claim may read, or with no decision to compare.
func (e *Engine) openAgain(ctx context.Context, runID string, p agentturn.PendingCall) bool {
	tool := p.Tool
	if tool == nil {
		tool = e.sibling(ctx, p.Call.Name)
	}
	if tool == nil || p.Decision == nil {
		return false
	}
	var v Verdict
	info := agentturn.ToolCallInfo{RunID: runID, Call: p.Call, Tool: tool, Args: callArgs(p.Call), Index: -1}
	out, _, open, err := e.evaluate(ctx, e.active(ctx), info, &v)
	if out.Args != nil {
		info.Args = out.Args
	}
	return err == nil && open && v.Reason == p.Decision.Reason && sameArgs(info.Args, pendingArgs(p))
}

// answer turns one review into the answer the loop takes and the
// verdict the observer records. mayHaveRun says the call was cut off
// and may have run, so a refusal, a timeout and a failed review tell
// the model so rather than that the call did not run. Each of those
// carries the verdict's reason, for the session's decision entry.
func answer(call *openresponses.FunctionCall, info agentturn.ToolCallInfo, rev Review, err error, mayHaveRun bool) (agentturn.Answer, Verdict) {
	v := Verdict{RunID: info.RunID, Turn: info.Turn, CallID: call.CallID, Tool: call.Name, Action: agentturn.Block, By: by(rev), JudgedBy: rev.JudgedBy}
	refuse := func(text string) agentturn.Answer {
		return agentturn.Output(openresponses.NewFunctionCallOutput(call.CallID, text)).WithBy(v.By).WithReason(v.Reason)
	}
	switch {
	case err != nil:
		v.Reason = failedReason + err.Error()
		v.By = ByPolicy
		return refuse(notRun(reviewerFailedText, mayHaveRun)), v
	case rev.Outcome == Approved:
		v.Action = agentturn.Allow
		v.Reason = withReason(approvedReason, rev.Reason)
		if rev.Args != nil {
			return agentturn.ApproveWith(call.CallID, rev.Args).WithNote(rev.Note).WithBy(v.By), v
		}
		return agentturn.Approve(call.CallID).WithNote(rev.Note).WithBy(v.By), v
	case rev.Outcome == TimedOut:
		v.Reason = timedOutReason
		v.By = ByPolicy
		return refuse(notRun(reviewerTimedOutText, mayHaveRun)), v
	}
	v.Reason = withReason("denied by reviewer", rev.Reason)
	text := refusalText(rev.Reason, v.By)
	if mayHaveRun {
		text = cutOffText + " " + text
	}
	return refuse(text).WithNote(rev.Note), v
}

// by names who a review came from: the reviewer's own word, or the
// agent, since a Reviewer answers where a human would. The verdict and
// the answer both carry it.
func by(rev Review) string {
	if rev.By == "" {
		return ByAgent
	}
	return rev.By
}

func withReason(text, reason string) string {
	if reason == "" {
		return text
	}
	return text + ": " + reason
}

// conversation is whose count the reviews of a run are in: the grant
// scope its deferred calls were decided under, or ctx's for a run the
// engine keeps none of.
func (e *Engine) conversation(ctx context.Context, runID string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, d := range e.deferred[runID] {
		return d.scope
	}
	return GrantScopeFromContext(ctx)
}

// logOf returns the count of a conversation, making it when there is
// none. The caller holds e.mu.
func (e *Engine) logOf(conv string) *reviewLog {
	l := e.reviews[conv]
	if l == nil {
		l = &reviewLog{}
		e.reviews[conv] = l
	}
	return l
}

// wouldBound reports whether reviews with the given outcomes, true for
// an approval, would reach the bound on top of those counted so far for
// the conversation, counting nothing.
func (e *Engine) wouldBound(conv string, outcomes []bool) bool {
	var log reviewLog
	e.mu.Lock()
	if l := e.reviews[conv]; l != nil {
		log = reviewLog{refused: slices.Clone(l.refused), consecutive: l.consecutive}
	}
	b := e.bound
	e.mu.Unlock()
	reached := false
	for _, approved := range outcomes {
		reached = log.add(b, approved) || reached
	}
	return reached
}

// add counts one review in the log and reports whether the bound is
// reached.
func (l *reviewLog) add(b DenialBound, approved bool) bool {
	if approved {
		l.consecutive = 0
	} else {
		l.consecutive++
	}
	if b.Window > 0 {
		l.refused = append(l.refused, !approved)
		if len(l.refused) > b.Window {
			l.refused = l.refused[1:]
		}
	}
	return l.reached(b)
}

// reached reports whether the reviews counted reach the bound.
func (l *reviewLog) reached(b DenialBound) bool {
	if b.Consecutive > 0 && l.consecutive >= b.Consecutive {
		return true
	}
	if b.Total > 0 && b.Window > 0 {
		refused := 0
		for _, r := range l.refused {
			if r {
				refused++
			}
		}
		if refused >= b.Total {
			return true
		}
	}
	return false
}

// answeredCall is what [Engine.Answers] decided about one pending call:
// the answer, the verdict to report once a resumed run takes it, and
// whether a reviewer decided it, so it counts toward the bound then;
// left is set for a call the reviewer left to the person, which has
// neither.
type answeredCall struct {
	callID   string
	answer   agentturn.Answer
	verdict  Verdict
	reviewed bool
	left     bool
	// gen is the engine's count of rule changes when the call was
	// decided: a kept answer made under other rules is decided again.
	gen uint64
}

// keepAnswer keeps what Answers decided about a call of a run until
// [Engine.Resumed] reports it or [Engine.Forget] drops the run.
func (e *Engine) keepAnswer(runID string, a answeredCall) {
	a.callID = a.answer.CallID
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.answering == nil {
		e.answering = make(map[string]map[string]answeredCall)
	}
	calls := e.answering[runID]
	if calls == nil {
		calls = make(map[string]answeredCall)
		e.answering[runID] = calls
	}
	calls[a.callID] = a
}

// keptAnswer returns what Answers decided about a call of a run, under
// the rules of generation gen, that no resumed run has taken yet. One
// decided under other rules, a grant, a revocation or a new policy
// having come since, is dropped, for the call to be decided again.
func (e *Engine) keptAnswer(runID, callID string, gen uint64) (answeredCall, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	a, ok := e.answering[runID][callID]
	if ok && a.gen != gen {
		delete(e.answering[runID], callID)
		if len(e.answering[runID]) == 0 {
			delete(e.answering, runID)
		}
		return answeredCall{}, false
	}
	return a, ok
}

// ForgetAnswers drops what [Engine.Answers] decided about the pending
// calls of the run runID and no resumed run has taken: their answers,
// and the verdicts that would have been reported. A front calls it
// before it asks another reviewer about the same end, escalating from
// a model to a person say, since Answers otherwise gives the answers it
// gave before without asking. Nothing dropped is reported or counted
// toward the [DenialBound].
func (e *Engine) ForgetAnswers(runID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.answering, runID)
}

// takeAnswered returns and forgets what Answers decided about a call.
func (e *Engine) takeAnswered(runID, callID string) (answeredCall, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	calls := e.answering[runID]
	a, ok := calls[callID]
	if !ok {
		return answeredCall{}, false
	}
	delete(calls, callID)
	if len(calls) == 0 {
		delete(e.answering, runID)
	}
	return a, true
}

// ResetReviews forgets the refusals the denial bound counts for the
// conversation of ctx, its grant scope, as Codex does at each new user
// message. A front calls it before the prompt that starts a new turn,
// and when a person answers a call the bound sent them past the engine:
// an answer given in the run ([WithAskInRun]) or reported with
// [Engine.Resumed] resets the count itself.
func (e *Engine) ResetReviews(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.reviews, GrantScopeFromContext(ctx))
}
