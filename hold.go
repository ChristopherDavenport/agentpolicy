package agentpolicy

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"strings"

	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// What the model reads for a held call that was not released.
const heldStoppedText = "The call was held for an approval and the turn was stopped; the call did not run."

// ErrUnanswered is returned by [Engine.Release], with the answers it
// built, when a call the run left pending has no answer: the caller
// did not answer it and the engine did not hold it, so resuming with
// the answers would fail. The error names every such call.
var ErrUnanswered = errors.New("agentpolicy: pending call has no answer")

// Deferred returns the verdict that deferred the call in the run,
// asked or held, so a front can show why a pending call waits and tell
// the calls it must answer, the asked ones, from the ones
// [Engine.Release] answers, the held ones. It reports false for a call
// the engine did not defer, one of another run, and one a resumed run
// has taken: [Engine.Resumed] forgets a call once the run that resumed
// it no longer lists it as pending, and a product that records a
// verdict does so from the observer.
func (e *Engine) Deferred(runID, callID string) (Verdict, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	d, ok := e.deferred[runID][callID]
	return d.verdict, ok
}

// Forget drops what the engine remembers of a run: the calls it
// deferred there and never answered, what [Engine.Answers] decided
// about them and no resumed run took, and what [WithAskInRun] asked in
// it. A front calls it when a run ends without its pending calls being
// answered, an abandoned conversation or a sub-agent that was
// cancelled, so the engine does not hold them for the life of the
// process. [Engine.Resumed] forgets the calls a resumed run took, so a
// run answered and resumed needs no Forget. A run answered without the
// engine, one a served agent's caller answers say, needs none either:
// the engine keeps the calls of the last 256 runs that deferred one.
func (e *Engine) Forget(runID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.deferred, runID)
	delete(e.answering, runID)
	delete(e.refusals, runID)
	e.dropAsked(runID)
	e.dropBatches(runID)
}

// Runs returns the runs the engine is holding deferred calls for, so a
// product can see what it has not answered.
func (e *Engine) Runs() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.deferred))
	for id := range e.deferred {
		out = append(out, id)
	}
	return out
}

// remember records a call the engine deferred, under its own run.
func (e *Engine) remember(runID, callID string, d deferredCall) {
	e.mu.Lock()
	defer e.mu.Unlock()
	calls := e.deferred[runID]
	if calls == nil {
		calls = make(map[string]deferredCall)
		e.deferred[runID] = calls
	}
	e.stamp++
	d.at = e.stamp
	calls[callID] = d
	if len(e.deferred) <= keptRuns {
		return
	}
	oldest, low := "", uint64(math.MaxUint64)
	for run, calls := range e.deferred {
		last := uint64(0)
		for _, d := range calls {
			last = max(last, d.at)
		}
		if last < low {
			oldest, low = run, last
		}
	}
	delete(e.deferred, oldest)
}

// answered forgets one call of a run, and the run when it was its
// last, so the engine's memory is bounded by the calls still waiting.
func (e *Engine) answered(runID, callID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	calls := e.deferred[runID]
	if calls == nil {
		return
	}
	delete(calls, callID)
	if len(calls) == 0 {
		delete(e.deferred, runID)
	}
}

// heldPrefix starts the reason of a held call's deferral; what follows
// it is the reason the policy allowed the call.
const heldPrefix = "held for approval: "

// Release answers the calls end left pending that the engine held for
// an ask, given the answers to the calls it asked about, and returns
// every answer for agentturn's Resume in the order of end.Pending, the
// model's order, which is the order a sequential batch runs in. The
// policy allowed a held call, so it is approved and runs with the
// batch, with the arguments a hook given to [WithHooks] rewrote it to,
// unless an answer ends the run, one built with
// agentturn.Refuse, in which case the held call is answered with a
// refusal the model reads, since the turn is over. A held call the
// given answers already cover keeps its answer, and an answer for a
// call that is not pending is returned after the rest.
// Every answer the engine builds names its decider through
// agentturn.Answer.By: whoever allowed the held call, the policy, or the
// reviewer or person whose approval in the run, or an answering hook's
// word for one, did ([ByAgent], [ByHuman]); and the policy for a refusal.
// It carries the verdict's reason,
// "released: <why the policy allowed it>" or "not released: the turn
// was stopped by the answer to <call ID> (<subject or tool>)", naming
// the call whose answer ended the run, through agentturn.Answer.Reason,
// which the session recorder writes on the call's decision; the
// caller's answers are returned as given. A plain refusal, one that
// does not end the run, refuses its own call alone: the held calls are
// released beside it.
//
// A call is held when the deferral that left it pending says so:
// what the engine remembers of it in this process, or else
// agentturn.PendingCall.Decision with Held set, which the loop carries
// on the run's end and agentturn/session reads back from the record.
//
// The rules may have changed while the calls waited: [Engine.SetPolicy], a
// grant or a revocation came, or this engine is a new one, given an end
// read back after a restart or over a wire. A call that would run is then
// decided again, under the rules and the hooks of now, with no hold, and in
// the grant scope it was decided in, which the hooks see on their context
// whatever ctx carries; a call the engine does not remember takes ctx's.
// That can only stop a call:
//
//   - one the rules now deny is refused, by the policy, with the verdict's
//     reason, held or approved: a deny beats a person's approval;
//   - a held one the rules now ask about is refused, with text that says
//     that calling it again asks for approval and the reason "not released:
//     <why it asks>". One a person or a reviewer approved when it was
//     decided was asked about already, and is released;
//   - an approval of any other call stands, as given;
//   - a held one still allowed is released, with the arguments the new
//     decision gives it, read from the model's own: a rewrite made in
//     another process may not hold in this one.
//
// A call that cannot be evaluated is refused, with why, a hook that fails
// and a tool that cannot be found included: without its tool, the pending
// call's or the one [WithTools] names, nothing reads its facts claim. When
// ctx ends meanwhile, Release returns its error and no answers. A call the
// engine remembers, under rules that still hold for its grant scope, is
// answered as it was decided, and neither its claim nor a hook is asked
// again. So a hook that answers otherwise now is not seen until the host
// calls [Engine.SetPolicy], with the same rules if they did not change. An
// approval of a call pending as agentturn.PendingUndispatched is left
// alone, since Resume puts the call to BeforeToolCall. An answer with an
// output is always left as given.
//
// An approval without arguments is of those the call was last decided with,
// which are decided again when the rules changed; the answer names them when
// the pending call carries others, since Resume would run those. To show
// the questions again after a restart, see [Engine.Reopen].
//
// An answer the host builds that is not the person's must say whose it is,
// agentturn.Answer.WithBy with [ByAgent] or [ByPolicy]: one by nobody is
// the person's, on the record, and here too, where it starts the
// conversation's [DenialBound] again.
//
// Call Release before every Resume, also when no call was held, since it is
// what reads the rules again, and resume with what the last one returned:
// earlier answers were made under the rules of their moment.
//
// Release settles nothing: it forgets no call and reports no verdict,
// though it keeps that of each refusal the rules made, for Resumed,
// so a Resume that then does not start leaves the engine as it was,
// and the front answers again and releases again. [Engine.Resumed]
// is the second phase: given the end the resumed run returned, it
// forgets the calls that run took and reports each release as a
// Verdict through the observer.
//
// A pending call neither the caller nor the engine answers is
// [ErrUnanswered], returned with the answers and naming the call,
// since Resume would otherwise fail with the loop's own error and
// nothing would say which call was missed. It is what a front sees
// when it answers the wrong run, when another hook deferred a call
// the engine never saw, or when it releases before every asked call is
// answered; the front answers the missing call and releases again.
func (e *Engine) Release(ctx context.Context, end *agentturn.RunEnd, answers ...agentturn.Answer) ([]agentturn.Answer, error) {
	return e.release(ctx, end, "", nil, answers...)
}

// release is Release, with the reason the held calls are refused for
// when an answer stops the turn given as stop, or else naming the call
// whose answer stopped it, and with settled naming the approvals that are
// the policy's own and the generation of the rules it gave each under: one
// is read again, as a held call is, only when that has passed. It returns no
// answers only with the error of a ctx that ended while a call was read.
func (e *Engine) release(ctx context.Context, end *agentturn.RunEnd, stop string, settled map[string]uint64, answers ...agentturn.Answer) ([]agentturn.Answer, error) {
	if end == nil {
		return answers, nil
	}
	ctx = inRun(ctx, end.RunID)
	given := make(map[string]int, len(answers))
	stopped, stopper := false, ""
	for i, a := range answers {
		given[a.CallID] = i
		if a.Terminate && !stopped {
			stopped, stopper = true, a.CallID
		}
	}
	stopReason := stop
	if stopped && stopReason == "" {
		stopReason = stoppedReason(stopper, about(end, stopper))
	}
	out := make([]agentturn.Answer, 0, len(end.Pending))
	placed := make(map[string]bool, len(answers))
	var missed []string
	for _, p := range end.Pending {
		if p.Call == nil {
			continue
		}
		id := p.Call.CallID
		if i, ok := given[id]; ok {
			if !placed[id] {
				ans := answers[i]
				var err error
				switch gen, ours := settled[id]; {
				case ans.Output != nil:
				case !ours:
					ans, err = e.approval(ctx, end.RunID, p, ans)
				case gen != e.active(ctx).gen:
					var again agentturn.Answer
					again, err = e.releaseHeld(ctx, end.RunID, p, deferredCall{verdict: Verdict{Held: true}}, ans.Args)
					if again.Output != nil {
						ans = again
					}
				}
				if err != nil {
					return nil, err
				}
				out = append(out, ans)
				placed[id] = true
			}
			continue
		}
		if placed[id] {
			// A call listed twice is answered once.
			continue
		}
		d, ok := e.heldCall(end.RunID, p)
		if !ok {
			missed = append(missed, id+" ("+p.Call.Name+")")
			continue
		}
		placed[id] = true
		if stopped {
			out = append(out, agentturn.Output(openresponses.NewFunctionCallOutput(id, heldStoppedText)).WithBy(ByPolicy).WithReason(stopReason))
			continue
		}
		ans, err := e.releaseHeld(ctx, end.RunID, p, d, nil)
		if err != nil {
			return nil, err
		}
		out = append(out, ans)
	}
	for _, a := range answers {
		if !placed[a.CallID] {
			out = append(out, a)
			placed[a.CallID] = true
		}
	}
	if len(missed) > 0 {
		return out, fmt.Errorf("%w: %s", ErrUnanswered, strings.Join(missed, ", "))
	}
	return out, nil
}

// The reasons of a release's verdicts and answers.
const (
	releasedPrefix    = "released: "
	notReleasedReason = "not released: the turn was stopped"
	// boundStoppedReason is a held call's when the reviewer denial bound
	// stopped the turn.
	boundStoppedReason = notReleasedReason + " at the reviewer denial bound"
)

// stoppedReason is the reason a held call is not released: the turn was
// stopped by the answer to the call callID, which asked about about.
func stoppedReason(callID, about string) string {
	if callID == "" {
		return notReleasedReason
	}
	r := notReleasedReason + " by the answer to " + callID
	if about != "" {
		r += " (" + about + ")"
	}
	return r
}

// about is what the policy asked about the pending call callID of end:
// its decision's subject, or else its tool.
func about(end *agentturn.RunEnd, callID string) string {
	for _, p := range end.Pending {
		if p.Call == nil || p.Call.CallID != callID {
			continue
		}
		if p.Decision != nil && p.Decision.Subject != "" {
			return p.Decision.Subject
		}
		return p.Call.Name
	}
	return ""
}

// Resumed is the second phase of [Engine.Release] and [Engine.Answers]:
// a front calls it once Resume returns, given the end it resumed, the
// answers it resumed with and the end the resumed run returned, next.
// It settles every call of end the answers answer that next no longer
// lists as pending: it forgets the call, so an engine shared by several
// agents does not grow with the runs they finish, and reports what was
// decided about it through the observer: a release the answers carry,
// with Held set, Allow or Block when the turn was stopped, and the
// answer's reason; and the verdict [Engine.Answers] reached for it,
// counted toward the [DenialBound] only now. A release is an answer for
// a call the engine or the call's decision says was held that names the
// policy as its decider, or that is the approval [Engine.Release] built,
// by whoever allowed the call and with its reason; any other answer the
// front gave a held call reports nothing, since the front's own decision
// is its record. A refusal Release gave because the rules changed is
// reported as the policy's Block, with the rule that made it and with Held
// set for a held call, whichever Release of the run gave it; the approval it
// overrode is not reported, but a person who gave it to a call the
// [DenialBound] sent them has answered.
// A person's answer, one by [ByHuman] or by nobody, which agentturn takes
// for the user's, to a call the [DenialBound] sent them
// ([Verdict.AtBound]) starts the conversation's count again; an answer by
// any other word does not.
//
// A call next still lists as pending did not run: a Resume whose run
// failed before it took the answers returns an end with the calls
// still pending, and one whose hook deferred the call again leaves it
// waiting. Such a call is neither forgotten nor reported, so the front
// answers it again and releases again, and nothing is reported twice.
// A nil next, a Resume that returned no end, settles nothing. Every
// Resume is a run of its own, so what the engine keeps for a call next
// still lists, the deferral and what Answers decided, moves to next's
// run, where the front finds it when it answers next: a front that
// answers the end each Resume returns until the calls are taken loses
// nothing and asks no reviewer twice.
func (e *Engine) Resumed(ctx context.Context, end *agentturn.RunEnd, answers []agentturn.Answer, next *agentturn.RunEnd) {
	if end == nil || next == nil {
		return
	}
	pending := make(map[string]agentturn.PendingCall, len(end.Pending))
	for _, p := range end.Pending {
		if p.Call != nil {
			pending[p.Call.CallID] = p
		}
	}
	still := make(map[string]bool, len(next.Pending))
	for _, p := range next.Pending {
		if p.Call != nil {
			still[p.Call.CallID] = true
		}
	}
	var (
		report   []Verdict
		reviewed []bool
		settled  []string
	)
	conv := e.conversation(ctx, end.RunID)
	atBound := false
	seen := make(map[string]bool, len(answers))
	for _, a := range answers {
		p, ok := pending[a.CallID]
		if !ok || seen[a.CallID] || still[a.CallID] {
			continue
		}
		seen[a.CallID] = true
		settled = append(settled, a.CallID)
		d, held := e.heldCall(end.RunID, p)
		// A person who answers the call the bound sent them starts the
		// count again. An answer by nobody is the user's, as agentturn
		// reads one; the engine builds none.
		atBound = atBound || d.verdict.AtBound && (a.By == ByHuman || a.By == "")
		r, answered := e.takeAnswered(end.RunID, a.CallID)
		if no, ok := e.refusalOf(end.RunID, a); ok {
			// The rules refused the call when it was to run, whoever
			// approved it; a person who did has answered.
			report = append(report, no.verdict)
			atBound = atBound || d.verdict.AtBound && no.person
			continue
		}
		if answered {
			// The verdict is the answer Answers gave; resumed with
			// another, the front decided, and its decision is its record.
			if !r.left && sameAnswer(r.answer, a) {
				report = append(report, r.verdict)
				if r.reviewed {
					reviewed = append(reviewed, r.verdict.Action == agentturn.Allow)
				}
			}
			continue
		}
		// Release's approval is by whoever allowed the call, for the reason
		// it was; anything else by them is the front's own.
		ours := a.By == ByPolicy || a.Output == nil && a.By == d.decider() && a.Reason == releasedPrefix+d.allowed
		if !held || !ours {
			continue
		}
		v := Verdict{RunID: end.RunID, Turn: d.info.Turn, CallID: a.CallID, Tool: p.Call.Name, Action: agentturn.Allow, Held: true, By: a.By, JudgedBy: d.verdict.JudgedBy, Subject: d.verdict.Subject, Confined: d.verdict.Confined, Reason: a.Reason}
		if a.Output != nil {
			v.Action = agentturn.Block
			if v.Reason == "" {
				v.Reason = notReleasedReason
			}
		} else {
			v.Rule, v.AllowedBy, v.Hooked = d.verdict.Rule, d.verdict.AllowedBy, d.verdict.Hooked
			if v.Reason == "" {
				v.Reason = releasedPrefix + d.allowed
			}
		}
		report = append(report, v)
	}
	for _, id := range settled {
		e.answered(end.RunID, id)
	}
	e.mu.Lock()
	if next.RunID != end.RunID {
		// Every Resume is a run of its own. The calls the resumed run
		// still lists as pending wait under its ID now, for the front
		// that answers next: what the engine deferred and what Answers
		// decided about them moves with them.
		e.moveCalls(end.RunID, next.RunID, still)
	}
	refused := e.refusals[end.RunID]
	delete(e.refusals, end.RunID)
	maps.DeleteFunc(refused, func(id string, _ []refusal) bool { return !still[id] })
	if len(refused) > 0 {
		e.refusals[next.RunID] = refused
	}
	e.dropAsked(end.RunID)
	e.dropBatches(end.RunID)
	for _, approved := range reviewed {
		e.logOf(conv).add(e.bound, approved)
	}
	if atBound {
		delete(e.reviews, conv)
	}
	e.mu.Unlock()
	for _, v := range report {
		e.observe(ctx, v)
	}
}

// sameAnswer reports whether a is the answer kept, Terminate aside,
// which the denial bound sets afresh on each Answers.
func sameAnswer(kept, a agentturn.Answer) bool {
	kept.Terminate, a.Terminate = false, false
	return reflect.DeepEqual(kept, a)
}

// moveCalls moves what the engine keeps for the calls of run from that
// run to next, and drops run's entries once they are empty. The caller
// holds e.mu.
func (e *Engine) moveCalls(run, next string, calls map[string]bool) {
	for _, m := range []func(id string){
		func(id string) {
			if d, ok := e.deferred[run][id]; ok {
				if e.deferred[next] == nil {
					e.deferred[next] = make(map[string]deferredCall)
				}
				e.deferred[next][id] = d
				delete(e.deferred[run], id)
			}
		},
		func(id string) {
			if a, ok := e.answering[run][id]; ok {
				if e.answering == nil {
					e.answering = make(map[string]map[string]answeredCall)
				}
				if e.answering[next] == nil {
					e.answering[next] = make(map[string]answeredCall)
				}
				e.answering[next][id] = a
				delete(e.answering[run], id)
			}
		},
	} {
		for id := range calls {
			m(id)
		}
	}
	if len(e.deferred[run]) == 0 {
		delete(e.deferred, run)
	}
	if len(e.answering[run]) == 0 {
		delete(e.answering, run)
	}
}

// decider is who allowed a held call, for its release: a person or a
// model when the verdict names one, the policy otherwise. The loop takes
// no other word, and a hook may name itself anything.
func (d deferredCall) decider() string {
	if d.verdict.By == ByHuman || d.verdict.By == ByAgent {
		return d.verdict.By
	}
	return ByPolicy
}

// heldCall returns what is known of a pending call held for an ask:
// what the engine remembers of it, or else what its decision carries.
// A call the engine remembers as asked is not held, whatever a
// decision says.
func (e *Engine) heldCall(runID string, p agentturn.PendingCall) (deferredCall, bool) {
	d, _ := e.recall(runID, p)
	return d, d.verdict.Held
}
