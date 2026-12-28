package agentpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// WithReviewer has [Engine.Decide] put the policy's own asks to r while
// the run goes on, rather than deferring them to a person: an approval
// runs the call, a refusal blocks it with a reason the model reads and
// works around in the open, and anything else leaves it to the person,
// deferred with the policy's reason and, after "; ", why the reviewer
// did not settle it. A review that fails, times out or approves other
// arguments than it was shown is left to the person: no failure is an
// approval. The engine calls no model; r is the host's.
//
// The reviewer is asked last, about exactly what a [WithAnsweringHooks]
// hook may answer and none did: never a call a rule or a hook blocks,
// one a [WithHooks] hook asks about, one a constraint defers or one an
// ask rule of a source ranked above 0 asks about, which is the
// person's own to answer. It is shown the arguments the call would run
// with. The batch hold follows its answer: a call it approves or refuses
// holds nothing, and one it leaves holds the rest. A nested call is
// reviewed as any other. A panic in r is a failed review.
//
// One call is judged once. The answer is kept with the call, so the
// hold, its own decision and a later one of the same call share it, as
// when the loop puts a call that was cut off before it ran to the hook
// again on resume. Only other arguments, a rewrite the first reading did
// not see, are judged anew. [Engine.Would] never asks.
//
// When the rules changed while r judged, a call it approved is read again
// first, as a release reads it ([Engine.Release]): one they now deny is
// blocked by the policy, and the approval is neither reported nor counted.
// One they now allow or ask about runs, as r approved it. A sibling the
// policy allowed before r judged is read again too, and is blocked when the
// rules now deny it or ask about it.
//
// What r leaves to the person stays theirs when the run ends waiting:
// [Engine.Answers] does not put it to a reviewer, after a restart either.
//
// The [DenialBound] is counted for each conversation, its grant scope.
// It is read before r is asked, so two agents that share a scope and are
// reviewed at the same time can pass it by one.
// The call whose refusal reaches it goes to the person instead of being
// blocked, and every ask after it goes to them without r being asked,
// each with [Verdict.AtBound] set, until a person's answer or
// [Engine.ResetReviews] starts the count again.
//
// attended reports whether a person is there to be left a call; nil is
// always. When it says no, a call the reviewer does not settle is
// refused rather than deferred, and at the bound the refusal ends the
// run (agentturn.ToolDecision.Terminate).
func WithReviewer(r Reviewer, attended func(context.Context) bool) Option {
	return func(e *Engine) { e.reviewer, e.attended = r, attended }
}

const (
	approvedReason      = "approved by reviewer"
	leftReason          = "left to a person by reviewer"
	timedOutReason      = "reviewer timed out"
	failedReason        = "reviewer failed: "
	otherArgsReason     = "the reviewer approved other arguments"
	approvedOnceReason  = "approved once by a person"
	boundReachedReason  = "the reviewer denial bound was reached"
	unattendedText      = "The call needs a person's approval and nobody is there to give it; it did not run. " + noWorkaroundText
	unattendedBoundText = "The reviewer denial bound was reached and nobody is there to approve the call; it did not run. " + noWorkaroundText
)

// ApproveOnce records a person's approval of one exact call for one use:
// a call a reviewer blocked, say, which they looked at and allow. The
// next call decided under ctx's grant scope that the policy would ask
// about, for whatever reason and whoever's rule, and that has the same
// tool and the same arguments, as JSON values and as the model gives
// them, is allowed by [ByHuman] without a reviewer, and the approval is
// gone. It adds no rule and lifts no block: a deny holds, a hook's
// included. A call the policy allows anyway does not use it up, nor
// does [Engine.Would]. Approving the same call again before it is used
// changes nothing. An unused approval does not expire: it lasts until it
// is used, until [Engine.RevokeScope] ends the scope, or as long as the
// engine. A call it allowed that was cut off before it ran is still
// allowed when the loop puts it to the hook again: that is the same use.
//
// Only a person's word is to be passed here. It is journaled as a
// Verdict of the kind [KindApproveOnce] that names call by its ID.
func (e *Engine) ApproveOnce(ctx context.Context, call *openresponses.FunctionCall) {
	if call == nil {
		return
	}
	scope := GrantScopeFromContext(ctx)
	e.mu.Lock()
	if e.approvedAt(scope, call) >= 0 {
		e.mu.Unlock()
		return
	}
	kept := *call
	e.once[scope] = append(e.once[scope], &kept)
	seq := e.enqueue(ctx, Verdict{CallID: call.CallID, Tool: call.Name, Action: agentturn.Allow, Reason: approvedOnceReason, By: ByHuman, Grant: KindApproveOnce, Scope: scope})
	e.mu.Unlock()
	e.report(ctx, seq)
}

// approvedAt is the place of the approval of call under scope, or -1.
// The caller holds e.mu.
func (e *Engine) approvedAt(scope string, call *openresponses.FunctionCall) int {
	return slices.IndexFunc(e.once[scope], func(c *openresponses.FunctionCall) bool {
		return c.Name == call.Name && sameArgs(callArgs(c), callArgs(call))
	})
}

// keptSettled is how many calls the engine keeps the settling of, the
// oldest dropped first.
const keptSettled = 1024

// settledKey is the call a settling is of: the object the loop holds, so
// two calls that look alike, as a provider that numbers its calls the
// same every turn makes them, are not one, and what it said and the grant
// scope it was decided under, so an object a harness changes or uses
// again is not the call it was.
type settledKey struct {
	call                          *openresponses.FunctionCall
	scope, id, name, parent, args string
}

// settled is what became of a call the policy deferred: allowed or
// blocked, or still deferred with why the reviewer did not settle it.
// args is the engine's copy of the arguments it was settled with. once is
// a person's approval of the call as the model made it, which holds for
// those too, a hook's rewrite of them.
type settled struct {
	once      bool
	args      json.RawMessage
	action    agentturn.ToolAction
	reason    string
	by        string
	note      string
	judgedBy  string
	atBound   bool
	terminate bool
}

// settle settles a call the policy defers without a person being asked:
// by an approval for one use, or, when the ask is the policy's own to
// answer (open), by the [WithReviewer] reviewer. v and out are the
// call's verdict and decision, updated; open is cleared for a call the
// reviewer left to the person. A call the reviewer approved is read again
// when a, the rules it was deferred under, changed meanwhile. It reports
// false when ctx ended first, which says nothing about the call.
func (e *Engine) settle(ctx context.Context, a active, info agentturn.ToolCallInfo, v *Verdict, out *agentturn.ToolDecision, open *bool) bool {
	if v.Action != agentturn.Defer || info.Call == nil {
		return true
	}
	conv, c := GrantScopeFromContext(ctx), info.Call
	key := settledKey{call: c, scope: conv, id: c.CallID, name: c.Name, parent: info.Parent, args: c.Arguments}
	given := info.Args
	if out.Args != nil {
		info.Args = out.Args
	}
	// Whether the call is to run with what the model gave it, hooks aside:
	// what a person approved.
	asMade := len(given) == 0 || sameArgs(given, callArgs(c))

	e.mu.Lock()
	s, known := e.settled[key]
	if s.once {
		known = asMade || sameArgs(s.args, given)
	} else {
		known = known && *open && sameArgs(s.args, info.Args)
	}
	if i := e.approvedAt(conv, c); !known && asMade && i >= 0 {
		s, known = settled{once: true, action: agentturn.Allow, reason: approvedOnceReason + ", for call " + e.once[conv][i].CallID, by: ByHuman}, true
		e.once[conv] = slices.Delete(e.once[conv], i, i+1)
	}
	if known && s.once {
		s.args = slices.Clone(info.Args)
		e.keepSettled(key, s)
	}
	atBound := e.reviews[conv] != nil && e.reviews[conv].reached(e.bound)
	e.mu.Unlock()

	if !known {
		if !*open || e.reviewer == nil {
			return true
		}
		if s, known = e.reviewInRun(ctx, conv, info, *v, atBound); !known {
			return false
		}
		if s.action == agentturn.Allow {
			if no, stopped := e.stopped(ctx, a, info, v, out, nil); stopped {
				// Overruled: the approval is not kept, reported or counted.
				*open = false
				return no != nil
			}
			e.count(conv, true)
		}
		e.mu.Lock()
		e.keepSettled(key, s)
		e.mu.Unlock()
	}
	v.JudgedBy, v.AtBound = s.judgedBy, s.atBound
	if s.action == agentturn.Defer {
		addReason(v, s.reason)
		*open = false
		return true
	}
	v.Action, v.Rule, v.AllowedBy, v.Hooked, v.Reason, v.By = s.action, nil, nil, false, s.reason, s.by
	if out.Note == "" {
		out.Note = s.note
	}
	out.Terminate = out.Terminate || s.terminate
	return true
}

// keepSettled keeps how a call was settled, for when it is read again:
// in its batch, and on resume. The caller holds e.mu.
func (e *Engine) keepSettled(k settledKey, s settled) {
	if _, ok := e.settled[k]; !ok {
		e.settledOrder = append(e.settledOrder, k)
	}
	e.settled[k] = s
	if len(e.settledOrder) > keptSettled {
		delete(e.settled, e.settledOrder[0])
		e.settledOrder = e.settledOrder[1:]
	}
}

// reviewInRun asks the reviewer about one call, unless the conversation
// is at its bound, and counts a refusal; an approval is counted by settle,
// once it stands. It reports false when ctx ended first.
func (e *Engine) reviewInRun(ctx context.Context, conv string, info agentturn.ToolCallInfo, v Verdict, atBound bool) (settled, bool) {
	s := settled{args: slices.Clone(info.Args), action: agentturn.Defer, by: ByPolicy, reason: boundReachedReason, atBound: atBound}
	if !atBound {
		rev, err := reviewSafely(ctx, e.reviewer, info, v)
		if ctx.Err() != nil {
			return settled{}, false
		}
		s.judgedBy = rev.JudgedBy
		// The loop takes no other word for a decider, on the answer that
		// releases the call.
		decider := by(rev)
		if !slices.Contains([]string{ByPolicy, ByHuman}, decider) {
			decider = ByAgent
		}
		switch {
		case err != nil:
			s.reason = failedReason + err.Error()
		case rev.Outcome == TimedOut:
			s.reason = timedOutReason
		case rev.Outcome == LeftToPerson:
			s.reason = withReason(leftReason, rev.Reason)
		case rev.Outcome == Approved && rev.Args != nil && !sameArgs(rev.Args, info.Args):
			s.reason = otherArgsReason
		case rev.Outcome == Approved:
			s.action, s.reason, s.by, s.note = agentturn.Allow, withReason(approvedReason, rev.Reason), decider, rev.Note
			return s, true
		default:
			if !e.count(conv, false) {
				s.action, s.reason, s.by = agentturn.Block, refusalText(rev.Reason, decider), decider
				return s, true
			}
			s.atBound = true
			s.reason = withReason("denied by reviewer", rev.Reason) + "; " + boundReachedReason
		}
	}
	if e.attended != nil && !e.attended(ctx) {
		s.action, s.reason, s.terminate = agentturn.Block, unattendedText, s.atBound
		if s.atBound {
			s.reason = unattendedBoundText
		}
	}
	return s, true
}

// reviewSafely asks r, a panic of its being a failure.
func reviewSafely(ctx context.Context, r Reviewer, info agentturn.ToolCallInfo, v Verdict) (rev Review, err error) {
	defer func() {
		if p := recover(); p != nil {
			rev, err = Review{}, fmt.Errorf("panic: %v", p)
		}
	}()
	return r.Review(ctx, info, v)
}

// count counts one review in a conversation's log and reports whether
// its bound is reached.
func (e *Engine) count(conv string, approved bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.logOf(conv).add(e.bound, approved)
}
