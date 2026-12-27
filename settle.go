package agentpolicy

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"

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
// holds nothing, and one it leaves holds the rest. A nested call is reviewed as any other.
//
// One call is judged once. The answer is kept for the run's turn, so the
// hold, the call's own decision and a retry of it share it; only other
// arguments, a rewrite the first reading did not see, are judged anew.
// [Engine.Would] never asks.
//
// The [DenialBound] is counted for each conversation, its grant scope.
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
// changes nothing. An unused approval ends with [Engine.RevokeScope] and
// with the engine.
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

// settledTurn is how the deferred calls of a run's turn were settled, by
// the call as the model made it, and the engine's stamp when the turn's
// first was.
type settledTurn struct {
	turn  int
	at    uint64
	calls map[string]settled
}

// settled is what became of a call the policy deferred: allowed or
// blocked, or still deferred with why the reviewer did not settle it.
// once is a person's approval of the call itself; anything else is about
// args, the arguments it was judged with.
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
// call's verdict and decision, updated. It reports false when ctx ended
// before the reviewer answered, which says nothing about the call.
func (e *Engine) settle(ctx context.Context, info agentturn.ToolCallInfo, v *Verdict, out *agentturn.ToolDecision, open bool) bool {
	if v.Action != agentturn.Defer || info.Call == nil {
		return true
	}
	if out.Args != nil {
		info.Args = out.Args
	}
	conv, c := GrantScopeFromContext(ctx), info.Call
	key := strconv.Quote(info.Parent) + strconv.Quote(c.CallID) + strconv.Quote(c.Name) + c.Arguments

	e.mu.Lock()
	var s settled
	known := false
	if t := e.settled[info.RunID]; t != nil && t.turn == info.Turn {
		s, known = t.calls[key]
		known = known && (s.once || open && sameArgs(s.args, info.Args))
	}
	if i := e.approvedAt(conv, c); !known && i >= 0 {
		s, known = settled{once: true, action: agentturn.Allow, reason: approvedOnceReason + ", for call " + e.once[conv][i].CallID, by: ByHuman}, true
		e.once[conv] = slices.Delete(e.once[conv], i, i+1)
		e.keepSettled(info, key, s)
	}
	atBound := e.reviews[conv] != nil && e.reviews[conv].reached(e.bound)
	e.mu.Unlock()

	if !known {
		if !open || e.reviewer == nil {
			return true
		}
		if s, known = e.reviewInRun(ctx, conv, info, *v, atBound); !known {
			return false
		}
		e.mu.Lock()
		e.keepSettled(info, key, s)
		e.mu.Unlock()
	}
	v.JudgedBy, v.AtBound = s.judgedBy, s.atBound
	if s.action == agentturn.Defer {
		addReason(v, s.reason)
		return true
	}
	v.Action, v.Rule, v.Reason, v.By = s.action, nil, s.reason, s.by
	if out.Note == "" {
		out.Note = s.note
	}
	out.Terminate = out.Terminate || s.terminate
	return true
}

// keepSettled keeps how a call of a run's turn was settled, and drops
// the run's earlier turn. The caller holds e.mu.
func (e *Engine) keepSettled(info agentturn.ToolCallInfo, key string, s settled) {
	t := e.settled[info.RunID]
	if t == nil || t.turn != info.Turn {
		e.stamp++
		t = &settledTurn{turn: info.Turn, at: e.stamp, calls: make(map[string]settled)}
		e.settled[info.RunID] = t
		dropOldest(e.settled, func(t *settledTurn) uint64 { return t.at })
	}
	t.calls[key] = s
}

// reviewInRun asks the reviewer about one call, unless the conversation
// is at its bound, and counts its answer. It reports false when ctx
// ended first.
func (e *Engine) reviewInRun(ctx context.Context, conv string, info agentturn.ToolCallInfo, v Verdict, atBound bool) (settled, bool) {
	s := settled{args: info.Args, action: agentturn.Defer, by: ByPolicy, reason: boundReachedReason, atBound: atBound}
	if !atBound {
		rev, err := e.reviewer.Review(ctx, info, v)
		if ctx.Err() != nil {
			return settled{}, false
		}
		s.judgedBy = rev.JudgedBy
		switch {
		case err != nil:
			s.reason = "reviewer failed: " + err.Error()
		case rev.Outcome == TimedOut:
			s.reason = "reviewer timed out"
		case rev.Outcome == LeftToPerson:
			s.reason = withReason("left to a person by reviewer", rev.Reason)
		case rev.Outcome == Approved && rev.Args != nil && !sameArgs(rev.Args, info.Args):
			s.reason = "the reviewer approved other arguments"
		case rev.Outcome == Approved:
			s.action, s.reason, s.by, s.note = agentturn.Allow, withReason(approvedReason, rev.Reason), by(rev), rev.Note
			e.count(conv, true)
			return s, true
		default:
			if !e.count(conv, false) {
				s.action, s.reason, s.by = agentturn.Block, refusalText(rev.Reason, by(rev)), by(rev)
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

// count counts one review in a conversation's log and reports whether
// its bound is reached.
func (e *Engine) count(conv string, approved bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.logOf(conv).add(e.bound, approved)
}
