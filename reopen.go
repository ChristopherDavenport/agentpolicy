package agentpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"

	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// What the model reads for a waiting call the rules stopped. refusalText
// follows waitedText.
const (
	waitedText        = "The call waited for an answer and did not run."
	asksNowText       = "The call did not run: the rules changed while it waited, and it now needs approval. Call it again to ask for approval."
	asksNowCutOffText = cutOffText + " The rules changed while it waited, and it now needs approval. Call it again to ask for approval."
)

const (
	// notReleasedPrefix starts the reason of a held call that now asks; the
	// reason it asks follows.
	notReleasedPrefix = "not released: "
	// deniedPrefix starts the reason a call Reopen found denied waits
	// under; the reason it is denied follows.
	deniedPrefix = "denied while it waited: "
)

// errNoTool fails the reading of a call whose tool is not known, and may
// claim facts nobody then reads.
var errNoTool = errors.New("no tool of that name is known")

// inRun is ctx carrying the run's ID, unless it carries one: the lookup
// [WithToolsFor] names answers for the ended run.
func inRun(ctx context.Context, runID string) context.Context {
	if agentturn.RunIDFromContext(ctx) == "" {
		return agentturn.ContextWithRunID(ctx, runID)
	}
	return ctx
}

// inForce reports whether the engine remembers the call and the rules it
// was decided under are the ones its grant scope has now. Another scope's
// grants change nothing.
func (e *Engine) inForce(d deferredCall) bool {
	if d.at == 0 {
		return false
	}
	now := e.activeScope(d.scope, d.inherited...)
	return now.gen == d.rules.gen || reflect.DeepEqual(now.rules(), d.rules.rules())
}

// rules is what decides a call, of the snapshot.
func (a active) rules() []any {
	return []any{a.policy.Deny, a.policy.Ask, a.policy.Allow, a.policy.Default, a.grants, a.inherited}
}

// decideAgain decides a pending call with args under the rules in force and
// ctx's grant scope, without a hold, remembering and reporting nothing. One
// that cannot be evaluated is a block. The error is ctx's alone.
func (e *Engine) decideAgain(ctx context.Context, runID string, p agentturn.PendingCall, d deferredCall, args json.RawMessage) (out agentturn.ToolDecision, v Verdict, open bool, err error) {
	name, tool := p.Call.Name, p.Tool
	if tool == nil {
		tool = d.info.Tool
	}
	if tool == nil {
		tool = e.sibling(ctx, name)
	}
	info := agentturn.ToolCallInfo{RunID: runID, Turn: d.info.Turn, Call: p.Call, Tool: tool, Args: args, Index: -1}
	v = Verdict{RunID: runID, Turn: d.info.Turn, CallID: p.Call.CallID, Tool: name, By: ByPolicy}
	out, _, open, err = e.evaluate(ctx, e.active(ctx), info, &v)
	if cerr := ctx.Err(); cerr != nil {
		return agentturn.ToolDecision{}, Verdict{}, false, cerr
	}
	if err == nil && v.Action != agentturn.Block && tool == nil && !e.noFacts && e.matchers[name].Subjects == nil {
		err = errNoTool
	}
	if err != nil {
		v.Action, v.Rule, v.AllowedBy, v.Hooked, v.Subject = agentturn.Block, nil, nil, false, ""
		v.Reason = name + " call could not be evaluated: " + err.Error()
	}
	return out, v, open, nil
}

// waitingArgs are the arguments a waiting call is decided on again: the
// model's, as Decide was given them, or those of the dispatch it repeats.
func waitingArgs(p agentturn.PendingCall) json.RawMessage {
	if p.MayHaveRun() {
		return pendingArgs(p)
	}
	return callArgs(p.Call)
}

// runArgs are the arguments to approve a call with that was decided again
// with the given rewrite, nil when Resume runs the right ones already.
func runArgs(p agentturn.PendingCall, d deferredCall, rewrite json.RawMessage) json.RawMessage {
	switch {
	case p.MayHaveRun():
		// It repeats a dispatch, with that dispatch's arguments.
		return nil
	case rewrite == nil && (p.Args != nil || d.args != nil):
		// The rewrite the call waited with is no longer made.
		return callArgs(p.Call)
	}
	return rewrite
}

// approval is the answer to a pending call somebody approved: a as given,
// or the policy's refusal when the rules in force deny what it would run.
func (e *Engine) approval(ctx context.Context, runID string, p agentturn.PendingCall, a agentturn.Answer) (agentturn.Answer, error) {
	if p.Reason != agentturn.PendingDeferred && !p.MayHaveRun() {
		// Resume decides an undispatched call, and refuses an approval of
		// the others.
		return a, nil
	}
	d, _ := e.recall(runID, p)
	reason := d.refused
	if reason == "" {
		if e.inForce(d) {
			return a, nil
		}
		args := a.Args
		if args == nil {
			args = d.args
		}
		if args == nil {
			args = pendingArgs(p)
		}
		_, v, _, err := e.decideAgain(ctx, runID, p, d, args)
		if err != nil {
			return agentturn.Answer{}, err
		}
		if v.Action != agentturn.Block {
			return a, nil
		}
		reason = v.Reason
	}
	no := refuseWaiting(p, reason, deniedText(p, reason))
	no.Terminate = a.Terminate
	return no, nil
}

// releaseHeld is the answer to a held call when the turn goes on: its
// approval, or its refusal when the rules in force no longer allow it.
func (e *Engine) releaseHeld(ctx context.Context, runID string, p agentturn.PendingCall, d deferredCall) (agentturn.Answer, error) {
	if d.refused != "" {
		return refuseWaiting(p, d.refused, deniedText(p, d.refused)), nil
	}
	args := d.args
	if !e.inForce(d) {
		out, v, _, err := e.decideAgain(ctx, runID, p, d, waitingArgs(p))
		switch {
		case err != nil:
			return agentturn.Answer{}, err
		case v.Action == agentturn.Block:
			return refuseWaiting(p, v.Reason, deniedText(p, v.Reason)), nil
		case v.Action == agentturn.Defer && d.decider() == ByPolicy:
			return refuseWaiting(p, notReleasedPrefix+v.Reason, nowAsksText(p)), nil
		}
		args = runArgs(p, d, out.Args)
	}
	ans := agentturn.Approve(p.Call.CallID)
	if args != nil {
		ans = agentturn.ApproveWith(p.Call.CallID, args)
	}
	// A hook's note on the call is the decision's, which the loop says
	// itself when the approval releases the call; on the answer it would
	// be said twice.
	return ans.WithBy(d.decider()).WithReason(releasedPrefix + d.allowed), nil
}

func refuseWaiting(p agentturn.PendingCall, reason, text string) agentturn.Answer {
	return agentturn.Output(openresponses.NewFunctionCallOutput(p.Call.CallID, text)).WithBy(ByPolicy).WithReason(reason)
}

// deniedText is what the model reads for a waiting call the rules deny.
func deniedText(p agentturn.PendingCall, reason string) string {
	if p.MayHaveRun() {
		return cutOffText + " " + refusalText(reason, ByPolicy)
	}
	return waitedText + " " + refusalText(reason, ByPolicy)
}

// nowAsksText is what the model reads for a held call that now asks.
func nowAsksText(p agentturn.PendingCall) string {
	if p.MayHaveRun() {
		return asksNowCutOffText
	}
	return asksNowText
}

// ruledOut reports whether a is a refusal a release gave p because of the
// rules in force. The answer says it all, so a release keeps nothing.
func ruledOut(p agentturn.PendingCall, a agentturn.Answer) bool {
	if a.Output == nil || a.By != ByPolicy {
		return false
	}
	for _, text := range []string{deniedText(p, a.Reason), nowAsksText(p)} {
		if reflect.DeepEqual(a.Output, openresponses.NewFunctionCallOutput(a.CallID, text)) {
			return true
		}
	}
	return false
}

// Reopen reads the deferred calls end left pending under the rules in
// force, for a front that shows their questions again: after a restart,
// given an end read back from the record, or after the rules changed. It
// returns end.Pending, in its order, with each deferred call's Args and
// Decision as they are now, and remembers the calls, so [Engine.Deferred]
// knows them and a [Engine.Release] of the same run decides none again
// unless the rules change once more.
//
// It runs nothing and reports no verdict, and like a release it can only
// make a decision stricter:
//
//   - a call that was asked about is still asked, with the rules' question
//     of now, or its old one when they would now allow it;
//   - a held call stays held, or is asked about when the rules now ask. One
//     a person or a reviewer approved when it was decided stays held;
//   - a call the rules now deny is not put to a person. It stays pending as
//     held, with the reason "denied while it waited: <why>", and Release
//     refuses it from then on, approved or not, whatever the rules become.
//     When no asked call is left, Release needs no answer.
//
// A call is decided on the model's own arguments, with the hooks, and with
// the tool the pending call carries or [WithTools] names; one that cannot be
// evaluated, or whose tool cannot be found, is denied. The grant scope is
// ctx's. Calls pending for another reason are returned as they are, and so
// is a call decided under rules that still hold, as it was decided.
//
// The host gives the agent what Reopen returns, agentturn's SetPending or
// WithPending, since an approval without arguments runs the Args the agent
// holds. When ctx ends, Reopen returns its error and remembers nothing.
func (e *Engine) Reopen(ctx context.Context, end *agentturn.RunEnd) ([]agentturn.PendingCall, error) {
	if end == nil {
		return nil, nil
	}
	ctx = inRun(ctx, end.RunID)
	pending, rules := slices.Clone(end.Pending), e.active(ctx)
	reopened := make(map[string]deferredCall, len(pending))
	for i, p := range pending {
		if p.Call == nil || p.Reason != agentturn.PendingDeferred || p.Ran != nil {
			continue
		}
		d, known := e.recall(end.RunID, p)
		if d.refused != "" && !known {
			continue
		}
		if d.refused == "" && !e.inForce(d) {
			held := d.verdict.Held
			out, v, open, err := e.decideAgain(ctx, end.RunID, p, d, waitingArgs(p))
			if err != nil {
				return nil, err
			}
			was := d
			d = deferredCall{info: was.info, args: runArgs(p, was, out.Args), scope: GrantScopeFromContext(ctx), rules: rules, inherited: inheritedScopes(ctx)}
			d.info.Args = waitingArgs(p)
			if d.args != nil {
				d.info.Args = d.args
			}
			switch {
			case v.Action == agentturn.Block:
				d.refused, v.Held, v.Reason = v.Reason, true, deniedPrefix+v.Reason
			case held && v.Action == agentturn.Allow:
				d.allowed, v.Held, v.Reason = v.Reason, true, heldPrefix+v.Reason
			case held && was.decider() != ByPolicy, !held && v.Action == agentturn.Allow:
				// Approved already, or a question only an answer settles.
				d.allowed, v = was.allowed, was.verdict
			default:
				// A reviewer may answer the ask it could answer before, in the
				// same words about the same arguments, as openAgain reads it.
				d.open = open && !held && (was.open || !known) && v.Reason == was.verdict.Reason && sameArgs(d.info.Args, was.info.Args)
				v.JudgedBy, v.AtBound = was.verdict.JudgedBy, was.verdict.AtBound
			}
			v.Action = agentturn.Defer
			if out.Note == "" && p.Decision != nil {
				out.Note = p.Decision.Note
			}
			out.Action, out.Reason, out.By, out.Held, out.Subject = v.Action, v.Reason, v.By, v.Held, v.Subject
			d.verdict, d.decision = v, out
			reopened[p.Call.CallID] = d
		}
		if !p.MayHaveRun() {
			pending[i].Args = d.args
		}
		decision := d.decision
		pending[i].Decision = &decision
	}
	for id, d := range reopened {
		e.remember(end.RunID, id, d)
		// What Answers kept was about the call as it was.
		e.takeAnswered(end.RunID, id)
	}
	return pending, nil
}
