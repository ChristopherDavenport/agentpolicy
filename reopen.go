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
	needsApprovalText = "It now needs approval. Call it again to ask for approval."
	asksNowText       = "The call did not run: it now needs approval. Call it again to ask for approval."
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
// was decided under are the ones its grant scope has now: no SetPolicy
// since, whatever it set, and no grant that changed what the scope reads.
func (e *Engine) inForce(d deferredCall) bool {
	if d.at == 0 {
		return false
	}
	was, now := d.rules, e.activeScope(d.scope, d.inherited...)
	return now.gen == was.gen || now.replaced == was.replaced && reflect.DeepEqual(now.rules(), was.rules())
}

// rules is what decides a call, of the snapshot.
func (a active) rules() []any {
	return []any{a.policy.Deny, a.policy.Ask, a.policy.Allow, a.policy.Default, a.grants, a.inherited}
}

// reread is what readAgain made of a waiting call.
type reread int

const (
	// asItWas: the rules it was decided under hold, or it is refused.
	asItWas reread = iota
	readAnew
	// unreadable: refused, but only because it could not be evaluated.
	unreadable
)

// readAgain is how the waiting call p, known as d, stands under the rules in
// force: refused, held or asked about, as refused and verdict.Held of the
// call it returns say, with args or, when nil, the call's own as the hooks
// and the claim now rewrite them. It is only ever stricter than d: an asked
// call stays asked, and a held one a person or a reviewer approved stays
// held though the rules ask. It has no hold, and remembers and reports
// nothing. A call the engine remembers is read in the grant scope it was
// decided in, any other in ctx's. The error is ctx's alone.
func (e *Engine) readAgain(ctx context.Context, runID string, p agentturn.PendingCall, d deferredCall, args json.RawMessage) (deferredCall, reread, error) {
	if d.refused != nil || e.inForce(d) {
		return d, asItWas, nil
	}
	known, was, shown := d.at != 0, d.verdict, d.info.Args
	if !known {
		d.scope, d.inherited = GrantScopeFromContext(ctx), inheritedScopes(ctx)
	}
	ctx = context.WithValue(ContextWithGrantScope(ctx, d.scope), inheritedScopesKey{}, d.inherited)
	switch {
	case args != nil:
	case p.MayHaveRun():
		args = pendingArgs(p)
	default:
		args = callArgs(p.Call)
	}
	name := p.Call.Name
	if p.Tool != nil {
		d.info.Tool = p.Tool
	} else if d.info.Tool == nil {
		d.info.Tool = e.sibling(ctx, name)
	}
	d.info.Call, d.info.Args, d.info.Batch, d.info.Index = p.Call, args, nil, -1
	d.rules = e.active(ctx)
	blocked := Verdict{RunID: runID, Turn: d.info.Turn, CallID: p.Call.CallID, Tool: name, Action: agentturn.Block, By: ByPolicy}
	v := blocked
	out, failed, open, err := e.evaluate(ctx, d.rules, d.info, &v)
	if cerr := ctx.Err(); cerr != nil {
		return d, unreadable, cerr
	}
	if err == nil && v.Action != agentturn.Block && d.info.Tool == nil && !e.noFacts && e.matchers[name].Subjects == nil {
		err = errNoTool
	}
	if err != nil {
		failed, v = true, blocked
		v.Reason = name + " call could not be evaluated: " + err.Error()
	}
	d.args = out.Args
	if p.MayHaveRun() {
		d.args = nil // it repeats a dispatch, with that dispatch's arguments
	} else if out.Args != nil {
		d.info.Args = out.Args
	}
	switch {
	case v.Action == agentturn.Block:
		v.By, v.Held = ByPolicy, was.Held
		no := v
		d.refused, v.Held, v.AtBound, v.Reason = &no, true, was.AtBound, deniedPrefix+v.Reason
	case was.Held && v.Action == agentturn.Allow:
		d.allowed, v.Held, v.Reason = v.Reason, true, heldPrefix+v.Reason
	case was.Held && d.decider() != ByPolicy, v.Action == agentturn.Allow:
		// Approved already, or a question only an answer settles.
		v = was
	default:
		// A reviewer may answer the ask it could answer before, in the same
		// words about the same arguments, as openAgain reads it.
		d.open = open && (d.open || !known) && v.Reason == was.Reason && sameArgs(d.info.Args, shown)
		v.JudgedBy, v.AtBound = was.JudgedBy, was.AtBound
	}
	if out.Note == "" && p.Decision != nil {
		out.Note = p.Decision.Note
	}
	v.Action = agentturn.Defer
	out.Action, out.Reason, out.By, out.Held, out.Subject = v.Action, v.Reason, v.By, v.Held, v.Subject
	d.verdict, d.decision = v, out
	if failed {
		return d, unreadable, nil
	}
	return d, readAnew, nil
}

// approval is the answer to a pending call somebody approved: a, or the
// policy's refusal when the rules in force deny what it would run. An
// approval without arguments is of those the call was last decided with,
// which it names when Resume would run others.
func (e *Engine) approval(ctx context.Context, runID string, p agentturn.PendingCall, a agentturn.Answer) (agentturn.Answer, error) {
	if p.Reason != agentturn.PendingDeferred && !p.MayHaveRun() {
		// Resume decides an undispatched call, and refuses an approval of
		// the others.
		return a, nil
	}
	d, _ := e.recall(runID, p)
	args := a.Args
	if args == nil {
		args = d.info.Args
	}
	now, _, err := e.readAgain(ctx, runID, p, d, args)
	if err != nil {
		return agentturn.Answer{}, err
	}
	if now.refused != nil {
		no := e.refuse(p, *now.refused, deniedText(p, now.refused.Reason), a.By == ByHuman || a.By == "")
		no.Terminate = a.Terminate
		return no, nil
	}
	if a.Args == nil && !sameArgs(args, pendingArgs(p)) {
		a.Args = args
	}
	return a, nil
}

// releaseHeld is the answer to a held call when the turn goes on: its
// approval, or its refusal when the rules in force no longer allow it. args
// are those it would run with, nil for its own.
func (e *Engine) releaseHeld(ctx context.Context, runID string, p agentturn.PendingCall, d deferredCall, args json.RawMessage) (agentturn.Answer, error) {
	now, _, err := e.readAgain(ctx, runID, p, d, args)
	switch {
	case err != nil:
		return agentturn.Answer{}, err
	case now.refused != nil:
		return e.refuse(p, *now.refused, deniedText(p, now.refused.Reason), false), nil
	case !now.verdict.Held:
		return e.refuse(p, notReleased(now.verdict), nowAsksText(p), false), nil
	}
	ans := agentturn.Approve(p.Call.CallID)
	if ans.Args = now.args; ans.Args == nil && !sameArgs(now.info.Args, pendingArgs(p)) {
		ans.Args = now.info.Args
	}
	// A hook's note on the call is the decision's, which the loop says
	// itself when the approval releases the call; on the answer it would
	// be said twice.
	return ans.WithBy(d.decider()).WithReason(releasedPrefix + d.allowed), nil
}

// notReleased is the verdict of a held call that now asks, as asks says.
func notReleased(asks Verdict) Verdict {
	asks.Action, asks.By, asks.Held, asks.Reason = agentturn.Block, ByPolicy, true, notReleasedPrefix+asks.Reason
	return asks
}

// keptRefusals is how many refusals the engine keeps the verdict of, the
// oldest dropped first.
const keptRefusals = 1024

// refusal is a call the rules in force stopped as it was to be released:
// the answer, the verdict to report once a resumed run takes it, and
// whether a person had approved the call.
type refusal struct {
	answer  agentturn.Answer
	verdict Verdict
	person  bool
}

// refuse is the policy's refusal of a waiting call. Its verdict is kept
// beside every other the call was given until [Engine.Resumed] reads the
// one resumed with: a front may release twice, or answer otherwise.
func (e *Engine) refuse(p agentturn.PendingCall, v Verdict, text string, person bool) agentturn.Answer {
	ans := agentturn.Output(openresponses.NewFunctionCallOutput(p.Call.CallID, text)).WithBy(ByPolicy).WithReason(v.Reason)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.refusals = slices.DeleteFunc(e.refusals, func(r refusal) bool {
		return r.verdict.RunID == v.RunID && sameAnswer(r.answer, ans)
	})
	e.refusals = append(e.refusals, refusal{answer: ans, verdict: v, person: person})
	if len(e.refusals) > keptRefusals {
		e.refusals = e.refusals[1:]
	}
	return ans
}

// refusalOf returns the refusal a is, of those given in the run.
func (e *Engine) refusalOf(runID string, a agentturn.Answer) (refusal, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.refusals {
		if r.verdict.RunID == runID && sameAnswer(r.answer, a) {
			return r, true
		}
	}
	return refusal{}, false
}

// dropRefusals drops the refusals given in run, but moves those of the calls
// in still to next. The caller holds e.mu.
func (e *Engine) dropRefusals(run, next string, still map[string]bool) {
	kept := e.refusals[:0]
	for _, r := range e.refusals {
		if r.verdict.RunID == run {
			if !still[r.answer.CallID] {
				continue
			}
			r.verdict.RunID = next
		}
		kept = append(kept, r)
	}
	clear(e.refusals[len(kept):])
	e.refusals = kept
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
		return cutOffText + " " + needsApprovalText
	}
	return asksNowText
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
// the tool the pending call carries or [WithTools] names. One that cannot be
// evaluated now, its hook or its claim failing or its tool not known yet, is
// returned as it was and is not remembered: Release decides it, and refuses
// it if it still cannot be. A call the engine remembers is decided in the
// grant scope it was decided in, any other in ctx's. A hook reads such a
// call with no Batch and Index -1, and one of another process with Turn 0,
// since the record does not say it here. Calls pending for another reason
// are returned as they are, and so is a call decided under rules that still
// hold, as it was decided.
//
// The host shows the person what Reopen returns and gives it to the
// agent, agentturn's SetPending or WithPending. Release of the end as it
// was works too: it approves with the arguments decided here. When ctx
// ends, Reopen returns its error and remembers nothing.
func (e *Engine) Reopen(ctx context.Context, end *agentturn.RunEnd) ([]agentturn.PendingCall, error) {
	if end == nil {
		return nil, nil
	}
	ctx = inRun(ctx, end.RunID)
	pending := slices.Clone(end.Pending)
	reopened := make(map[string]deferredCall, len(pending))
	for i, p := range pending {
		if p.Call == nil || p.Reason != agentturn.PendingDeferred || p.Ran != nil {
			continue
		}
		d, known := e.recall(end.RunID, p)
		now, how, err := e.readAgain(ctx, end.RunID, p, d, nil)
		if err != nil {
			return nil, err
		}
		if how == unreadable || how == asItWas && !known {
			continue
		}
		if how == readAnew {
			reopened[p.Call.CallID] = now
		}
		if !p.MayHaveRun() {
			pending[i].Args = now.args
		}
		pending[i].Decision = &now.decision
	}
	for id, d := range reopened {
		e.remember(end.RunID, id, d)
		// What Answers kept was about the call as it was.
		e.takeAnswered(end.RunID, id)
	}
	return pending, nil
}
