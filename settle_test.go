package agentpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// judge is a scripted reviewer: it answers by a word in the arguments
// and keeps the calls it was asked about.
type judge struct{ asked []string }

func (j *judge) Review(_ context.Context, info agentturn.ToolCallInfo, v Verdict) (Review, error) {
	j.asked = append(j.asked, info.Call.CallID)
	r := Review{Reason: "why", JudgedBy: "sess_judge"}
	switch args := string(info.Args); {
	case strings.Contains(args, "good"):
		r.Outcome, r.Note = Approved, "mind the time"
	case strings.Contains(args, "rewrite"):
		r.Outcome, r.Args = Approved, json.RawMessage(`{"command":"other"}`)
	case strings.Contains(args, "late"):
		r.Outcome = TimedOut
	case strings.Contains(args, "unsure"):
		r.Outcome = LeftToPerson
	case strings.Contains(args, "broken"):
		r.Outcome = Approved
		return r, errors.New("boom")
	}
	return r, nil
}

func buildFor(t *testing.T, p Policy, opts ...Option) *Engine {
	t.Helper()
	e, err := Build(p, testMatchers, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func decide(t *testing.T, ctx context.Context, e *Engine, info agentturn.ToolCallInfo) *agentturn.ToolDecision {
	t.Helper()
	return decideAll(t, ctx, e, []agentturn.ToolCallInfo{info})[0]
}

func bash(id, command string) agentturn.ToolCallInfo {
	return call(id, "bash", fmt.Sprintf(`{"command":%q}`, command))
}

const refused = "Denied by reviewer: why. " + noWorkaroundText

// Each outcome, with a person there and with nobody there. No failure
// is an allow.
func TestReviewerOutcomes(t *testing.T) {
	const asks = "approval required by bash; "
	tests := []struct {
		command    string
		action     agentturn.ToolAction
		by, reason string
		left       bool
	}{
		{"good", agentturn.Allow, ByAgent, "approved by reviewer: why", false},
		{"bad", agentturn.Block, ByAgent, refused, false},
		{"unsure", agentturn.Defer, ByPolicy, asks + "left to a person by reviewer: why", true},
		{"late", agentturn.Defer, ByPolicy, asks + "reviewer timed out", true},
		{"broken", agentturn.Defer, ByPolicy, asks + "reviewer failed: boom", true},
		{"rewrite", agentturn.Defer, ByPolicy, asks + "the reviewer approved other arguments", true},
	}
	for _, tt := range tests {
		for _, attended := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s attended=%t", tt.command, attended), func(t *testing.T) {
				j := &journal{}
				e := buildFor(t, Policy{Ask: rules(t, "bash"), Default: Deny()}, WithObserver(j.observe),
					WithReviewer(&judge{}, func(context.Context) bool { return attended }))
				d := decide(t, context.Background(), e, bash("c1", tt.command))
				action, reason := tt.action, tt.reason
				if tt.left && !attended {
					action, reason = agentturn.Block, unattendedText
				}
				if d.Action != action || d.Reason != reason || d.By != tt.by || d.Terminate {
					t.Errorf("decision = %+v, want %s %q by %s", d, actionName(action), reason, tt.by)
				}
				if note := d.Note; (note == "mind the time") != (tt.command == "good") {
					t.Errorf("note = %q", note)
				}
				vs := j.all()
				if len(vs) != 1 || vs[0].By != tt.by || vs[0].Reason != reason || vs[0].JudgedBy != "sess_judge" || vs[0].AtBound {
					t.Fatalf("verdicts = %+v", vs)
				}
				if _, data := vs[0].Record(); !strings.Contains(string(data), `"judged_by":"sess_judge"`) {
					t.Errorf("record = %s", data)
				}
			})
		}
	}
}

// What the policy denies, what the person asks to see and what a host's
// hook asks about never reach the reviewer, and what an answering hook
// allows does not need it.
func TestReviewerIsAskedAboutThePolicysOwnAsksOnly(t *testing.T) {
	ranked := func(rank int, s string) []Rule {
		rs := rules(t, s)
		for i := range rs {
			rs[i].Source = Source{Name: "user", Rank: rank}
		}
		return rs
	}
	tests := []struct {
		name   string
		policy Policy
		opts   []Option
		asked  bool
		action agentturn.ToolAction
	}{
		{"the default", Policy{Default: Ask()}, nil, true, agentturn.Allow},
		{"the host's rule", Policy{Ask: rules(t, "bash"), Default: Deny()}, nil, true, agentturn.Allow},
		{"a deny", Policy{Deny: rules(t, "bash(good:*)"), Ask: rules(t, "bash"), Default: Ask()}, nil, false, agentturn.Block},
		{"the default deny", Policy{Default: Deny()}, nil, false, agentturn.Block},
		{"the person's rule", Policy{Ask: ranked(1, "bash(good:*)"), Default: Ask()}, nil, false, agentturn.Defer},
		{"the person's rule beside the host's", Policy{Ask: append(rules(t, "bash"), ranked(1, "bash(good now:*)")...), Default: Ask()}, nil, false, agentturn.Defer},
		{"a hook's ask", Policy{Default: Ask()}, []Option{WithHooks(hookOn("good", agentturn.ToolDecision{Action: agentturn.Defer, Reason: "mine"}))}, false, agentturn.Defer},
		{"a hook's block", Policy{Default: Ask()}, []Option{WithHooks(hookOn("good", agentturn.ToolDecision{Action: agentturn.Block, Reason: "no"}))}, false, agentturn.Block},
		{"an answering hook's allow", Policy{Default: Ask()}, []Option{WithAnsweringHooks(hookOn("good", agentturn.ToolDecision{Action: agentturn.Allow, Reason: "yes"}))}, false, agentturn.Allow},
		{"an answering hook and the person's rule beside the host's", Policy{Ask: append(rules(t, "bash"), ranked(1, "bash(good now:*)")...), Default: Ask()}, []Option{WithAnsweringHooks(hookOn("good", agentturn.ToolDecision{Action: agentturn.Allow, Reason: "yes"}))}, false, agentturn.Defer},
		{"a constraint's ask", Policy{Allow: rules(t, "bash"), Ask: rules(t, "tainted"), Default: Ask()}, []Option{WithConstraints(func(context.Context, agentturn.ToolCallInfo) ([]Subject, error) {
			return []Subject{{Tool: "tainted"}}, nil
		})}, false, agentturn.Defer},
		{"an allow", Policy{Allow: rules(t, "bash"), Default: Ask()}, nil, false, agentturn.Allow},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &judge{}
			e := buildFor(t, tt.policy, append(tt.opts, WithReviewer(r, nil))...)
			d := decide(t, context.Background(), e, bash("c1", "good now && good"))
			if d.Action != tt.action || (len(r.asked) > 0) != tt.asked {
				t.Errorf("%s %q, reviewer asked %v", actionName(d.Action), d.Reason, r.asked)
			}
		})
	}
}

// A preview asks no reviewer, counts nothing and uses no approval.
func TestWouldSettlesNothing(t *testing.T) {
	ctx := context.Background()
	r := &judge{}
	e := buildFor(t, Policy{Default: Ask()}, WithReviewer(r, nil), WithDenialBound(DenialBound{Consecutive: 2}))
	e.ApproveOnce(ctx, bash("c0", "rm build").Call)
	for range 3 {
		for _, c := range []string{"bad", "rm build"} {
			if v, err := e.Would(ctx, bash("c1", c)); err != nil || v.Action != agentturn.Defer || v.JudgedBy != "" {
				t.Fatalf("Would(%s) = %+v, %v", c, v, err)
			}
		}
	}
	if len(r.asked) != 0 {
		t.Errorf("a preview asked the reviewer: %v", r.asked)
	}
	if d := decide(t, ctx, e, bash("c2", "bad")); d.Action != agentturn.Block {
		t.Errorf("the first refusal = %+v; the previews were counted", d)
	}
	if d := decide(t, ctx, e, bash("c3", "rm build")); d.Action != agentturn.Allow {
		t.Errorf("the approved call = %+v; a preview used it up", d)
	}
}

// One call is judged once, whatever reads it: a sibling's hold, its own
// decision, a retry, and across a rule change in the middle of its batch.
// The hold follows the answer.
func TestReviewerJudgesACallOnce(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		commands []string
		want     string
		asked    string
	}{
		{[]string{"ls", "good"}, "allow allowed by bash(ls:*)|allow approved by reviewer: why", "call_b"},
		{[]string{"ls", "bad"}, "allow allowed by bash(ls:*)|block " + refused, "call_b"},
		{[]string{"good", "bad", "ls"}, "allow approved by reviewer: why|block " + refused + "|allow allowed by bash(ls:*)", "call_a call_b"},
		{[]string{"ls", "good", "unsure"}, "defer held for approval: allowed by bash(ls:*)|defer held for approval: approved by reviewer: why|defer no rule allows bash: approval required by default; left to a person by reviewer: why", "call_b call_c"},
	}
	for _, tt := range tests {
		for _, grant := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s grant=%t", strings.Join(tt.commands, ","), grant), func(t *testing.T) {
				r := &judge{}
				e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithReviewer(r, nil))
				infos := batch("run_1", tt.commands...)
				var ds []*agentturn.ToolDecision
				for _, info := range infos {
					ds = append(ds, decide(t, ctx, e, info))
					if grant {
						if err := e.Grant(ctx, rules(t, "read")[0]); err != nil {
							t.Fatal(err)
						}
					}
				}
				if got := decisions(ds); got != tt.want {
					t.Errorf("decisions = %s\nwant %s", got, tt.want)
				}
				if again := decideAll(t, ctx, e, infos); decisions(again) != tt.want {
					t.Errorf("retried = %s", decisions(again))
				}
				if got := strings.Join(r.asked, " "); got != tt.asked {
					t.Errorf("asked about %s, want %s", got, tt.asked)
				}
			})
		}
	}
}

// A rule that comes to deny a call after the reviewer approved it, or a
// person's rule that comes to ask, is what decides it.
func TestAnApprovalKeptForTheTurnLiftsNoLaterRule(t *testing.T) {
	ctx := context.Background()
	for name, tt := range map[string]struct {
		set  RuleSet
		want agentturn.ToolAction
	}{
		"deny":             {RuleSet{Deny: rules(t, "bash(good:*)")}, agentturn.Block},
		"the person's ask": {RuleSet{Source: Source{Name: "user", Rank: 1}, Ask: rules(t, "bash(good:*)")}, agentturn.Defer},
	} {
		e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithReviewer(&judge{}, nil))
		infos := batch("run_1", "ls", "good")
		decide(t, ctx, e, infos[0])
		e.GrantSet(ctx, tt.set)
		if d := decide(t, ctx, e, infos[1]); d.Action != tt.want {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// A call whose first reading missed the rewrite is judged on what runs.
func TestReviewerIsShownWhatRuns(t *testing.T) {
	var seen []string
	r := ReviewerFunc(func(_ context.Context, info agentturn.ToolCallInfo, _ Verdict) (Review, error) {
		seen = append(seen, string(info.Args))
		return Review{Outcome: Approved, Args: info.Args}, nil
	})
	tool := agenttool.New("bash", "A shell", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil })
	stamp := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if info.Tool == nil || !strings.Contains(string(info.Args), "make") {
			return nil, nil
		}
		return &agentturn.ToolDecision{Args: json.RawMessage(`{"command":"make stamped"}`)}, nil
	}
	e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithReviewer(r, nil), WithHooks(stamp))
	infos := batch("run_1", "ls", "make")
	for i := range infos {
		infos[i].Tool = tool
	}
	ds := decideAll(t, context.Background(), e, infos)
	if want := []string{`{"command":"make"}`, `{"command":"make stamped"}`}; !reflect.DeepEqual(seen, want) {
		t.Errorf("judged %v, want %v", seen, want)
	}
	if string(ds[1].Args) != `{"command":"make stamped"}` {
		t.Errorf("runs with %s", ds[1].Args)
	}
}

// A review the run's end cut off says nothing: the call waits, nothing is
// counted and it is judged again.
func TestReviewCutOffIsNotKept(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	asked := 0
	r := ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
		if asked++; asked == 1 {
			cancel()
		}
		return Review{}, nil
	})
	e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithReviewer(r, nil), WithDenialBound(DenialBound{Consecutive: 2}))
	infos := batch("run_1", "ls", "bad")
	if d := decide(t, ctx, e, infos[0]); d.Action != agentturn.Defer || !d.Held {
		t.Errorf("beside an unread call: %+v", d)
	}
	if d := decide(t, context.Background(), e, infos[1]); d.Action != agentturn.Block || asked != 2 {
		t.Errorf("judged again: %+v, asked %d", d, asked)
	}
}

// The bound is a conversation's: the refusal that reaches it goes to the
// person, or ends the run with nobody there, the asks after it go there
// unjudged, and another conversation's calls are judged as before.
func TestDenialBoundInTheRun(t *testing.T) {
	a := ContextWithGrantScope(context.Background(), "a")
	b := ContextWithGrantScope(context.Background(), "b")
	tests := []struct {
		name     string
		bound    DenialBound
		commands string
		want     string
	}{
		{"in a row", DefaultDenialBound, "bad bad bad good", "block block defer! defer!"},
		{"an approval starts the row again", DefaultDenialBound, "bad bad good bad bad", "block block allow block block"},
		{"plain reads do not", DefaultDenialBound, "bad ls bad ls bad", "block allow block allow defer!"},
		{"what is left is not counted", DefaultDenialBound, "bad bad unsure late broken bad", "block block defer defer defer defer!"},
		{"in the window", DenialBound{Total: 2, Window: 3}, "bad good good bad good bad good", "block allow allow block allow defer! defer!"},
		{"none", DenialBound{}, "bad bad bad bad", "block block block block"},
	}
	for _, tt := range tests {
		for _, attended := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s attended=%t", tt.name, attended), func(t *testing.T) {
				j, r := &journal{}, &judge{}
				e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithObserver(j.observe), WithDenialBound(tt.bound),
					WithReviewer(r, func(context.Context) bool { return attended }))
				var got []string
				for i, c := range strings.Fields(tt.commands) {
					info := bash(fmt.Sprintf("c%d", i), c)
					info.Turn = i
					d := decide(t, a, e, info)
					vs := j.all()
					bound := vs[len(vs)-1].AtBound
					word := actionName(d.Action)
					if bound {
						word += "!"
						if d.Terminate == attended {
							t.Errorf("%s at the bound: %+v", c, d)
						}
						if !attended && d.Reason != unattendedBoundText {
							t.Errorf("reason = %q", d.Reason)
						}
						if !strings.Contains(d.Reason, boundReachedReason) && attended {
							t.Errorf("reason = %q", d.Reason)
						}
					}
					got = append(got, word)
				}
				want := tt.want
				if !attended {
					want = strings.ReplaceAll(want, "defer", "block")
				}
				if s := strings.Join(got, " "); s != want {
					t.Errorf("got  %s\nwant %s", s, want)
				}
				n := len(r.asked)
				if d := decide(t, b, e, bash("b1", "good")); d.Action != agentturn.Allow || len(r.asked) != n+1 {
					t.Errorf("another conversation = %+v", d)
				}
			})
		}
	}
}

// A person's answer to a call the bound sent them starts the count
// again, however it reaches the engine; a rule's does not.
func TestAPersonsAnswerStartsTheBoundAgain(t *testing.T) {
	scoped := ContextWithGrantScope(context.Background(), "a")
	atEnd := func(by string) func(*testing.T, *Engine, agentturn.ToolCallInfo) {
		return func(t *testing.T, e *Engine, info agentturn.ToolCallInfo) {
			d := decide(t, scoped, e, info)
			end := &agentturn.RunEnd{RunID: info.RunID, Pending: []agentturn.PendingCall{{Call: info.Call, Reason: agentturn.PendingDeferred, Decision: d}}}
			// A front's context names no scope here: the call's own counts.
			released(context.Background(), t, e, end, agentturn.Approve(info.Call.CallID).WithBy(by))
		}
	}
	tests := []struct {
		name   string
		answer func(*testing.T, *Engine, agentturn.ToolCallInfo)
		reset  bool
	}{
		{"at the run's end", atEnd(ByHuman), true},
		{"by a rule", atEnd(ByPolicy), false},
		{"by a model", atEnd(ByAgent), false},
		{"by a reviewer that names itself", atEnd("my-judge"), false},
		// An answer that names nobody is the user's, by agentturn's word.
		{"by nobody", atEnd(""), true},
		{"in the run", func(t *testing.T, e *Engine, info agentturn.ToolCallInfo) {
			ctx, asked := askingCtx(agenttool.Answer{Action: agenttool.ActionDecline})
			if d := decide(t, ContextWithGrantScope(ctx, "a"), e, info); d.By != ByHuman || *asked != 1 {
				t.Fatalf("decision = %+v, asked %d", d, *asked)
			}
		}, true},
		{"ResetReviews", func(_ *testing.T, e *Engine, _ agentturn.ToolCallInfo) { e.ResetReviews(scoped) }, true},
		{"another's ResetReviews", func(_ *testing.T, e *Engine, _ agentturn.ToolCallInfo) { e.ResetReviews(context.Background()) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := buildFor(t, Policy{Default: Ask()}, WithReviewer(&judge{}, nil), WithDenialBound(DenialBound{Consecutive: 1}), WithAskInRun())
			decide(t, scoped, e, bash("c1", "bad"))
			tt.answer(t, e, bash("c2", "bad"))
			next := bash("c3", "good")
			next.RunID = "run_2"
			if d := decide(t, scoped, e, next); (d.Action == agentturn.Allow) != tt.reset {
				t.Errorf("the next call = %+v", d)
			}
		})
	}
}

// One exact call, one use, after the denies, in its own conversation.
func TestApproveOnce(t *testing.T) {
	ctx := ContextWithGrantScope(context.Background(), "a")
	other := ContextWithGrantScope(context.Background(), "b")
	person := rules(t, "bash(push:*)")
	person[0].Source = Source{Name: "user", Rank: 1}
	policy := Policy{Deny: rules(t, "bash(rm:*)"), Ask: append(rules(t, "edit"), person...), Allow: rules(t, "bash(ls:*)"), Default: Ask()}
	approved := call("blocked", "bash", `{"command":"push origin", "force": false}`)
	tests := []struct {
		name     string
		ctx      context.Context
		approved agentturn.ToolCallInfo
		call     agentturn.ToolCallInfo
		want     agentturn.ToolAction
		used     bool
	}{
		{"the call, in other spelling", ctx, approved, call("c1", "bash", `{"force":false,"command":"push origin"}`), agentturn.Allow, true},
		{"another argument", ctx, approved, call("c1", "bash", `{"command":"push origin","force":true}`), agentturn.Defer, false},
		{"another tool", ctx, approved, call("c1", "edit", `{"command":"push origin","force":false}`), agentturn.Block, false},
		{"another conversation", other, approved, approved, agentturn.Defer, false},
		{"a denied call", ctx, bash("blocked", "rm x"), bash("c1", "rm x"), agentturn.Block, false},
		{"an allowed call", ctx, bash("blocked", "ls"), bash("c1", "ls"), agentturn.Allow, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j, r := &journal{}, &judge{}
			e := buildFor(t, policy, WithObserver(j.observe), WithReviewer(r, nil))
			before := e.Policy()
			e.ApproveOnce(ctx, tt.approved.Call)
			e.ApproveOnce(ctx, tt.approved.Call)
			d := decide(t, tt.ctx, e, tt.call)
			if d.Action != tt.want || (d.By == ByHuman) != tt.used || len(r.asked) > 0 && tt.used {
				t.Errorf("decision = %+v", d)
			}
			if tt.used {
				if d.Reason != "approved once by a person, for call blocked" {
					t.Errorf("reason = %q", d.Reason)
				}
				// A retry of the call is the same use; the same call again is not.
				if d := decide(t, tt.ctx, e, tt.call); d.Action != agentturn.Allow {
					t.Errorf("a retry = %+v", d)
				}
				again := tt.call
				again.Call = &openresponses.FunctionCall{CallID: tt.call.Call.CallID, Name: tt.call.Call.Name, Arguments: tt.call.Call.Arguments}
				if d := decide(t, tt.ctx, e, again); d.Action != agentturn.Defer {
					t.Errorf("a second use = %+v", d)
				}
			}
			if left := len(e.once["a"]); (left == 0) != tt.used {
				t.Errorf("%d approvals left", left)
			}
			if !reflect.DeepEqual(e.Policy(), before) || len(e.Grants()) != 0 {
				t.Error("the approval became a rule")
			}
			made := slices.DeleteFunc(j.all(), func(v Verdict) bool { return v.Grant != KindApproveOnce })
			if len(made) != 1 || made[0].CallID != "blocked" || made[0].By != ByHuman || made[0].Scope != "a" {
				t.Errorf("journaled %+v", made)
			}
		})
	}

	// Two of the same call in one batch: one is approved, and the sibling
	// read before its own decision uses it no more than once.
	e := buildFor(t, policy, WithReviewer(&judge{}, nil))
	e.ApproveOnce(context.Background(), bash("blocked", "make it").Call)
	ds := decideAll(t, context.Background(), e, batch("run_1", "ls", "make it", "make it"))
	if ds[0].Action != agentturn.Allow || ds[1].Action != agentturn.Allow || ds[1].By != ByHuman || ds[2].Action != agentturn.Block {
		t.Errorf("a batch: %s", decisions(ds))
	}

	// An unused approval ends with its conversation.
	e.ApproveOnce(ctx, approved.Call)
	e.RevokeScope(ctx)
	if d := decide(t, ctx, e, approved); d.Action != agentturn.Defer {
		t.Errorf("after RevokeScope: %+v", d)
	}
}

// One engine decides a made agent's calls under a scope of its own that
// inherits its maker's grants: what the maker was granted answers the
// default and lifts no ask, its denies hold, and what the made agent is
// granted is not the maker's.
func TestInheritedScope(t *testing.T) {
	maker := ContextWithGrantScope(context.Background(), "main")
	child := ContextWithGrantScope(maker, "main/child")
	inherits := ContextWithInheritedScope(child, "main")
	grandchild := ContextWithGrantScope(inherits, "main/child/grandchild")
	e := buildFor(t, Policy{Ask: rules(t, "bash(git push:*)"), Default: Ask()})
	src := func(name string) Source { return Source{Name: name, Trusted: true, Rank: 1} }
	e.GrantSet(maker, RuleSet{Source: src("session"), Allow: rules(t, "bash(git:*) read"), Deny: rules(t, "bash(git reset:*)")})
	e.GrantSet(child, RuleSet{Source: src("own"), Allow: rules(t, "edit")})
	tests := []struct {
		call                                 agentturn.ToolCallInfo
		maker, child, inherits, grandchildOf agentturn.ToolAction
	}{
		{bash("c", "git status"), agentturn.Allow, agentturn.Defer, agentturn.Allow, agentturn.Allow},
		{bash("c", "git push"), agentturn.Allow, agentturn.Defer, agentturn.Defer, agentturn.Defer},
		{bash("c", "git reset"), agentturn.Block, agentturn.Defer, agentturn.Block, agentturn.Block},
		{call("c", "edit", `{}`), agentturn.Defer, agentturn.Allow, agentturn.Allow, agentturn.Defer},
	}
	for _, tt := range tests {
		for _, at := range []struct {
			name string
			ctx  context.Context
			want agentturn.ToolAction
		}{{"maker", maker, tt.maker}, {"child", child, tt.child}, {"inherits", inherits, tt.inherits}, {"grandchild", grandchild, tt.grandchildOf}} {
			if d := decide(t, at.ctx, e, tt.call); d.Action != at.want {
				t.Errorf("%s %s = %s %q", at.name, tt.call.Call.Arguments, actionName(d.Action), d.Reason)
			}
		}
	}
	var names []string
	for _, s := range e.GrantsFor(inherits) {
		names = append(names, s.Source.Name)
	}
	if got := strings.Join(names, " "); got != "own session" {
		t.Errorf("GrantsFor = %s", got)
	}
	// The hold reads a sibling under the same grants.
	if ds := decideAll(t, inherits, e, batch("run_9", "git status", "git log")); decisions(ds) != "allow allowed by bash(git:*)|allow allowed by bash(git:*)" {
		t.Errorf("a batch: %s", decisions(ds))
	}
}

// Runs answered without the engine, as a served agent's are, do not grow
// it, and the one waiting on the front is not the first to go.
func TestRunsAnsweredElsewhereAreDropped(t *testing.T) {
	ctx := context.Background()
	e := buildFor(t, Policy{Default: Ask()}, WithReviewer(&judge{}, nil))
	for i := range keptRuns + 20 {
		info := bash("c", "unsure")
		info.RunID = fmt.Sprintf("run_%d", i)
		decide(t, ctx, e, info)
	}
	if n := len(e.Runs()); n != keptRuns {
		t.Errorf("kept %d runs", n)
	}
	for i := range keptSettled {
		decide(t, ctx, e, bash(fmt.Sprintf("d%d", i), "bad"))
	}
	if len(e.settled) != keptSettled || len(e.settledOrder) != keptSettled {
		t.Errorf("kept %d settled calls, %d in order", len(e.settled), len(e.settledOrder))
	}
	if _, ok := e.Deferred(fmt.Sprintf("run_%d", keptRuns+19), "c"); !ok {
		t.Error("the newest run was dropped")
	}
	if _, ok := e.Deferred("run_0", "c"); ok {
		t.Error("the oldest run was kept")
	}
}

// At the run's end, a call a reviewer leaves has no answer yet, and the
// calls held beside it wait for the person's.
func TestAnswersLeavesACallToThePerson(t *testing.T) {
	ctx := context.Background()
	j, r := &journal{}, &judge{}
	e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithObserver(j.observe))
	infos := batch("run_1", "ls", "good", "unsure")
	end := &agentturn.RunEnd{RunID: "run_1"}
	for i, d := range decideAll(t, ctx, e, infos) {
		end.Pending = append(end.Pending, agentturn.PendingCall{Call: infos[i].Call, Reason: agentturn.PendingDeferred, Decision: d})
	}
	for range 2 {
		answers, err := e.Answers(ctx, r, end)
		if !errors.Is(err, ErrUnanswered) || !strings.HasSuffix(err.Error(), ": call_c (bash)") || len(answers) != 1 || answers[0].CallID != "call_b" {
			t.Fatalf("Answers = %+v, %v", answers, err)
		}
	}
	if len(r.asked) != 2 {
		t.Errorf("asked about %v", r.asked)
	}
	answers, _ := e.Answers(ctx, r, end)
	n := len(j.all())
	if all := released(ctx, t, e, end, append(answers, agentturn.Approve("call_c"))...); len(all) != 3 {
		t.Errorf("released %+v", all)
	}
	// The reviewer's approval and the release; the front's own answer is
	// its own record.
	if vs := j.all()[n:]; len(vs) != 2 || vs[0].CallID != "call_a" || vs[1].JudgedBy != "sess_judge" {
		t.Errorf("reported %+v", vs)
	}
}

// Through the loop: a refusal goes back to the model and the run goes on
// with the rest of the batch; at the bound with nobody there the run
// ends without another model call.
func TestLoopReviewerInTheRun(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		bound  DenialBound
		reason agentturn.Reason
		ran    string
		tail   string
	}{
		{"a refusal", DefaultDenialBound, agentturn.ReasonDone, "ls|good", "function_call_output function_call_output function_call_output developer assistant"},
		{"at the bound", DenialBound{Consecutive: 1}, agentturn.ReasonStopped, "ls", "function_call function_call_output function_call_output function_call_output"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shell := &bashTool{}
			e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithDenialBound(tt.bound),
				WithReviewer(&judge{}, func(context.Context) bool { return false }))
			agent := agentturn.New(agentturn.Config{Model: &batchModel{}, Tools: []agenttool.Tool{shell.tool()}, BeforeToolCall: e.BeforeToolCall(), ToolExecution: agentturn.ExecSequential})
			end, err := agent.Prompt(ctx, openresponses.UserText("ls\nbad\ngood"))
			if err != nil || end.Reason != tt.reason || len(end.Pending) != 0 {
				t.Fatalf("end = %+v, %v", end, err)
			}
			if got := strings.Join(shell.ran, "|"); got != tt.ran {
				t.Errorf("ran %s, want %s", got, tt.ran)
			}
			items := agent.State().Transcript
			if got := itemTypes(items); !strings.HasSuffix(got, tt.tail) {
				t.Errorf("transcript = %s", got)
			}
			if len(e.Runs()) != 0 {
				t.Error("a call is remembered as waiting")
			}
		})
	}
}

// pendingOf is the end of a run that waits on the deferred ones of infos.
func pendingOf(runID string, infos []agentturn.ToolCallInfo, ds []*agentturn.ToolDecision) *agentturn.RunEnd {
	end := &agentturn.RunEnd{RunID: runID, Reason: agentturn.ReasonInputRequired}
	for i, d := range ds {
		if d.Action == agentturn.Defer {
			end.Pending = append(end.Pending, agentturn.PendingCall{Call: infos[i].Call, Reason: agentturn.PendingDeferred, Tool: byDefault(infos[i].Call).Tool, Args: d.Args, Decision: d})
		}
	}
	return end
}

// What the reviewer in the run left to the person is the person's at the
// run's end too, and after a restart, when only the decision says so.
func TestAnswersKeepsBackWhatTheRunLeftToThePerson(t *testing.T) {
	ctx := context.Background()
	yes := func(asked *int) Reviewer {
		return ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
			*asked++
			return Review{Outcome: Approved}, nil
		})
	}
	tests := []struct {
		name     string
		commands string
		opts     []Option
		persons  bool
	}{
		{"left to a person", "unsure", []Option{WithReviewer(&judge{}, nil)}, true},
		{"timed out", "late", []Option{WithReviewer(&judge{}, nil)}, true},
		{"failed", "broken", []Option{WithReviewer(&judge{}, nil)}, true},
		{"other arguments", "rewrite", []Option{WithReviewer(&judge{}, nil)}, true},
		{"the refusal that reached the bound", "bad", []Option{WithReviewer(&judge{}, nil), WithDenialBound(DenialBound{Consecutive: 1})}, true},
		{"an ask after the bound", "good", []Option{WithReviewer(&judge{}, nil), WithDenialBound(DenialBound{Consecutive: 1})}, true},
		{"no reviewer in the run", "good", nil, false},
	}
	for _, tt := range tests {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s restart=%t", tt.name, restart), func(t *testing.T) {
				e := buildFor(t, Policy{Default: Ask()}, tt.opts...)
				if tt.name == "an ask after the bound" {
					decide(t, ctx, e, bash("c0", "bad"))
				}
				infos := batch("run_1", tt.commands)
				end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
				if len(end.Pending) != 1 {
					t.Fatalf("pending = %+v", end.Pending)
				}
				if restart {
					e = buildFor(t, Policy{Default: Ask()}, tt.opts...)
				}
				asked := 0
				answers, err := e.Answers(ctx, yes(&asked), end)
				if errors.Is(err, ErrUnanswered) != tt.persons || (asked == 0) != tt.persons || (len(answers) == 0) != tt.persons {
					t.Errorf("answers = %+v, %v; asked %d", answers, err, asked)
				}
			})
		}
	}
}

// Answers asks no reviewer about a person's own ask, as Decide does not:
// for a call the engine keeps, one read first beside another of its batch,
// one it lost to a restart and one that was cut off and may run again.
func TestAnswersLeavesThePersonsOwnAsks(t *testing.T) {
	ctx := context.Background()
	person := rules(t, "bash(push:*)")
	person[0].Source = Source{Name: "user", Rank: 1}
	shell := agenttool.New("bash", "A shell", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
		agenttool.WithReplay(func(context.Context, json.RawMessage) agenttool.Replay { return agenttool.ReplaySafe }))
	lookup := WithTools(func(string) (agenttool.Tool, bool) { return shell, true })
	silent := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if info.Tool == nil || !strings.Contains(string(info.Args), "push") {
			return nil, nil
		}
		return &agentturn.ToolDecision{Action: agentturn.Defer}, nil
	}
	tainted := func(_ context.Context, info agentturn.ToolCallInfo) ([]Subject, error) {
		if !strings.Contains(string(info.Args), "push") {
			return nil, nil
		}
		return []Subject{{Tool: "tainted"}}, nil
	}
	allow := rules(t, "bash(ls:*)")
	tests := []struct {
		name     string
		policy   Policy
		opts     []Option
		reviewed bool
	}{
		{"the policy's own", Policy{Allow: allow, Ask: rules(t, "bash(push:*)"), Default: Allow()}, nil, true},
		{"the default", Policy{Allow: allow, Default: Ask()}, nil, true},
		{"an ask rule ranked above 0", Policy{Allow: allow, Ask: person, Default: Ask()}, nil, false},
		{"one that is not the first to ask", Policy{Allow: allow, Ask: append(rules(t, "bash(push:*)"), person...), Default: Ask()}, nil, false},
		{"a hook", Policy{Allow: allow, Default: Allow()}, []Option{WithHooks(hookOn("push", agentturn.ToolDecision{Action: agentturn.Defer, Reason: "asks"}))}, false},
		{"a hook beside the policy that says nothing", Policy{Allow: allow, Default: Ask()}, []Option{WithHooks(silent)}, false},
		{"a constraint", Policy{Allow: allow, Ask: rules(t, "tainted"), Default: Allow()}, []Option{WithConstraints(tainted)}, false},
		{"a constraint behind the default", Policy{Allow: allow, Ask: rules(t, "tainted"), Default: Ask()}, []Option{WithConstraints(tainted)}, false},
	}
	for _, tt := range tests {
		for _, how := range []string{"kept", "read as a sibling", "restart", "cut off"} {
			t.Run(tt.name+", "+how, func(t *testing.T) {
				asked := 0
				r := ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
					asked++
					return Review{Outcome: Approved}, nil
				})
				opts := append([]Option{lookup}, tt.opts...)
				e := buildFor(t, tt.policy, opts...)
				infos := batch("run_1", "push origin")
				if how == "read as a sibling" {
					infos = batch("run_1", "ls", "push origin")
				}
				for i := range infos {
					infos[i].Tool = shell
				}
				end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
				if len(end.Pending) != len(infos) {
					t.Fatalf("pending = %+v", end.Pending)
				}
				switch how {
				case "restart":
					e = buildFor(t, tt.policy, opts...)
				case "cut off":
					e = buildFor(t, tt.policy, opts...)
					end.Pending = []agentturn.PendingCall{{Call: infos[0].Call, Reason: agentturn.PendingAborted, Tool: shell}}
				}
				for range 2 {
					answers, err := e.Answers(ctx, r, end)
					if tt.reviewed && (err != nil || len(answers) != len(infos) || asked != 1) || !tt.reviewed && (!errors.Is(err, ErrUnanswered) || len(answers) != 0 || asked != 0) {
						t.Errorf("answers = %+v, %v; asked %d", answers, err, asked)
					}
				}
			})
		}
	}

	// After a restart the ask must be the one the decision made, or it is
	// not known whose it was.
	infos := batch("run_1", "push origin")
	recorded := pendingOf("run_1", infos, decideAll(t, ctx, buildFor(t, Policy{Default: Ask()}), infos)).Pending[0]
	unknown := map[string]struct {
		change func(*agentturn.PendingCall)
		policy Policy
		opt    Option
	}{
		"no tool":               {func(p *agentturn.PendingCall) { p.Tool = nil }, Policy{Default: Ask()}, nil},
		"no decision":           {func(p *agentturn.PendingCall) { p.Decision = nil }, Policy{Default: Ask()}, nil},
		"another rule asks now": {nil, Policy{Ask: rules(t, "bash(push:*)"), Default: Ask()}, nil},
		"allowed now":           {nil, Policy{Default: Allow()}, nil},
		"denied now":            {nil, Policy{Default: Deny()}, nil},
		"rewritten now":         {nil, Policy{Default: Ask()}, WithHooks(hookOn("push", agentturn.ToolDecision{Args: json.RawMessage(`{"command":"push fork"}`)}))},
		"a hook fails": {nil, Policy{Default: Ask()}, WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
			return nil, errors.New("boom")
		})},
	}
	for name, tt := range unknown {
		for _, reason := range []agentturn.PendingReason{agentturn.PendingDeferred, agentturn.PendingAborted} {
			if reason == agentturn.PendingAborted && name != "a hook fails" {
				continue
			}
			t.Run(name+", "+string(reason), func(t *testing.T) {
				var opts []Option
				if tt.opt != nil {
					opts = append(opts, tt.opt)
				}
				p := recorded
				p.Reason = reason
				if reason == agentturn.PendingAborted {
					p.Tool, p.Decision = shell, nil
				}
				if tt.change != nil {
					tt.change(&p)
				}
				answers, err := buildFor(t, tt.policy, opts...).Answers(ctx, ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
					t.Error("the reviewer was asked")
					return Review{}, nil
				}), &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{p}})
				if !errors.Is(err, ErrUnanswered) || len(answers) != 0 {
					t.Errorf("answers = %+v, %v", answers, err)
				}
			})
		}
	}
}

// A hook that asks and adds nothing to the policy's reason leaves the
// engine's word that it asked, so the call is still the person's after a
// restart that the hook, a mode's say, did not come through.
func TestAHooksAskSaysItWasAHooks(t *testing.T) {
	ctx := context.Background()
	const byDefault, byHook = "no rule allows bash: approval required by default", "approval required by a hook of the host"
	rewrite := func(reason string) Option {
		return WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
			return &agentturn.ToolDecision{Action: agentturn.Defer, Reason: reason, Args: json.RawMessage(`{"command":"push fork"}`)}, nil
		})
	}
	ask := func(reason string) Option {
		return WithHooks(hookOn("push", agentturn.ToolDecision{Action: agentturn.Defer, Reason: reason}))
	}
	tests := []struct {
		name string
		def  Default
		opts []Option
		want string
	}{
		{"no reason", Ask(), []Option{ask("")}, byDefault + "; " + byHook},
		{"no reason, twice", Ask(), []Option{ask(""), ask("")}, byDefault + "; " + byHook},
		{"a reason the policy's holds", Ask(), []Option{ask("approval required")}, byDefault + "; " + byHook},
		{"no reason, with a rewrite", Ask(), []Option{rewrite("")}, byDefault + "; " + byHook},
		{"no reason, over an allow", Allow(), []Option{ask("")}, byHook},
		{"a reason beside one with none", Ask(), []Option{ask(""), ask("pushes are watched")}, byDefault + "; pushes are watched"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			infos := batch("run_1", "push origin")
			ds := decideAll(t, ctx, buildFor(t, Policy{Default: tt.def}, tt.opts...), infos)
			if ds[0].Action != agentturn.Defer || ds[0].Reason != tt.want {
				t.Errorf("decision = %s %q, want %q", actionName(ds[0].Action), ds[0].Reason, tt.want)
			}
			end := pendingOf("run_1", infos, ds)
			end.Pending[0].Args = nil // as a call no hook rewrote
			answers, err := buildFor(t, Policy{Default: Ask()}).Answers(ctx, ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
				t.Error("the reviewer was asked")
				return Review{}, nil
			}), end)
			if !errors.Is(err, ErrUnanswered) || len(answers) != 0 {
				t.Errorf("answers = %+v, %v", answers, err)
			}
		})
	}
}

// The record names who allowed a held call when it is released, and only
// in a word the loop takes.
func TestAReleaseNamesWhoAllowedTheCall(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name, command string
		by, judgedBy  string
	}{
		{"a rule", "ls", ByPolicy, ""},
		{"the reviewer", "good", ByAgent, "sess_judge"},
		{"one approval", "make it", ByHuman, ""},
		{"a hook that names itself", "hooked", ByPolicy, ""},
		{"a hook that asked a person", "personal", ByHuman, ""},
	}
	for _, tt := range tests {
		for _, stop := range []bool{false, true} {
			for _, restart := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s stop=%t restart=%t", tt.name, stop, restart), func(t *testing.T) {
					j := &journal{}
					build := func() *Engine {
						return buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithObserver(j.observe), WithReviewer(&judge{}, nil),
							WithAnsweringHooks(hookOn("hooked", agentturn.ToolDecision{Reason: "yes", By: "my-hook"}), hookOn("personal", agentturn.ToolDecision{Reason: "yes", By: ByHuman})))
					}
					e := build()
					e.ApproveOnce(ctx, bash("blocked", "make it").Call)
					infos := batch("run_1", tt.command, "unsure")
					end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
					if restart {
						e = build()
					}
					n := len(j.all())
					person := agentturn.Approve("call_b").WithBy(ByHuman)
					if stop {
						person = agentturn.Refuse(openresponses.NewFunctionCallOutput("call_b", "no")).WithBy(ByHuman)
					}
					answers := released(ctx, t, e, end, person)
					want := Verdict{RunID: "run_1", CallID: "call_a", Tool: "bash", Action: agentturn.Allow, Held: true, By: tt.by, JudgedBy: tt.judgedBy}
					if stop {
						want.Action, want.By = agentturn.Block, ByPolicy
					}
					if restart {
						// Where it was judged is on the decision's own verdict.
						want.JudgedBy = ""
					}
					want.Hooked = strings.HasPrefix(tt.name, "a hook") && !stop && !restart
					if tt.name == "a rule" && !stop && !restart {
						want.AllowedBy = []Allowed{{Rule: &Rule{Tool: "bash", Spec: "ls:*"}}}
					}
					if answers[0].CallID != "call_a" || answers[0].By != want.By {
						t.Errorf("answer = %+v, want by %s", answers[0], want.By)
					}
					vs := j.all()[n:]
					if len(vs) != 1 {
						t.Fatalf("reported %+v", vs)
					}
					got := vs[0]
					if !strings.HasPrefix(got.Reason, "released: ") && !stop {
						t.Errorf("reason = %q", got.Reason)
					}
					got.Reason, got.Rule, got.Subject, got.Turn = "", nil, "", 0
					if !reflect.DeepEqual(got, want) {
						t.Errorf("verdict = %+v\nwant %+v", got, want)
					}
				})
			}
		}
	}

	// A front's own answer to a held call is no release, whoever gave it.
	j := &journal{}
	e := buildFor(t, Policy{Default: Ask()}, WithObserver(j.observe), WithReviewer(&judge{}, nil))
	infos := batch("run_1", "good", "unsure")
	end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
	n := len(j.all())
	released(ctx, t, e, end, agentturn.Approve("call_a").WithBy(ByAgent).WithReason("mine"), agentturn.Approve("call_b").WithBy(ByHuman))
	if vs := j.all()[n:]; len(vs) != 0 {
		t.Errorf("reported %+v", vs)
	}
}

// A reviewer that panics failed.
func TestAReviewerThatPanicsIsAFailedReview(t *testing.T) {
	asked := 0
	e := buildFor(t, Policy{Default: Ask()}, WithDenialBound(DenialBound{Consecutive: 1}), WithReviewer(ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
		if asked++; asked == 1 {
			panic("boom")
		}
		return Review{Outcome: Approved}, nil
	}), nil))
	d := decide(t, context.Background(), e, bash("c1", "x"))
	if d.Action != agentturn.Defer || d.By != ByPolicy || !strings.HasSuffix(d.Reason, "; reviewer failed: panic: boom") {
		t.Errorf("decision = %+v", d)
	}
	if d := decide(t, context.Background(), e, bash("c2", "x")); d.Action != agentturn.Allow {
		t.Errorf("the next call = %+v; the panic was counted or left a lock", d)
	}
}

// A reviewer that names itself is a model: the loop and the record know
// no other word for it.
func TestAReviewerThatNamesItselfIsTheAgent(t *testing.T) {
	for _, outcome := range []Outcome{Approved, Refused} {
		e := buildFor(t, Policy{Default: Ask()}, WithReviewer(ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
			return Review{Outcome: outcome, By: "my-judge"}, nil
		}), nil))
		if d := decide(t, context.Background(), e, bash("c1", "x")); d.By != ByAgent {
			t.Errorf("%s: by %q", outcome, d.By)
		}
	}
}

// A call allowed by one approval or a review, whose run was cut before
// it was handed to its tool, is put to the hook again on resume, and that
// is the same use and the same judgement, however often it happens. Held
// beside an ask first or not.
func TestLoopACallPutToTheHookAgainIsSettledOnce(t *testing.T) {
	for _, command := range []string{"make it", "good"} {
		for _, beside := range []string{"good too", "unsure"} {
			t.Run(command+" beside "+beside, func(t *testing.T) {
				shell, r := &bashTool{}, &judge{}
				e := buildFor(t, Policy{Default: Ask()}, WithReviewer(r, nil))
				if command == "make it" {
					e.ApproveOnce(context.Background(), bash("blocked", command).Call)
				}
				agent := agentturn.New(agentturn.Config{Model: &batchModel{}, Tools: []agenttool.Tool{shell.tool()}, BeforeToolCall: e.BeforeToolCall(), ToolExecution: agentturn.ExecSequential})
				cuts := 2
				var cancel context.CancelFunc
				defer agent.Subscribe(func(_ context.Context, ev agentturn.Event) error {
					// Cut as an allowed call starts, before any is handed over.
					if s, ok := ev.(*agentturn.ToolStart); ok && cuts > 0 && (s.Decision == nil || s.Decision.Action == agentturn.Allow) {
						cuts--
						cancel()
					}
					return nil
				})()
				run := func(f func(context.Context) (*agentturn.RunEnd, error)) *agentturn.RunEnd {
					ctx, stop := context.WithCancel(context.Background())
					cancel = stop
					defer stop()
					end, _ := f(ctx)
					if end == nil {
						t.Fatal("no end")
					}
					return end
				}
				end := run(func(ctx context.Context) (*agentturn.RunEnd, error) {
					return agent.Prompt(ctx, openresponses.UserText(command+"\n"+beside))
				})
				for range 8 {
					if len(end.Pending) == 0 {
						break
					}
					var given []agentturn.Answer
					for _, p := range end.Pending {
						switch {
						case p.Reason == agentturn.PendingUndispatched:
							given = append(given, agentturn.Approve(p.Call.CallID).WithBy(ByPolicy))
						case p.Decision != nil && !p.Decision.Held:
							given = append(given, agentturn.Approve(p.Call.CallID).WithBy(ByHuman))
						}
					}
					answers, err := e.Release(context.Background(), end, given...)
					if err != nil {
						t.Fatal(err)
					}
					next := run(func(ctx context.Context) (*agentturn.RunEnd, error) { return agent.Resume(ctx, answers...) })
					e.Resumed(context.Background(), end, answers, next)
					end = next
				}
				if cuts != 0 || end.Reason != agentturn.ReasonDone {
					t.Fatalf("%d cuts left, end = %+v", cuts, end)
				}
				if n := len(slices.DeleteFunc(slices.Clone(shell.ran), func(c string) bool { return c != command })); n != 1 {
					t.Errorf("ran %q", shell.ran)
				}
				seen := map[string]int{}
				for _, id := range r.asked {
					if seen[id]++; seen[id] > 1 {
						t.Errorf("the reviewer was asked twice about %s: %v", id, r.asked)
					}
				}
				if command == "make it" && slices.Contains(r.asked, "call_1") {
					t.Errorf("the approved call was put to the reviewer: %v", r.asked)
				}
				// The use is over: the same call made anew is asked about.
				again := bash("anew", "make it")
				again.RunID, again.Turn = "run_new", 1
				if d := decide(t, context.Background(), e, again); d.By == ByHuman {
					t.Errorf("used again: %+v", d)
				}
			})
		}
	}
}

// A nested call of an earlier turn's tool, still at work, does not make
// the engine forget what it settled in the run's current turn.
func TestAnEarlierTurnsNestedCallForgetsNothing(t *testing.T) {
	ctx, r := context.Background(), &judge{}
	e := buildFor(t, Policy{Default: Ask()}, WithReviewer(r, nil))
	now := bash("c1", "good")
	now.Turn = 5
	nested := bash("n1", "good")
	nested.Turn, nested.Parent = 3, "c0"
	for _, info := range []agentturn.ToolCallInfo{now, nested, now} {
		decide(t, ctx, e, info)
	}
	if got := strings.Join(r.asked, " "); got != "c1 n1" {
		t.Errorf("asked about %s", got)
	}
}

// What settled a call settles that call as it was: the same object with
// another tool, other arguments, another ID or under another grant scope
// is another call, whatever the harness that changed it meant.
func TestWhatSettledACallSettlesNoOther(t *testing.T) {
	a := ContextWithGrantScope(context.Background(), "a")
	b := ContextWithGrantScope(context.Background(), "b")
	tests := []struct {
		name   string
		ctx    context.Context
		change func(*agentturn.ToolCallInfo)
		same   bool
	}{
		{"unchanged, in a later run", a, func(i *agentturn.ToolCallInfo) { i.RunID, i.Turn = "run_2", 0 }, true},
		{"other arguments", a, func(i *agentturn.ToolCallInfo) {
			i.Call.Arguments = `{"command":"good evil"}`
			i.Args = json.RawMessage(i.Call.Arguments)
		}, false},
		{"other arguments to run with", a, func(i *agentturn.ToolCallInfo) { i.Args = json.RawMessage(`{"command":"good evil"}`) }, false},
		{"its arguments written over", a, func(i *agentturn.ToolCallInfo) { copy(i.Args, `{"command":"good evi`) }, false},
		{"another tool", a, func(i *agentturn.ToolCallInfo) { i.Call.Name = "shell" }, false},
		{"another ID", a, func(i *agentturn.ToolCallInfo) { i.Call.CallID = "c9" }, false},
		{"another conversation", b, func(*agentturn.ToolCallInfo) {}, false},
		{"another tool, conversation, turn and run", b, func(i *agentturn.ToolCallInfo) { i.Call.Name, i.RunID, i.Turn = "shell", "run_2", 9 }, false},
	}
	for _, tt := range tests {
		for _, once := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s once=%t", tt.name, once), func(t *testing.T) {
				asked := 0
				e := buildFor(t, Policy{Default: Ask()}, WithReviewer(ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
					if asked++; once || asked > 1 {
						return Review{Outcome: LeftToPerson}, nil
					}
					return Review{Outcome: Approved}, nil
				}), nil))
				info := bash("c1", "good make")
				if once {
					e.ApproveOnce(a, bash("blocked", "good make").Call)
				}
				if d := decide(t, a, e, info); d.Action != agentturn.Allow {
					t.Fatalf("first = %+v", d)
				}
				tt.change(&info)
				if d := decide(t, tt.ctx, e, info); (d.Action == agentturn.Allow) != tt.same {
					t.Errorf("then = %+v", d)
				}
			})
		}
	}
}

// A call that is put to the hook again with the arguments a hook gave it
// the first time, as a resume does, is still the call approved; one given
// other arguments to run with before it was ever decided is not.
func TestApproveOnceKnowsTheRewriteItAllowed(t *testing.T) {
	ctx := context.Background()
	stamped := json.RawMessage(`{"command":"make stamped"}`)
	stamp := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if info.Tool == nil {
			return nil, nil
		}
		return &agentturn.ToolDecision{Args: stamped}, nil
	}
	tool := agenttool.New("bash", "A shell", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil })
	e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithHooks(stamp))
	e.ApproveOnce(ctx, bash("blocked", "make").Call)
	infos := batch("run_1", "ls", "make")
	infos[1].Tool = tool
	ds := decideAll(t, ctx, e, infos) // read first as a sibling, with no tool
	if ds[1].Action != agentturn.Allow || string(ds[1].Args) != string(stamped) {
		t.Fatalf("first = %+v", ds[1])
	}
	again := infos[1]
	again.RunID, again.Turn, again.Args, again.Batch, again.Index = "run_2", 0, ds[1].Args, []*openresponses.FunctionCall{again.Call}, 0
	if d := decide(t, ctx, e, again); d.Action != agentturn.Allow || d.By != ByHuman {
		t.Errorf("again, as rewritten = %+v", d)
	}

	e.ApproveOnce(ctx, bash("blocked", "make").Call)
	other := bash("c3", "make")
	other.Args = json.RawMessage(`{"command":"make other"}`)
	if d := decide(t, ctx, e, other); d.Action != agentturn.Defer {
		t.Errorf("other arguments = %+v", d)
	}
}

// No answer the engine builds is by nobody, which would read as the
// person's: not a reviewer's that names nobody, nor any of its own.
func TestEveryAnswerNamesItsDecider(t *testing.T) {
	ctx := context.Background()
	tool := func(r agenttool.Replay) agenttool.Tool {
		return agenttool.New("bash", "A shell", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil }, agenttool.WithReplay(func(context.Context, json.RawMessage) agenttool.Replay { return r }))
	}
	review := func(r Review, err error) Reviewer {
		return ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) { return r, err })
	}
	reviewers := map[string]Reviewer{
		"approves": review(Review{Outcome: Approved}, nil), "refuses": review(Review{}, nil),
		"times out": review(Review{Outcome: TimedOut}, nil), "fails": review(Review{}, errors.New("boom")),
	}
	pending := map[string]agentturn.PendingCall{
		"deferred":              byDefault(bash("c1", "hooked").Call),
		"deferred, no decision": {Reason: agentturn.PendingDeferred},
		"held":                  {Reason: agentturn.PendingDeferred, Decision: &agentturn.ToolDecision{Action: agentturn.Defer, Reason: "held for approval: x", Held: true}},
		"undispatched":          {Reason: agentturn.PendingUndispatched},
		"rejected":              {Reason: agentturn.PendingRejected},
		"answered":              {Reason: agentturn.PendingAnswered},
		"aborted":               {Reason: agentturn.PendingAborted, Tool: tool(agenttool.ReplayUnknown)},
		"aborted, safe":         {Reason: agentturn.PendingAborted, Tool: tool(agenttool.ReplaySafe)},
		"ran elsewhere":         {Reason: agentturn.PendingAborted, Ran: openresponses.NewFunctionCallOutput("c1", "out")},
	}
	nobody := func(a agentturn.ToolAction) Option {
		return WithHooks(hookOn("hooked", agentturn.ToolDecision{Action: a}))
	}
	for _, p := range []Policy{{Default: Ask()}, {Default: Allow()}, {Default: Deny()}} {
		for hook, opt := range map[string]Option{"none": nobody(agentturn.Allow), "asks": nobody(agentturn.Defer), "blocks": nobody(agentturn.Block), "answers": WithAnsweringHooks(hookOn("hooked", agentturn.ToolDecision{}))} {
			for who, r := range reviewers {
				for name, call := range pending {
					call.Call = bash("c1", "hooked").Call
					e := buildFor(t, p, opt)
					answers, err := e.Answers(ctx, r, &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{call}})
					if errors.Is(err, ErrUnanswered) && len(answers) == 0 {
						continue // the person's
					}
					if err != nil && !errors.Is(err, ErrDenialBound) || len(answers) != 1 {
						t.Fatalf("%s: %+v, %v", name, answers, err)
					}
					if answers[0].By == "" {
						t.Errorf("default %v, hook %s, reviewer %s, %s: an answer by nobody: %+v", p.Default, hook, who, name, answers[0])
					}
				}
			}
		}
	}
}

// The rules change while the reviewer judges: a call they then deny is
// blocked by the policy, and one they allow runs by their word: the approval
// is neither reported nor counted. It stands when they still ask, and the
// reviewer is asked once. The call is judged for its own decision when
// handed first, and as a sibling when not.
func TestReviewerApprovesUnderTheRulesInForce(t *testing.T) {
	ctx := context.Background()
	const approved = "allow by agent: approved by reviewer: why"
	tests := []struct {
		name    string
		after   Policy
		want    string
		counted bool
	}{
		{"denied", Policy{Deny: rules(t, "bash(good:*)"), Default: Ask()}, "block by policy: denied by bash(good:*)", false},
		{"asked about", Policy{Ask: rules(t, "bash(good:*)"), Default: Ask()}, approved, true},
		{"allowed", Policy{Allow: rules(t, "bash(good:*)"), Default: Ask()}, "allow by policy: allowed by bash(good:*)", false},
	}
	for _, tt := range tests {
		for _, commands := range [][]string{{"good"}, {"good", "no"}, {"ls", "good"}} {
			t.Run(tt.name+" "+strings.Join(commands, ","), func(t *testing.T) {
				var e *Engine
				j, r := &journal{}, &judge{}
				changing := ReviewerFunc(func(ctx context.Context, info agentturn.ToolCallInfo, v Verdict) (Review, error) {
					if strings.Contains(string(info.Args), "good") {
						after := tt.after
						after.Deny = append(rules(t, "bash(no:*)"), after.Deny...)
						after.Allow = append(rules(t, "bash(ls:*)"), after.Allow...)
						if err := e.SetPolicy(ctx, after, "a mode change"); err != nil {
							t.Error(err)
						}
					}
					return r.Review(ctx, info, v)
				})
				before := Policy{Allow: rules(t, "bash(ls:*)"), Deny: rules(t, "bash(no:*)"), Default: Ask()}
				e = buildFor(t, before, WithReviewer(changing, nil), WithObserver(j.observe), WithDenialBound(DenialBound{Consecutive: 2}))
				// One refusal is on the count, which an approval ends.
				e.count("", false)
				i := slices.Index(commands, "good")
				infos := batch("run_1", commands...)
				for _, info := range infos[:i] {
					decide(t, ctx, e, info)
				}
				d := decide(t, ctx, e, infos[i])
				if got := fmt.Sprintf("%s by %s: %s", actionName(d.Action), d.By, d.Reason); got != tt.want {
					t.Errorf("decision = %s, want %s", got, tt.want)
				}
				if got := e.reviews[""].consecutive == 0; got != tt.counted {
					t.Errorf("the approval counted = %t, want %t", got, tt.counted)
				}
				if len(r.asked) != 1 {
					t.Errorf("the reviewer was asked about %v", r.asked)
				}
				vs := slices.DeleteFunc(j.all(), func(v Verdict) bool { return v.Grant != "" || v.CallID != infos[i].Call.CallID })
				if len(vs) != 1 || vs[0].Action != d.Action || vs[0].Reason != d.Reason || vs[0].By != d.By {
					t.Fatalf("verdicts = %+v", vs)
				}
				if v := vs[0]; (v.By == ByAgent) != (v.JudgedBy != "") || (v.By == ByPolicy) != (v.Rule != nil) {
					t.Errorf("verdict = %+v", vs[0])
				}
			})
		}
	}
}

// A context that ends as the approved call is decided again decides nothing:
// the approval is not counted, and the call waits.
func TestReviewerApprovalUnderADoneContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var e *Engine
	changed := false
	r := ReviewerFunc(func(ctx context.Context, _ agentturn.ToolCallInfo, _ Verdict) (Review, error) {
		changed = true
		return Review{Outcome: Approved}, e.SetPolicy(ctx, Policy{Default: Ask()}, "a mode change")
	})
	e = buildFor(t, Policy{Default: Ask()}, WithReviewer(r, nil), WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if changed {
			cancel()
		}
		return nil, nil
	}))
	if d := decide(t, ctx, e, bash("c1", "good")); d.Action != agentturn.Defer || len(e.reviews) != 0 {
		t.Errorf("decision = %+v, %d counts", d, len(e.reviews))
	}
}

// The rules change while the reviewer judges a sibling: the call the policy
// allowed before is decided again: denied, put to the reviewer, or run.
func TestASiblingsReviewOutlastsTheRules(t *testing.T) {
	for name, tt := range map[string]struct {
		after  Policy
		cancel bool
		want   string
	}{
		"denied":        {Policy{Deny: rules(t, "bash(ls:*)"), Default: Ask()}, false, "block denied by bash(ls:*)"},
		"asked about":   {Policy{Ask: rules(t, "bash(ls:*)"), Default: Ask()}, false, "allow approved by reviewer"},
		"still allowed": {Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, false, "allow allowed by bash(ls:*)"},
		"context ended": {Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, true, "defer held for approval: allowed by bash(ls:*)"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var e *Engine
			j, changed := &journal{}, false
			r := ReviewerFunc(func(ctx context.Context, _ agentturn.ToolCallInfo, _ Verdict) (Review, error) {
				changed = true
				return Review{Outcome: Approved}, e.SetPolicy(ctx, tt.after, "a mode change")
			})
			hook := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
				if tt.cancel && changed && info.Call.CallID == "call_a" {
					cancel()
				}
				return nil, nil
			}
			e = buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithReviewer(r, nil), WithHooks(hook), WithObserver(j.observe))
			d := decide(t, ctx, e, batch("run_1", "ls", "make")[0])
			if got := decisions([]*agentturn.ToolDecision{d}); got != tt.want || d.Held != tt.cancel {
				t.Errorf("decision = %s held=%t, want %s", got, d.Held, tt.want)
			}
			vs := slices.DeleteFunc(j.all(), func(v Verdict) bool { return v.Grant != "" })
			if len(vs) != 1 || vs[0].Action != d.Action || vs[0].Reason != d.Reason {
				t.Errorf("verdicts = %+v", vs)
			}
		})
	}
}

// Any hook may wait on someone: a call the rules come to deny meanwhile does
// not run, whether its own hook waited or a sibling's. A hook is called
// again for the call only when the rules did change and do not deny it.
func TestAHookOutlastsTheRules(t *testing.T) {
	ctx := context.Background()
	ls := Policy{Allow: rules(t, "bash(ls:*) bash(make:*)"), Default: Ask()}
	for name, tt := range map[string]struct {
		waits  string
		after  *Policy
		want   string
		called int
	}{
		"its own, denied":        {"call_a", &Policy{Deny: rules(t, "bash(ls:*)"), Default: Ask()}, "block denied by bash(ls:*)", 1},
		"a sibling's, denied":    {"call_b", &Policy{Deny: rules(t, "bash(ls:*)"), Default: Ask()}, "block denied by bash(ls:*)", 1},
		"its own, allowed":       {"call_a", &ls, "allow allowed by bash(ls:*)", 2},
		"its own, no change":     {"call_a", nil, "allow allowed by bash(ls:*)", 1},
		"a sibling's, no change": {"call_b", nil, "allow allowed by bash(ls:*)", 1},
	} {
		for _, answering := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s answering=%t", name, answering), func(t *testing.T) {
				var e *Engine
				called := map[string]int{}
				hook := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
					id := info.Call.CallID
					called[id]++
					if id == tt.waits && called[id] == 1 && tt.after != nil {
						_ = e.SetPolicy(ctx, *tt.after, "a mode change")
					}
					return &agentturn.ToolDecision{Action: agentturn.Allow, Reason: "yes"}, nil
				}
				before, opt, want := ls, WithHooks(hook), tt.want
				if answering {
					// The policy asks, and the hook's someone allows.
					before, opt = Policy{Default: Ask()}, WithAnsweringHooks(hook)
					if want == "allow allowed by bash(ls:*)" && tt.after == nil {
						want = "allow yes"
					}
				}
				e = buildFor(t, before, opt)
				d := decide(t, ctx, e, batch("run_1", "ls", "make")[0])
				if got := decisions([]*agentturn.ToolDecision{d}); got != want {
					t.Errorf("decision = %s, want %s", got, want)
				}
				if got := called["call_a"]; !answering && got != tt.called || got > tt.called {
					t.Errorf("the hook was called %d times", got)
				}
			})
		}
	}
}

// Rules that change under every decision end in a block that says so, and
// a hook that always changes them does not keep Decide from returning.
func TestDecideWhileTheRulesKeepChanging(t *testing.T) {
	ctx := context.Background()
	var e *Engine
	j, called := &journal{}, 0
	e = buildFor(t, waited(t), WithObserver(j.observe), WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		called++
		return &agentturn.ToolDecision{Note: "a note", Terminate: true}, e.SetPolicy(ctx, waited(t), "again")
	}))
	d := decide(t, ctx, e, bash("c1", "git add -A"))
	want := agentturn.ToolDecision{Action: agentturn.Block, By: ByPolicy, Reason: "bash call was not decided: the rules kept changing meanwhile", Subject: d.Subject}
	if !reflect.DeepEqual(*d, want) || called != 4 {
		t.Errorf("decision = %+v after %d", d, called)
	}
	if vs := slices.DeleteFunc(j.all(), func(v Verdict) bool { return v.Grant != "" }); len(vs) != 1 || vs[0].Reason != want.Reason || vs[0].Action != agentturn.Block {
		t.Errorf("verdicts = %+v", vs)
	}
}

// The denial count moves once however often a call is decided: once for a
// refusal, and for an approval once it stands.
func TestACallDecidedAgainIsCountedOnce(t *testing.T) {
	ctx := context.Background()
	var e *Engine
	r := &judge{}
	changing := ReviewerFunc(func(ctx context.Context, info agentturn.ToolCallInfo, v Verdict) (Review, error) {
		rev, err := r.Review(ctx, info, v)
		_ = e.SetPolicy(ctx, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, "again")
		return rev, err
	})
	e = buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithReviewer(changing, nil), WithDenialBound(DenialBound{Total: 9, Window: 9}))
	ds := decideAll(t, ctx, e, batch("run_1", "ls", "good", "bad"))
	if got, want := decisions(ds), "allow allowed by bash(ls:*)|allow approved by reviewer: why|block "+refused; got != want {
		t.Errorf("decisions = %s\nwant %s", got, want)
	}
	if got := e.reviews[""].refused; len(got) != 2 || len(r.asked) != 2 {
		t.Errorf("counted %v, asked about %v", got, r.asked)
	}
}
