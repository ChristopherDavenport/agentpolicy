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
				again.Call = &openresponses.FunctionCall{CallID: "c2", Name: tt.call.Call.Name, Arguments: tt.call.Call.Arguments}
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
	if n := len(e.Runs()); n != keptRuns || len(e.settled) != keptRuns {
		t.Errorf("kept %d runs and %d turns", n, len(e.settled))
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
