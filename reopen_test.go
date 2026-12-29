package agentpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// waited is the policy the batches of these tests are deferred under.
func waited(t *testing.T) Policy {
	return Policy{Allow: rules(t, "bash(git add:*) bash(git commit:*)"), Ask: rules(t, "bash(git push:*)"), Default: Ask()}
}

// ruleChanges is how the rules change while a batch waits.
var ruleChanges = []string{"SetPolicy", "a new engine"}

// changedRules defers commands under before and returns the engine that
// answers them under after: the same one, or one built after a restart,
// given the end as the record has it. opts are both engines'.
func changedRules(ctx context.Context, t *testing.T, how string, before, after Policy, opts []Option, commands ...string) (*Engine, *journal, *agentturn.RunEnd) {
	t.Helper()
	j := &journal{}
	opts = append([]Option{WithObserver(j.observe)}, opts...)
	e := buildFor(t, before, opts...)
	infos := batch("run_1", commands...)
	end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
	if len(end.Pending) != len(commands) {
		t.Fatalf("%d calls wait, want %d", len(end.Pending), len(commands))
	}
	if how == "SetPolicy" {
		if err := e.SetPolicy(ctx, after, "a mode change"); err != nil {
			t.Fatal(err)
		}
	} else {
		e = buildFor(t, after, opts...)
	}
	j.verdicts = nil
	return e, j, end
}

func reported(vs []Verdict) string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, fmt.Sprintf("%s %s held=%t by %s: %s", v.CallID, actionName(v.Action), v.Held, v.By, v.Reason))
	}
	return strings.Join(out, "|")
}

// refusedAnswer is the policy's refusal of a waiting call.
func refusedAnswer(id, reason, text string) agentturn.Answer {
	return agentturn.Output(openresponses.NewFunctionCallOutput(id, text)).WithBy(ByPolicy).WithReason(reason)
}

func deniedAnswer(id, reason string) agentturn.Answer {
	return refusedAnswer(id, reason, "The call waited for an answer and did not run. Denied by policy: "+reason+". Do not pursue the same outcome through a workaround, indirect execution or policy circumvention.")
}

func unreadAnswer(id, reason string) agentturn.Answer {
	return refusedAnswer(id, reason, "The call waited for an answer and did not run. "+reason+".")
}

func asksAnswer(id, why string) agentturn.Answer {
	return refusedAnswer(id, "not released: "+why, "The call did not run: it now needs approval. Call it again to ask for approval.")
}

func releasedAnswer(id, why string) agentturn.Answer {
	return agentturn.Approve(id).WithBy(ByPolicy).WithReason("released: " + why)
}

// The rules a batch waited under changed: what a release would run is
// decided again under those in force, and only ever more strictly. The
// batch is git add, held, and git push, asked about.
func TestReleaseUnderChangedRules(t *testing.T) {
	ctx := context.Background()
	args := func(command string) json.RawMessage {
		b, _ := json.Marshal(bashArgs{Command: command})
		return b
	}
	const (
		added   = "allowed by bash(git add:*)"
		noAdd   = "denied by bash(git add:*)"
		noPush  = "denied by bash(git push:*)"
		addWhy  = "approval required by bash(git add:*)"
		addDone = "call_a allow held=true by policy: released: " + added
	)
	ok := agentturn.Approve("call_b").WithBy(ByHuman).WithNote("once")
	stopping := ok
	stopping.Terminate = true
	stoppedPush := deniedAnswer("call_b", noPush)
	stoppedPush.Terminate = true
	no := agentturn.Output(openresponses.NewFunctionCallOutput("call_b", "no")).WithBy(ByHuman)
	stop := agentturn.Refuse(openresponses.NewFunctionCallOutput("call_b", "stop")).WithBy(ByHuman)
	const stopped = "not released: the turn was stopped by the answer to call_b (git push)"

	tests := []struct {
		name     string
		allow    string
		ask      string
		deny     string
		answer   agentturn.Answer
		want     []agentturn.Answer
		verdicts string
	}{
		{"a held call now denied", "", "bash(git push:*)", "bash(git add:*)", ok,
			[]agentturn.Answer{deniedAnswer("call_a", noAdd), ok},
			"call_a block held=true by policy: " + noAdd},
		{"a held call that now asks", "", "bash(git add:*) bash(git push:*)", "", ok,
			[]agentturn.Answer{asksAnswer("call_a", addWhy), ok},
			"call_a block held=true by policy: not released: " + addWhy},
		{"an approved call now denied", "bash(git add:*)", "", "bash(git push:*)", ok,
			[]agentturn.Answer{releasedAnswer("call_a", added), deniedAnswer("call_b", noPush)},
			addDone + "|call_b block held=false by policy: " + noPush},
		{"an approval of arguments now denied", "bash(git add:*)", "bash(git push:*)", "bash(rm:*)", agentturn.ApproveWith("call_b", args("rm x")).WithBy(ByHuman),
			[]agentturn.Answer{releasedAnswer("call_a", added), deniedAnswer("call_b", "denied by bash(rm:*)")},
			addDone + "|call_b block held=false by policy: denied by bash(rm:*)"},
		{"an approval of other arguments than the denied", "bash(git add:*)", "", "bash(git push:*)", agentturn.ApproveWith("call_b", args("git fetch")).WithBy(ByHuman),
			[]agentturn.Answer{releasedAnswer("call_a", added), agentturn.ApproveWith("call_b", args("git fetch")).WithBy(ByHuman)}, addDone},
		{"an approved call that still asks", "bash(git add:*)", "bash(git:*)", "", ok,
			[]agentturn.Answer{asksAnswer("call_a", "approval required by bash(git:*)"), ok},
			"call_a block held=true by policy: not released: approval required by bash(git:*)"},
		{"an approved call now allowed", "bash(git:*)", "", "", ok,
			[]agentturn.Answer{releasedAnswer("call_a", added), ok}, addDone},
		{"a call that cannot be evaluated", "bash(git add:*)", "bash(git push:*)", "", agentturn.ApproveWith("call_b", args("git push $(x)")),
			[]agentturn.Answer{releasedAnswer("call_a", added), unreadAnswer("call_b", "bash call could not be evaluated: command substitution is not supported")},
			addDone + "|call_b block held=false by policy: bash call could not be evaluated: command substitution is not supported"},
		{"an output for a call now denied", "bash(git add:*)", "", "bash(git push:*)", no,
			[]agentturn.Answer{releasedAnswer("call_a", added), no}, addDone},
		{"a stop with a held call now denied", "", "", "bash(git:*)", stop,
			[]agentturn.Answer{refusedAnswer("call_a", stopped, heldStoppedText), stop},
			"call_a block held=true by policy: " + stopped},
		{"a stop by an approval now denied", "bash(git add:*)", "", "bash(git push:*)", stopping,
			[]agentturn.Answer{refusedAnswer("call_a", stopped, heldStoppedText), stoppedPush},
			"call_a block held=true by policy: " + stopped + "|call_b block held=false by policy: " + noPush},
	}
	for _, tt := range tests {
		for _, how := range ruleChanges {
			t.Run(tt.name+" by "+how, func(t *testing.T) {
				after := Policy{Allow: rules(t, tt.allow), Ask: rules(t, tt.ask), Deny: rules(t, tt.deny), Default: Ask()}
				e, j, end := changedRules(ctx, t, how, waited(t), after, nil, "git add -A", "git push")
				got, err := e.Release(ctx, end, tt.answer)
				if err != nil || !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("release = %s, %v\nwant %s", dump(got), err, dump(tt.want))
				}
				if again, err := e.Release(ctx, end, tt.answer); err != nil || !reflect.DeepEqual(again, got) || len(j.all()) != 0 {
					t.Errorf("a second release = %s, %v, reported %s", dump(again), err, reported(j.all()))
				}
				// A Resume that took nothing reports nothing, the next all.
				e.Resumed(ctx, end, got, &agentturn.RunEnd{RunID: end.RunID, Pending: end.Pending})
				if len(j.all()) != 0 {
					t.Errorf("a resume that did not start reported %s", reported(j.all()))
				}
				e.Resumed(ctx, end, got, ranAll)
				if vs := reported(j.all()); vs != tt.verdicts {
					t.Errorf("verdicts = %s\nwant %s", vs, tt.verdicts)
				}
				for _, v := range j.all() {
					// A block names its rule, unless none decided it.
					none := strings.Contains(v.Reason, "the turn was stopped") || strings.Contains(v.Reason, "could not be evaluated")
					if v.Action == agentturn.Block && (v.Rule == nil) != none {
						t.Errorf("%s: %q names rule %v", v.CallID, v.Reason, v.Rule)
					}
				}
				if len(e.Runs()) != 0 || len(e.refusals) != 0 {
					t.Error("a settled call is remembered")
				}
			})
		}
	}
}

// Through the loop: the refusals reach the model and only what the rules
// in force let through runs.
func TestLoopReleasesUnderTheRulesInForce(t *testing.T) {
	ctx := context.Background()
	shell := &bashTool{}
	e := buildFor(t, waited(t))
	agent := agentturn.New(agentturn.Config{Model: &batchModel{}, Tools: []agenttool.Tool{shell.tool()}, BeforeToolCall: e.BeforeToolCall(), ToolExecution: agentturn.ExecSequential})
	end, err := agent.Prompt(ctx, openresponses.UserText("git add -A\ngit commit -m wip\ngit push"))
	if err != nil || len(end.Pending) != 3 {
		t.Fatalf("end = %+v, %v", end, err)
	}
	if err := e.SetPolicy(ctx, Policy{Allow: rules(t, "bash(git commit:*)"), Deny: rules(t, "bash(git push:*)"), Default: Ask()}, "plan mode"); err != nil {
		t.Fatal(err)
	}
	answers, err := e.Release(ctx, end, agentturn.Approve(end.Pending[2].Call.CallID).WithBy(ByHuman))
	if err != nil {
		t.Fatal(err)
	}
	next, err := agent.Resume(ctx, answers...)
	if err != nil || next.Reason != agentturn.ReasonDone {
		t.Fatalf("resumed = %+v, %v", next, err)
	}
	if ran := strings.Join(shell.ran, "|"); ran != "git commit -m wip" {
		t.Errorf("ran %s", ran)
	}
}

// Under rules still in force a release asks no claim and no hook; under
// others it asks each once for a call that would run. A grant is a change
// to its own scope alone. A SetPolicy is always one, the host's word that a
// hook or a claim may answer otherwise.
func TestReleaseReadsAgainOnlyUnderOtherRules(t *testing.T) {
	ctx := ContextWithGrantScope(context.Background(), "main")
	other := ContextWithGrantScope(context.Background(), "other")
	src := Source{Name: "session", Trusted: true, Rank: 1}
	grant := func(s string) RuleSet { return RuleSet{Source: src, Allow: rules(t, s)} }
	tests := []struct {
		name   string
		change func(e *Engine, p Policy) *Engine
		reads  int
	}{
		{"nothing changed", func(e *Engine, _ Policy) *Engine { return e }, 0},
		{"the same rules set again", func(e *Engine, p Policy) *Engine {
			_ = e.SetPolicy(ctx, p, "a hook answers otherwise now")
			return e
		}, 1},
		{"a grant of this scope come and gone", func(e *Engine, _ Policy) *Engine {
			e.GrantSet(ctx, grant("read"))
			e.RevokeScope(ctx)
			return e
		}, 0},
		{"a grant to another scope", func(e *Engine, _ Policy) *Engine {
			e.GrantSet(other, grant("read"))
			return e
		}, 0},
		{"a grant to this scope", func(e *Engine, _ Policy) *Engine {
			e.GrantSet(ctx, grant("read"))
			return e
		}, 1},
		{"other rules", func(e *Engine, p Policy) *Engine {
			p.Allow = append(rules(t, "read"), p.Allow...)
			_ = e.SetPolicy(ctx, p, "another mode")
			return e
		}, 1},
		{"a new engine", nil, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, hooks := map[string]int{}, map[string]int{}
			shell := agenttool.New("shell", "Runs a command", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
				agenttool.WithFacts(func(_ context.Context, args json.RawMessage) (agenttool.Facts, error) {
					claims[string(args)]++
					return agenttool.Facts{}, nil
				}))
			hook := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
				hooks[info.Call.CallID]++
				return nil, nil
			}
			p := Policy{Allow: rules(t, "shell(ls:*)"), Default: Ask()}
			build := func() *Engine {
				e, err := Build(p, map[string]ToolMatcher{"shell": {Match: PrefixMatcher("command")}}, WithHooks(hook), WithTools(toolFixture{shell}.lookup))
				if err != nil {
					t.Fatal(err)
				}
				return e
			}
			e := build()
			infos := toolFixture{shell}.batch("run_1", "ls", "make")
			for _, info := range infos {
				info.Call.Name = "shell"
			}
			end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
			for i := range end.Pending {
				end.Pending[i].Tool = nil // the lookup's to find
			}
			if tt.change == nil {
				e = build()
			} else {
				e = tt.change(e, p)
			}
			clear(claims)
			clear(hooks)
			got, err := e.Release(ctx, end, agentturn.Approve("call_b"))
			want := []agentturn.Answer{releasedAnswer("call_a", "allowed by shell(ls:*)"), agentturn.Approve("call_b")}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("release = %s, %v", dump(got), err)
			}
			for _, info := range infos {
				if c, h := claims[info.Call.Arguments], hooks[info.Call.CallID]; c != tt.reads || h != tt.reads {
					t.Errorf("%s: %d claims and %d hooks read, want %d", info.Call.CallID, c, h, tt.reads)
				}
			}
		})
	}
}

// A release decides under the grants of its context's scope.
func TestReleaseUnderTheScopesGrants(t *testing.T) {
	main := ContextWithGrantScope(context.Background(), "main")
	other := ContextWithGrantScope(context.Background(), "other")
	src := Source{Name: "session", Trusted: true, Rank: 1}
	ok := agentturn.Approve("call_b")
	why := "no rule allows bash: approval required by default"
	for _, tt := range []struct {
		name  string
		grant context.Context
		want  agentturn.Answer
	}{
		{"granted here", main, releasedAnswer("call_a", "allowed by bash(ls:*)")},
		{"granted elsewhere", other, asksAnswer("call_a", why)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := Policy{Default: Ask()}
			set := RuleSet{Source: src, Allow: rules(t, "bash(ls:*)")}
			first := buildFor(t, p)
			first.GrantSet(main, set)
			infos := batch("run_1", "ls", "make")
			end := pendingOf("run_1", infos, decideAll(t, main, first, infos))
			e := buildFor(t, p)
			e.GrantSet(tt.grant, set)
			got, err := e.Release(main, end, ok)
			if err != nil || !reflect.DeepEqual(got, []agentturn.Answer{tt.want, ok}) {
				t.Errorf("release = %s, %v", dump(got), err)
			}
			// The rules of the scope the call waited in ended.
			first.GrantSet(main, RuleSet{Source: src})
			got, err = first.Release(main, end, ok)
			if err != nil || !reflect.DeepEqual(got, []agentturn.Answer{asksAnswer("call_a", why), ok}) {
				t.Errorf("release after the grant ended = %s, %v", dump(got), err)
			}
		})
	}
}

// A held call runs with the rewrite of the engine that releases it, made
// from the model's own arguments: another process's stamp does not hold.
func TestReleaseTakesTheRewriteOfNow(t *testing.T) {
	ctx := context.Background()
	stamp := func(by string) []Option {
		if by == "" {
			return nil
		}
		return []Option{WithHooks(func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
			var a bashArgs
			if err := json.Unmarshal(info.Args, &a); err != nil || a.Command != "git add -A" {
				return nil, err
			}
			return &agentturn.ToolDecision{Args: json.RawMessage(`{"command":"` + a.Command + " " + by + `"}`)}, nil
		})}
	}
	for _, tt := range []struct{ name, before, after, want string }{
		{"stamped again", "one", "two", `{"command":"git add -A two"}`},
		{"no longer stamped", "one", "", `{"command":"git add -A"}`},
		{"stamped first now", "", "two", `{"command":"git add -A two"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			infos := batch("run_1", "git add -A", "git push")
			end := pendingOf("run_1", infos, decideAll(t, ctx, buildFor(t, waited(t), stamp(tt.before)...), infos))
			e := buildFor(t, waited(t), stamp(tt.after)...)
			want := agentturn.ApproveWith("call_a", json.RawMessage(tt.want)).WithBy(ByPolicy).WithReason("released: allowed by bash(git add:*)")
			got, err := e.Release(ctx, end, agentturn.Approve("call_b"))
			if err != nil || !reflect.DeepEqual(got[0], want) {
				t.Errorf("release = %s, %v\nwant %s", dump(got), err, dump(want))
			}
			// Reopen puts the same on the pending call, none being its own.
			rewrite := tt.want
			if tt.after == "" {
				rewrite = ""
			}
			pending, err := e.Reopen(ctx, end)
			if err != nil || string(pending[0].Args) != rewrite || string(pending[0].Decision.Args) != rewrite {
				t.Errorf("reopened = %s, %v", dump(pending), err)
			}
			// The end as it was still carries the old rewrite.
			if got, err = e.Release(ctx, end, agentturn.Approve("call_b")); err != nil || !reflect.DeepEqual(got[0], want) {
				t.Errorf("release after Reopen = %s, %v", dump(got), err)
			}
			end.Pending = pending
			if rewrite == "" {
				want.Args = nil
			}
			if got, err = e.Release(ctx, end, agentturn.Approve("call_b")); err != nil || !reflect.DeepEqual(got[0], want) {
				t.Errorf("release of the reopened end = %s, %v", dump(got), err)
			}
		})
	}
}

// After a restart the engine reads a call's claim with the pending call's
// tool or the one its lookup names. With neither, a call it would let run
// is not decided on less than Decide had: it is refused.
func TestReleaseFindsTheCallsTool(t *testing.T) {
	ctx := context.Background()
	shell := agenttool.New("shell", "Runs a command", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
		agenttool.WithFacts(func(_ context.Context, args json.RawMessage) (agenttool.Facts, error) {
			subjects, err := shellSplit(ctx, args)
			calls := make([]agenttool.FactCall, 0, len(subjects))
			for _, s := range subjects {
				calls = append(calls, agenttool.FactCall{Args: s.Args, Text: s.Text})
			}
			return agenttool.Facts{Calls: calls}, err
		}))
	matchers := map[string]ToolMatcher{"shell": {Match: PrefixMatcher("command")}}
	lookup := WithTools(toolFixture{shell}.lookup)
	const denied = `denied by shell(rm:*) on "rm x"; nothing in this command ran, including "git status"`
	const unknown = "shell call could not be evaluated: no tool of that name is known"
	tests := []struct {
		name    string
		command string
		tool    agenttool.Tool
		opts    []Option
		deny    string
		want    agentturn.Answer
	}{
		{"the pending call's", "git status; rm x", shell, nil, "shell(rm:*)", deniedAnswer("call_a", denied)},
		{"the lookup's", "git status; rm x", nil, []Option{lookup}, "shell(rm:*)", deniedAnswer("call_a", denied)},
		{"allowed with it", "git status", nil, []Option{lookup}, "shell(rm:*)", releasedAnswer("call_a", "allowed by shell(git:*)")},
		{"not found", "git status; rm x", nil, nil, "shell(rm:*)", unreadAnswer("call_a", unknown)},
		{"not found, denied by its own arguments", "git status; rm x", nil, nil, "shell(git:*)", deniedAnswer("call_a", "denied by shell(git:*)")},
		{"not found, with claims off", "git status", nil, []Option{WithoutFacts()}, "shell(rm:*)", releasedAnswer("call_a", "allowed by shell(git:*)")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := Build(Policy{Allow: rules(t, "shell(git:*)"), Deny: rules(t, tt.deny), Default: Ask()}, matchers, tt.opts...)
			if err != nil {
				t.Fatal(err)
			}
			args, _ := json.Marshal(bashArgs{Command: tt.command})
			end := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{{
				Call:     &openresponses.FunctionCall{CallID: "call_a", Name: "shell", Arguments: string(args)},
				Reason:   agentturn.PendingDeferred,
				Tool:     tt.tool,
				Decision: &agentturn.ToolDecision{Action: agentturn.Defer, Held: true, By: ByPolicy, Reason: "held for approval: allowed by shell(git:*)"},
			}}}
			got, err := e.Release(ctx, end)
			if err != nil || !reflect.DeepEqual(got, []agentturn.Answer{tt.want}) {
				t.Errorf("release = %s, %v\nwant %s", dump(got), err, dump(tt.want))
			}
		})
	}
}

// A held call a person already approved, in the run or by a hook, is not
// refused because the rules would ask, and is refused when they deny it.
func TestReleaseOfACallApprovedWhileItsBatchWaited(t *testing.T) {
	ctx := context.Background()
	for _, tt := range []struct {
		name, deny string
		want       agentturn.Answer
	}{
		{"asks", "", agentturn.Approve("call_a").WithBy(ByHuman).WithReason("released: yes")},
		{"denied", "bash(make:*)", deniedAnswer("call_a", "denied by bash(make:*)")},
	} {
		for _, how := range ruleChanges {
			t.Run(tt.name+" by "+how, func(t *testing.T) {
				asks := agentturn.ToolDecision{Reason: "yes", By: ByHuman}
				before := buildFor(t, Policy{Default: Ask()}, WithAnsweringHooks(hookOn("make it", asks)))
				infos := batch("run_1", "make it", "git push")
				end := pendingOf("run_1", infos, decideAll(t, ctx, before, infos))
				e := buildFor(t, Policy{Deny: rules(t, tt.deny), Default: Ask()})
				if how == "SetPolicy" {
					e = before
					if err := e.SetPolicy(ctx, Policy{Ask: rules(t, "bash(ls:*)"), Deny: rules(t, tt.deny), Default: Ask()}, "a mode change"); err != nil {
						t.Fatal(err)
					}
				}
				got, err := e.Release(ctx, end, agentturn.Approve("call_b"))
				if err != nil || !reflect.DeepEqual(got[0], tt.want) {
					t.Errorf("release = %s, %v\nwant %s", dump(got), err, dump(tt.want))
				}
			})
		}
	}
}

// A call deferred after its dispatch may have run, so what the model reads
// of its refusal does not say it did not, and it is decided on the
// dispatch's arguments.
func TestReleaseOfAHoldThatMayHaveRun(t *testing.T) {
	ctx := context.Background()
	const cut = "The call was cut off before it finished and may have run; it was not run again."
	end := func(held bool) *agentturn.RunEnd {
		p := byDefault(&openresponses.FunctionCall{CallID: "call_a", Name: "bash", Arguments: `{"command":"ls"}`})
		p.Dispatched, p.Args = true, json.RawMessage(`{"command":"rm x"}`)
		if held {
			p.Decision = &agentturn.ToolDecision{Action: agentturn.Defer, Held: true, By: ByPolicy, Reason: "held for approval: allowed by bash(rm:*)"}
		}
		return &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{p}}
	}
	denied := refusedAnswer("call_a", "denied by bash(rm:*)", cut+" Denied by policy: denied by bash(rm:*). Do not pursue the same outcome through a workaround, indirect execution or policy circumvention.")
	for _, tt := range []struct {
		name      string
		ask, deny string
		held      bool
		answers   []agentturn.Answer
		want      agentturn.Answer
	}{
		{"held, denied", "", "bash(rm:*)", true, nil, denied},
		{"approved, denied", "", "bash(rm:*)", false, []agentturn.Answer{agentturn.Approve("call_a")}, denied},
		{"held, asks", "bash(rm:*)", "", true, nil, refusedAnswer("call_a", "not released: approval required by bash(rm:*)", cut+" It now needs approval. Call it again to ask for approval.")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			j := &journal{}
			e := buildFor(t, Policy{Ask: rules(t, tt.ask), Deny: rules(t, tt.deny), Default: Allow()}, WithObserver(j.observe))
			got := released(ctx, t, e, end(tt.held), tt.answers...)
			if !reflect.DeepEqual(got, []agentturn.Answer{tt.want}) {
				t.Errorf("release = %s\nwant %s", dump(got), dump(tt.want))
			}
			if vs := reported(j.all()); vs != fmt.Sprintf("call_a block held=%t by policy: %s", tt.held, tt.want.Reason) {
				t.Errorf("verdicts = %s", vs)
			}
		})
	}
}

// It is released with that dispatch's arguments, whatever a hook would
// rewrite them to: Resume runs it again under the dispatch's key.
func TestReleaseRepeatsTheDispatchAsItWas(t *testing.T) {
	ctx := context.Background()
	e := buildFor(t, Policy{Default: Allow()}, WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		return &agentturn.ToolDecision{Args: json.RawMessage(`{"command":"ls -l"}`)}, nil
	}))
	p := byDefault(&openresponses.FunctionCall{CallID: "call_a", Name: "bash", Arguments: `{"command":"ls"}`})
	p.Dispatched, p.Args = true, json.RawMessage(`{"command":"ls -a"}`)
	p.Decision = &agentturn.ToolDecision{Action: agentturn.Defer, Held: true, By: ByPolicy, Reason: "held for approval: allowed by default", Note: "look first"}
	end := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{p}}
	want := []agentturn.Answer{releasedAnswer("call_a", "allowed by default")}
	if got, err := e.Release(ctx, end); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("release = %s, %v", dump(got), err)
	}
	pending, err := e.Reopen(ctx, end)
	if err != nil || string(pending[0].Args) != `{"command":"ls -a"}` || pending[0].Decision.Note != "look first" {
		t.Errorf("reopened = %s, %v", dump(pending), err)
	}
}

// A context that ends is no refusal: Release, Answers and Reopen return
// its error, no answers and remember nothing. Under rules still in force
// a release reads nothing, so it needs no context.
func TestReleaseUnderADoneContext(t *testing.T) {
	ctx := context.Background()
	after := Policy{Allow: rules(t, "bash(git:*)"), Default: Ask()}
	approve := ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
		return Review{Outcome: Approved}, nil
	})
	for _, how := range ruleChanges {
		t.Run(how, func(t *testing.T) {
			var cancel context.CancelFunc = func() {}
			hook := WithHooks(func(ctx context.Context, _ agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
				cancel()
				return nil, ctx.Err()
			})
			e, j, end := changedRules(ctx, t, how, waited(t), after, []Option{hook}, "git add -A", "git push")
			for name, f := range map[string]func(context.Context) (int, error){
				"Release": func(ctx context.Context) (int, error) {
					out, err := e.Release(ctx, end, agentturn.Approve("call_b"))
					return len(out), err
				},
				"Reopen": func(ctx context.Context) (int, error) {
					out, err := e.Reopen(ctx, end)
					return len(out), err
				},
			} {
				var ending context.Context
				ending, cancel = context.WithCancel(ctx)
				if n, err := f(ending); n != 0 || !errors.Is(err, context.Canceled) {
					t.Errorf("%s = %d, %v", name, n, err)
				}
				cancel()
				cancel = func() {}
			}
			if how != "SetPolicy" && len(e.Runs()) != 0 {
				t.Error("a call was remembered")
			}
			if len(j.all()) != 0 {
				t.Errorf("reported %s", reported(j.all()))
			}
			// The context lives: the calls are released.
			if got, err := e.Release(ctx, end, agentturn.Approve("call_b")); err != nil || len(got) != 2 || got[0].Output != nil {
				t.Errorf("release = %s, %v", dump(got), err)
			}
			var ending context.Context
			ending, cancel = context.WithCancel(ctx)
			defer cancel()
			if got, err := e.Answers(ending, approve, end); got != nil || !errors.Is(err, context.Canceled) {
				t.Errorf("Answers = %s, %v", dump(got), err)
			}
		})
	}
	e := buildFor(t, waited(t))
	infos := batch("run_1", "git add -A", "git push")
	end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
	done, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := e.Release(done, end, agentturn.Approve("call_b")); err != nil || len(got) != 2 {
		t.Errorf("under the rules it waited under = %s, %v", dump(got), err)
	}
}

// A reviewer's approval of a call the rules now deny is the policy's
// refusal, and the reviewer's word is neither reported nor counted. An
// engine that does not remember the call leaves it to the person, since the
// rules no longer ask what they asked, until Reopen has read it.
func TestAnswersUnderChangedRules(t *testing.T) {
	ctx := context.Background()
	after := Policy{Allow: rules(t, "bash(git commit:*)"), Deny: rules(t, "bash(git push:*)"), Default: Ask()}
	for _, how := range ruleChanges {
		t.Run(how, func(t *testing.T) {
			e, j, end := changedRules(ctx, t, how, waited(t), after, nil, "git add -A", "git commit", "git push")
			asked := 0
			approve := ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
				asked++
				return Review{Outcome: Approved, Reason: "fine"}, nil
			})
			want := []agentturn.Answer{
				asksAnswer("call_a", "no rule allows bash: approval required by default"),
				releasedAnswer("call_b", "allowed by bash(git commit:*)"),
				deniedAnswer("call_c", "denied by bash(git push:*)"),
			}
			if how != "SetPolicy" {
				if got, err := e.Answers(ctx, approve, end); len(got) != 0 || !errors.Is(err, ErrUnanswered) || !strings.HasSuffix(err.Error(), ": call_c (bash)") {
					t.Errorf("answers before Reopen = %s, %v", dump(got), err)
				}
				pending, err := e.Reopen(ctx, end)
				if err != nil {
					t.Fatal(err)
				}
				end.Pending = pending
				// The held call asks now, and is the person's; the denied one
				// is nobody's.
				got, err := e.Answers(ctx, approve, end)
				if len(got) != 0 || !errors.Is(err, ErrUnanswered) || err.Error() != "agentpolicy: pending call has no answer: call_a (bash)" || asked != 0 {
					t.Errorf("answers after Reopen = %s, %v", dump(got), err)
				}
				want[0] = agentturn.Approve("call_a")
				if got, err = e.Release(ctx, end, want[0]); err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("release = %s, %v\nwant %s", dump(got), err, dump(want))
				}
				return
			}
			var got []agentturn.Answer
			for range 2 {
				var err error
				if got, err = e.Answers(ctx, approve, end); err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("answers = %s, %v\nwant %s", dump(got), err, dump(want))
				}
			}
			if asked != 1 {
				t.Errorf("the reviewer was asked %d times", asked)
			}
			e.Resumed(ctx, end, got, ranAll)
			if vs := reported(j.all()); vs != "call_a block held=true by policy: not released: no rule allows bash: approval required by default|call_b allow held=true by policy: released: allowed by bash(git commit:*)|call_c block held=false by policy: denied by bash(git push:*)" {
				t.Errorf("verdicts = %s", vs)
			}
			if len(e.reviews) != 0 {
				t.Errorf("counted %+v", e.reviews)
			}
		})
	}
}

// Answers refuses a cut-off call in the words a release does, and its
// verdict still names the rule.
func TestResumedKeepsTheRuleOfACutOffCall(t *testing.T) {
	ctx := context.Background()
	j := &journal{}
	safe := agenttool.New("read", "A tool", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
		agenttool.WithReplay(func(context.Context, json.RawMessage) agenttool.Replay { return agenttool.ReplaySafe }))
	e := buildFor(t, Policy{Deny: rules(t, "read(/etc:*)"), Default: Allow()}, WithObserver(j.observe))
	end := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{{
		Call: &openresponses.FunctionCall{CallID: "c", Name: "read", Arguments: `{"path":"/etc/shadow"}`}, Reason: agentturn.PendingUnknown, Tool: safe,
	}}}
	if _, err := answersResumed(ctx, e, &judge{}, end); err != nil {
		t.Fatal(err)
	}
	if vs := j.all(); len(vs) != 1 || vs[0].Rule == nil || vs[0].Rule.String() != "read(/etc:*)" {
		t.Errorf("reported %+v", vs)
	}
}

// Reopen shows an end's questions as the rules in force put them, for the
// batch git add, held, and git push, asked about.
func TestReopen(t *testing.T) {
	ctx := context.Background()
	const (
		push  = "approval required by bash(git push:*)"
		held  = "held for approval: "
		added = "allowed by bash(git add:*)"
	)
	ok := agentturn.Approve("call_b").WithBy(ByHuman)
	tests := []struct {
		name             string
		allow, ask, deny string
		want             string
		then             []agentturn.Answer
	}{
		{"as it was", "bash(git add:*)", "bash(git push:*)", "",
			"call_a held=true " + held + added + "|call_b held=false " + push,
			[]agentturn.Answer{releasedAnswer("call_a", added), ok}},
		{"allowed by another rule", "bash(git:*)", "bash(git push:*)", "",
			"call_a held=true " + held + "allowed by bash(git:*)|call_b held=false " + push,
			[]agentturn.Answer{releasedAnswer("call_a", "allowed by bash(git:*)"), ok}},
		{"the asked call now allowed is still asked", "bash(git:*)", "", "",
			"call_a held=true " + held + "allowed by bash(git:*)|call_b held=false " + push,
			[]agentturn.Answer{releasedAnswer("call_a", "allowed by bash(git:*)"), ok}},
		{"another question", "bash(git add:*)", "bash(git:*)", "",
			"call_a held=false approval required by bash(git:*)|call_b held=false approval required by bash(git:*)", nil},
		{"the asked call now denied", "bash(git add:*)", "", "bash(git push:*)",
			"call_a held=true " + held + added + "|call_b held=true denied while it waited: denied by bash(git push:*)",
			[]agentturn.Answer{releasedAnswer("call_a", added), deniedAnswer("call_b", "denied by bash(git push:*)")}},
		{"the held call now denied", "", "bash(git push:*)", "bash(git add:*)",
			"call_a held=true denied while it waited: denied by bash(git add:*)|call_b held=false " + push,
			[]agentturn.Answer{deniedAnswer("call_a", "denied by bash(git add:*)"), ok}},
	}
	show := func(pending []agentturn.PendingCall) string {
		var out []string
		for _, p := range pending {
			d := p.Decision
			if d.Action != agentturn.Defer || d.By != ByPolicy {
				t.Errorf("decision = %+v", d)
			}
			out = append(out, fmt.Sprintf("%s held=%t %s", p.Call.CallID, d.Held, d.Reason))
		}
		return strings.Join(out, "|")
	}
	for _, tt := range tests {
		for _, how := range ruleChanges {
			t.Run(tt.name+" by "+how, func(t *testing.T) {
				hooks := 0
				hook := WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
					hooks++
					return nil, nil
				})
				after := Policy{Allow: rules(t, tt.allow), Ask: rules(t, tt.ask), Deny: rules(t, tt.deny), Default: Ask()}
				e, j, end := changedRules(ctx, t, how, waited(t), after, []Option{hook}, "git add -A", "git push")
				before := show(end.Pending)
				pending, err := e.Reopen(ctx, end)
				if err != nil {
					t.Fatal(err)
				}
				if got := show(pending); got != tt.want {
					t.Errorf("reopened = %s\nwant %s", got, tt.want)
				}
				if show(end.Pending) != before {
					t.Error("Reopen changed the end it was given")
				}
				for _, p := range pending {
					v, known := e.Deferred(end.RunID, p.Call.CallID)
					if !known || v.Held != p.Decision.Held || v.Reason != p.Decision.Reason {
						t.Errorf("Deferred(%s) = %+v, %t", p.Call.CallID, v, known)
					}
				}
				// Read once: neither Reopen nor Release decides them again.
				hooks = 0
				again, err := e.Reopen(ctx, end)
				if err != nil || !reflect.DeepEqual(again, pending) {
					t.Errorf("reopened again = %s, %v", dump(again), err)
				}
				end.Pending = pending
				answers := []agentturn.Answer{ok}
				if pending[1].Decision.Held {
					answers = nil // nobody is asked about it
				}
				got, err := e.Release(ctx, end, answers...)
				then := tt.then
				if then == nil {
					// The held call asks now, and has no answer.
					if !errors.Is(err, ErrUnanswered) || !strings.HasSuffix(err.Error(), ": call_a (bash)") {
						t.Errorf("release = %s, %v", dump(got), err)
					}
					got, err = e.Release(ctx, end, agentturn.Approve("call_a"), ok)
					then = []agentturn.Answer{agentturn.Approve("call_a"), ok}
				}
				if err != nil || !reflect.DeepEqual(got, then) {
					t.Errorf("release = %s, %v\nwant %s", dump(got), err, dump(then))
				}
				if hooks != 0 {
					t.Errorf("%d hooks ran again", hooks)
				}
				if len(j.all()) != 0 {
					t.Errorf("reported %s", reported(j.all()))
				}
			})
		}
	}
}

// Once Reopen found a call denied nobody was asked about it, so no later
// rule and no approval lets it run, after another restart too.
func TestReopenedDenialStands(t *testing.T) {
	ctx := context.Background()
	deny := Policy{Deny: rules(t, "bash(git push:*)"), Allow: rules(t, "bash(git add:*)"), Default: Ask()}
	e, _, end := changedRules(ctx, t, "a new engine", waited(t), deny, nil, "git add -A", "git push")
	pending, err := e.Reopen(ctx, end)
	if err != nil {
		t.Fatal(err)
	}
	end.Pending = pending
	want := []agentturn.Answer{releasedAnswer("call_a", "allowed by bash(git add:*)"), deniedAnswer("call_b", "denied by bash(git push:*)")}
	relaxed := Policy{Allow: rules(t, "bash(git:*)"), Default: Allow()}
	if err := e.SetPolicy(ctx, relaxed, "auto"); err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*Engine{"the same engine": e, "another restart": buildFor(t, relaxed)} {
		for _, answers := range [][]agentturn.Answer{nil, {agentturn.Approve("call_b").WithBy(ByHuman)}} {
			if got, err := e.Release(ctx, end, answers...); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s: release = %s, %v", name, dump(got), err)
			}
		}
		if again, err := e.Reopen(ctx, end); err != nil || again[1].Decision.Reason != "denied while it waited: denied by bash(git push:*)" {
			t.Errorf("%s: reopened = %s, %v", name, dump(again), err)
		}
	}
}

// Reopen leaves the calls that wait for another reason than a deferral.
func TestReopenLeavesOtherCalls(t *testing.T) {
	ctx := context.Background()
	e := buildFor(t, Policy{Default: Deny()})
	c := &openresponses.FunctionCall{CallID: "c", Name: "bash", Arguments: `{"command":"ls"}`}
	end := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{
		{Call: c, Reason: agentturn.PendingUnknown},
		{Call: c, Reason: agentturn.PendingUndispatched},
		{Call: c, Reason: agentturn.PendingDeferred, Ran: openresponses.NewFunctionCallOutput("c", "done")},
		{Reason: agentturn.PendingDeferred},
	}}
	got, err := e.Reopen(ctx, end)
	if err != nil || !reflect.DeepEqual(got, end.Pending) || len(e.Runs()) != 0 {
		t.Errorf("reopened = %s, %v", dump(got), err)
	}
	if got, err := e.Reopen(ctx, nil); got != nil || err != nil {
		t.Errorf("a nil end = %s, %v", dump(got), err)
	}
	// Resume decides an undispatched call itself, so its approval stands.
	end.Pending = end.Pending[1:2]
	if got, err := e.Release(ctx, end, agentturn.Approve("c")); err != nil || !reflect.DeepEqual(got, []agentturn.Answer{agentturn.Approve("c")}) {
		t.Errorf("release = %s, %v", dump(got), err)
	}
}

// A grant's rule shadows an ask that the same rule in the policy does not,
// so moving it from one to the other changes the rules.
func TestReleaseWhenAGrantBecomesAPolicyRule(t *testing.T) {
	ctx := ContextWithGrantScope(context.Background(), "main")
	src := Source{Name: "session", Trusted: true, Rank: 1}
	p := Policy{Ask: rules(t, "bash(git push:*)"), Default: Ask()}
	e := buildFor(t, p)
	granted, _ := e.GrantSet(ctx, RuleSet{Source: src, Allow: rules(t, "bash(git push:*)")})
	infos := batch("run_1", "git push", "make")
	end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
	if len(granted) != 1 || !end.Pending[0].Decision.Held {
		t.Fatalf("granted %v, waiting %s", granted, dump(end.Pending))
	}
	e.RevokeScope(ctx)
	if err := e.Grant(ctx, granted[0]); err != nil {
		t.Fatal(err)
	}
	ok := agentturn.Approve("call_b")
	want := []agentturn.Answer{asksAnswer("call_a", "approval required by bash(git push:*)"), ok}
	if got, err := e.Release(ctx, end, ok); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("release = %s, %v", dump(got), err)
	}
}

// Answers decides a cut-off call itself, and its release does not decide
// it again, on the first asking or on the next.
func TestAnswersDecidesACutOffCallOnce(t *testing.T) {
	ctx := context.Background()
	hooks := 0
	safe := agenttool.New("read", "A tool", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
		agenttool.WithReplay(func(context.Context, json.RawMessage) agenttool.Replay { return agenttool.ReplaySafe }))
	e := buildFor(t, Policy{Default: Allow()}, WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		hooks++
		return nil, nil
	}))
	end := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{{
		Call: &openresponses.FunctionCall{CallID: "c", Name: "read", Arguments: `{"path":"a"}`}, Reason: agentturn.PendingUnknown, Tool: safe,
	}}}
	for range 2 {
		if got, err := e.Answers(ctx, &judge{}, end); err != nil || len(got) != 1 || got[0].Output != nil {
			t.Fatalf("answers = %s, %v", dump(got), err)
		}
	}
	if hooks != 1 {
		t.Errorf("the hook ran %d times", hooks)
	}
}

// A context that ends in the release of a turn the bound stopped is its
// own error, not the bound's, since there are no answers to resume with.
func TestAnswersAtTheBoundUnderADoneContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ending := false
	hook := WithHooks(func(ctx context.Context, _ agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if ending {
			cancel()
		}
		return nil, ctx.Err()
	})
	e := buildFor(t, Policy{Default: Ask()}, hook, WithDenialBound(DenialBound{Consecutive: 1}))
	infos := batch("run_1", "good", "bad")
	end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
	if err := e.SetPolicy(ctx, Policy{Ask: rules(t, "bash(ls:*)"), Default: Ask()}, "a mode change"); err != nil {
		t.Fatal(err)
	}
	ending = true
	got, err := e.Answers(ctx, &judge{}, end)
	if got != nil || !errors.Is(err, context.Canceled) || errors.Is(err, ErrDenialBound) {
		t.Errorf("answers = %s, %v", dump(got), err)
	}
}

// runs reports whether an answer lets the call id run.
func runs(answers []agentturn.Answer, id string) bool {
	for _, a := range answers {
		if a.CallID == id {
			return a.Output == nil
		}
	}
	return false
}

// A call the engine remembers belongs to the scope it was decided in, with
// those it inherited, whatever the release's context carries: its grants
// decide it, and its hooks and claims are shown it.
func TestARememberedCallKeepsItsScope(t *testing.T) {
	main := ContextWithGrantScope(context.Background(), "main")
	child := ContextWithInheritedScope(ContextWithGrantScope(context.Background(), "child"), "main")
	src := Source{Name: "session", Trusted: true, Rank: 1}
	for _, tt := range []struct {
		name    string
		decided context.Context
		shown   string
	}{{"its own", main, "main []"}, {"inherited", child, "child [main]"}, {"none", context.Background(), " []"}} {
		for name, ctx := range map[string]context.Context{"no scope": context.Background(), "another": ContextWithInheritedScope(ContextWithGrantScope(context.Background(), "other"), "third")} {
			t.Run(tt.name+", released with "+name, func(t *testing.T) {
				var shown []string
				hook := func(ctx context.Context, _ agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
					shown = append(shown, fmt.Sprint(GrantScopeFromContext(ctx), " ", inheritedScopes(ctx)))
					return nil, nil
				}
				e := buildFor(t, Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}, WithHooks(hook))
				infos := batch("run_1", "ls", "make")
				end := pendingOf("run_1", infos, decideAll(t, tt.decided, e, infos))
				grant := main
				if tt.name == "none" {
					grant = context.Background()
				}
				e.GrantSet(grant, RuleSet{Source: src, Deny: rules(t, "bash(make:*)")})
				e.GrantSet(ctx, RuleSet{Source: Source{Name: "elsewhere", Trusted: true, Rank: 1}, Allow: rules(t, "bash")})
				shown = nil
				got, err := e.Release(ctx, end, agentturn.Approve("call_b"))
				if err != nil || !runs(got, "call_a") || runs(got, "call_b") {
					t.Errorf("release = %s, %v", dump(got), err)
				}
				// The denied call reaches no hook.
				if len(shown) != 1 || shown[0] != tt.shown {
					t.Errorf("the hook was shown %q, want %q", shown, tt.shown)
				}
				pending, err := e.Reopen(ctx, end)
				if err != nil || !strings.HasPrefix(pending[1].Decision.Reason, deniedPrefix) {
					t.Errorf("reopened = %s, %v", dump(pending), err)
				}
				if again, err := e.Release(ctx, end); err != nil || !runs(again, "call_a") || runs(again, "call_b") || len(shown) != 2 {
					t.Errorf("release after Reopen = %s, %v, %d hooks", dump(again), err, len(shown))
				}
			})
		}
	}
}

// The rules change after Reopen decided a call and before it returns: the
// call is remembered under those that decided it.
func TestReopenWhileTheRulesChange(t *testing.T) {
	ctx := context.Background()
	deny := Policy{Deny: rules(t, "bash(ls:*)"), Default: Ask()}
	allow := Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}
	infos := batch("run_1", "ls", "make")
	end := pendingOf("run_1", infos, decideAll(t, ctx, buildFor(t, allow), infos))
	var e *Engine
	var once sync.Once
	e = buildFor(t, allow, WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		once.Do(func() { _ = e.SetPolicy(ctx, deny, "meanwhile") })
		return nil, nil
	}))
	pending, err := e.Reopen(ctx, end)
	if err != nil {
		t.Fatal(err)
	}
	end.Pending = pending
	want := []agentturn.Answer{deniedAnswer("call_a", "denied by bash(ls:*)"), agentturn.Approve("call_b")}
	if got, err := e.Release(ctx, end, agentturn.Approve("call_b")); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("release = %s, %v", dump(got), err)
	}
}

// A grant ends between Reopen's start and its decision, and comes back: the
// call is remembered under the rules that decided it, not those of the
// start, so the release reads it again.
func TestReopenKeepsTheRulesItDecidedUnder(t *testing.T) {
	ctx := context.Background()
	allow := Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}
	noLs := RuleSet{Source: Source{Name: "session", Trusted: true, Rank: 1}, Deny: rules(t, "bash(ls:*)")}
	infos := batch("run_1", "ls", "make")
	end := pendingOf("run_1", infos, decideAll(t, ctx, buildFor(t, allow), infos))
	for i := range end.Pending {
		end.Pending[i].Tool = nil
	}
	var e *Engine
	e = buildFor(t, allow, WithTools(func(string) (agenttool.Tool, bool) {
		e.Revoke(ctx, "session")
		return shellFixture.tool, true
	}))
	e.GrantSet(ctx, noLs)
	pending, err := e.Reopen(ctx, end)
	if err != nil || pending[0].Decision.Reason != "held for approval: allowed by bash(ls:*)" {
		t.Fatalf("reopened = %s, %v", dump(pending), err)
	}
	end.Pending = pending
	for i := range end.Pending {
		end.Pending[i].Tool = shellFixture.tool
	}
	e.GrantSet(ctx, noLs)
	want := []agentturn.Answer{deniedAnswer("call_a", "denied by bash(ls:*)"), agentturn.Approve("call_b")}
	if got, err := e.Release(ctx, end, agentturn.Approve("call_b")); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("release = %s, %v", dump(got), err)
	}
}

// A bare approval is of what the engine decided. After Reopen a front that
// did not give the agent the pending calls it returned still runs that, and
// never the arguments on the record, which nobody read.
func TestReleaseOfAReopenedCallRunsWhatWasDecided(t *testing.T) {
	ctx := context.Background()
	mk := func() *agentturn.RunEnd {
		return &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{{
			Call:     &openresponses.FunctionCall{CallID: "call_a", Name: "bash", Arguments: `{"command":"ls"}`},
			Reason:   agentturn.PendingDeferred,
			Tool:     shellFixture.tool,
			Args:     json.RawMessage(`{"command":"rm -rf x"}`),
			Decision: deferredByDefault("bash"),
		}}}
	}
	p := Policy{Deny: rules(t, "bash(rm:*)"), Default: Ask()}
	ok := agentturn.Approve("call_a").WithBy(ByHuman)
	// Without Reopen the record's are what would run, and are decided.
	if got, err := buildFor(t, p).Release(ctx, mk(), ok); err != nil || !reflect.DeepEqual(got, []agentturn.Answer{deniedAnswer("call_a", "denied by bash(rm:*)")}) {
		t.Errorf("release = %s, %v", dump(got), err)
	}
	e, end := buildFor(t, p), mk()
	pending, err := e.Reopen(ctx, end)
	if err != nil || pending[0].Args != nil {
		t.Fatalf("reopened = %s, %v", dump(pending), err)
	}
	want := ok
	want.Args = json.RawMessage(`{"command":"ls"}`)
	if got, err := e.Release(ctx, end, ok); err != nil || !reflect.DeepEqual(got, []agentturn.Answer{want}) {
		t.Errorf("release of the end as it was = %s, %v", dump(got), err)
	}
	end.Pending = pending
	if got, err := e.Release(ctx, end, ok); err != nil || !reflect.DeepEqual(got, []agentturn.Answer{ok}) {
		t.Errorf("release of the reopened end = %s, %v", dump(got), err)
	}
}

// Reopen returns a call it could not evaluate as it was, asked or held, and
// remembers nothing of it: what failed may pass, and the release decides.
func TestReopenLeavesACallItCannotRead(t *testing.T) {
	ctx := context.Background()
	broken := true
	failing := func() error {
		if broken {
			return errors.New("not connected")
		}
		return nil
	}
	shell := func(claim bool) agenttool.Tool {
		run := func(context.Context, agenttool.NoArgs) (string, error) { return "", nil }
		if !claim {
			return agenttool.New("shell", "Runs a command", run)
		}
		return agenttool.New("shell", "Runs a command", run, agenttool.WithFacts(func(context.Context, json.RawMessage) (agenttool.Facts, error) {
			return agenttool.Facts{}, failing()
		}))
	}
	tests := []struct {
		name string
		opts []Option
		why  string
	}{
		{"no tool yet", []Option{WithTools(func(string) (agenttool.Tool, bool) { return shell(false), !broken })}, "no tool of that name is known"},
		{"a failing hook", []Option{WithTools(toolFixture{shell(false)}.lookup), WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) { return nil, failing() })}, "not connected"},
		{"a failing claim", []Option{WithTools(toolFixture{shell(true)}.lookup)}, "not connected"},
	}
	for _, tt := range tests {
		for _, held := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s held=%t", tt.name, held), func(t *testing.T) {
				broken = true
				e, err := Build(Policy{Allow: rules(t, "shell"), Default: Ask()}, nil, tt.opts...)
				if err != nil {
					t.Fatal(err)
				}
				end := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{{
					Call:     &openresponses.FunctionCall{CallID: "call_a", Name: "shell", Arguments: `{}`},
					Reason:   agentturn.PendingDeferred,
					Decision: &agentturn.ToolDecision{Action: agentturn.Defer, Held: held, By: ByPolicy, Reason: heldPrefix + "allowed by shell"},
				}}}
				var ok []agentturn.Answer
				if !held {
					ok = []agentturn.Answer{agentturn.Approve("call_a").WithBy(ByHuman)}
				}
				pending, err := e.Reopen(ctx, end)
				if err != nil || !reflect.DeepEqual(pending, end.Pending) || len(e.Runs()) != 0 {
					t.Errorf("reopened = %s, %v, remembered %v", dump(pending), err, e.Runs())
				}
				got, err := e.Release(ctx, end, ok...)
				if err != nil || runs(got, "call_a") || !strings.HasPrefix(got[0].Reason, "shell call could not be evaluated: ") || !strings.HasSuffix(got[0].Reason, tt.why) {
					t.Errorf("release while it fails = %s, %v", dump(got), err)
				}
				broken = false
				if got, err := e.Release(ctx, end, ok...); err != nil || !runs(got, "call_a") {
					t.Errorf("release after = %s, %v", dump(got), err)
				}
			})
		}
	}
}

// The report of an asked call Reopen found denied says it was asked about,
// not held, and names the rule and its source.
func TestResumedReportsAReopenedDenialAsItWas(t *testing.T) {
	ctx := context.Background()
	deny := rules(t, "bash(git push:*)")
	deny[0].Source = Source{Name: "managed", Trusted: true, Rank: 2}
	after := Policy{Allow: rules(t, "bash(git add:*)"), Deny: deny, Default: Ask()}
	for _, how := range ruleChanges {
		for _, reopened := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s reopened=%t", how, reopened), func(t *testing.T) {
				e, j, end := changedRules(ctx, t, how, waited(t), after, nil, "git add -A", "git push")
				pending, err := e.Reopen(ctx, end)
				if err != nil {
					t.Fatal(err)
				}
				if reopened {
					end.Pending = pending
				}
				released(ctx, t, e, end)
				vs := j.all()
				if got := reported(vs); got != "call_a allow held=true by policy: released: allowed by bash(git add:*)|call_b block held=false by policy: denied by bash(git push:*)" {
					t.Errorf("reported %s", got)
				} else if vs[1].Rule == nil || vs[1].Rule.Source.Name != "managed" || vs[1].Subject != "git push" {
					t.Errorf("reported %+v", vs[1])
				}
			})
		}
	}
}

// A refusal's verdict is reported for the answers the run was resumed with:
// those of an earlier release too, once, none that the front replaced, and
// none a front never resumed with.
func TestResumedReportsTheAnswersResumedWith(t *testing.T) {
	ctx := context.Background()
	ok := agentturn.Approve("call_b").WithBy(ByHuman)
	denies := func(s string) Policy {
		return Policy{Allow: rules(t, "bash(git add:*)"), Deny: rules(t, s), Default: Ask()}
	}
	setup := func(t *testing.T) (*Engine, *journal, *agentturn.RunEnd, []agentturn.Answer) {
		e, j, end := changedRules(ctx, t, "SetPolicy", waited(t), denies("bash(git push:*)"), nil, "git add -A", "git push")
		first, err := e.Release(ctx, end, ok)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.SetPolicy(ctx, denies("bash(git:*)"), "stricter"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Release(ctx, end, ok); err != nil {
			t.Fatal(err)
		}
		j.verdicts = nil
		return e, j, end, first
	}
	const blocked = "call_b block held=false by policy: denied by bash(git push:*)"
	const added = "call_a allow held=true by policy: released: allowed by bash(git add:*)"

	e, j, end, first := setup(t)
	e.Resumed(ctx, end, first, ranAll)
	if got := reported(j.all()); got != added+"|"+blocked || len(e.refusals) != 0 {
		t.Errorf("resumed with the first release: %s, %d kept", got, len(e.refusals))
	}

	// The front answered the refused call itself after all.
	e, j, end, first = setup(t)
	first[1] = agentturn.Output(openresponses.NewFunctionCallOutput("call_b", "I pushed it")).WithBy(ByHuman)
	e.Resumed(ctx, end, first, ranAll)
	if got := reported(j.all()); got != added || len(e.refusals) != 0 {
		t.Errorf("resumed with the front's own: %s, %d kept", got, len(e.refusals))
	}

	// A resume that did not start is a run of its own, and the same answers
	// are given to it again.
	e, j, end, first = setup(t)
	failed := &agentturn.RunEnd{RunID: "run_2", Pending: end.Pending}
	e.Resumed(ctx, end, first, failed)
	if len(j.all()) != 0 {
		t.Errorf("a resume that did not start: %s", reported(j.all()))
	}
	e.Resumed(ctx, failed, first, ranAll)
	if vs := j.all(); reported(vs) != added+"|"+blocked || vs[1].RunID != "run_2" || vs[1].Rule == nil {
		t.Errorf("the resume after it: %+v", vs)
	}

	// Never resumed: dropped with the run.
	e, _, end, _ = setup(t)
	e.Forget(end.RunID)
	if len(e.refusals) != 0 {
		t.Errorf("%d refusals kept of a forgotten run", len(e.refusals))
	}
}

// A person who approves a call the bound sent them has answered, though the
// rules then refuse it: the count starts again. A reviewer has not.
func TestAnOverruledApprovalAtTheBoundIsAnAnswer(t *testing.T) {
	ctx := context.Background()
	for by, left := range map[string]int{ByHuman: 0, "": 0, ByAgent: 1} {
		t.Run("by "+by, func(t *testing.T) {
			e := buildFor(t, Policy{Default: Ask()}, WithReviewer(&judge{}, nil), WithDenialBound(DenialBound{Consecutive: 1}))
			infos := batch("run_1", "bad")
			end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
			if v, _ := e.Deferred("run_1", "call_a"); !v.AtBound || len(e.reviews) != 1 {
				t.Fatalf("waiting: %+v, %d counts", v, len(e.reviews))
			}
			if err := e.SetPolicy(ctx, Policy{Deny: rules(t, "bash(bad:*)"), Default: Ask()}, "a mode change"); err != nil {
				t.Fatal(err)
			}
			if got := released(ctx, t, e, end, agentturn.Approve("call_a").WithBy(by)); runs(got, "call_a") {
				t.Errorf("released %s", dump(got))
			}
			if len(e.reviews) != left {
				t.Errorf("%d counts kept, want %d", len(e.reviews), left)
			}
		})
	}
}

// A hook that answers otherwise is seen once the host says so with a
// SetPolicy, of the same rules even, and not before.
func TestSetPolicyHasTheHooksReadAgain(t *testing.T) {
	ctx := context.Background()
	plan := false
	hook := WithHooks(func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if plan {
			return &agentturn.ToolDecision{Action: agentturn.Block, Reason: "plan mode"}, nil
		}
		return nil, nil
	})
	p := Policy{Allow: rules(t, "bash(ls:*)"), Default: Ask()}
	e := buildFor(t, p, hook)
	infos := batch("run_1", "ls", "make")
	end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
	plan = true
	ok := agentturn.Approve("call_b").WithBy(ByHuman)
	if got, err := e.Release(ctx, end, ok); err != nil || !runs(got, "call_a") || !runs(got, "call_b") {
		t.Errorf("before the host said so = %s, %v", dump(got), err)
	}
	if err := e.SetPolicy(ctx, p, "plan mode"); err != nil {
		t.Fatal(err)
	}
	want := []agentturn.Answer{deniedAnswer("call_a", "plan mode"), deniedAnswer("call_b", "plan mode")}
	if got, err := e.Release(ctx, end, ok); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("after = %s, %v", dump(got), err)
	}
}

// Whatever the rules become, no asked call is released without an answer.
func TestNoChangeReleasesAnAskedCallUnanswered(t *testing.T) {
	ctx := context.Background()
	afters := []Policy{
		{Default: Allow()},
		{Allow: rules(t, "bash"), Default: Allow()},
		{Ask: rules(t, "bash"), Default: Ask()},
		{Allow: rules(t, "bash(git:*)"), Default: Ask()},
	}
	for i, after := range afters {
		for _, how := range ruleChanges {
			for _, reopen := range []bool{false, true} {
				e, _, end := changedRules(ctx, t, how, waited(t), after, nil, "git add -A", "git push", "make")
				if reopen {
					pending, err := e.Reopen(ctx, end)
					if err != nil {
						t.Fatal(err)
					}
					end.Pending = pending
				}
				got, err := e.Release(ctx, end)
				if err == nil || !strings.Contains(err.Error(), "call_b") || !strings.Contains(err.Error(), "call_c") {
					t.Errorf("%d %s reopen=%t: release = %s, %v", i, how, reopen, dump(got), err)
				}
				for _, id := range []string{"call_b", "call_c"} {
					if runs(got, id) {
						t.Errorf("%d %s reopen=%t: %s runs unanswered", i, how, reopen, id)
					}
				}
			}
		}
	}
}

// Calls wait, are reopened and released while the rules change: for the race
// detector, and none goes unanswered.
func TestReleaseRacesTheRules(t *testing.T) {
	ctx := context.Background()
	a := waited(t)
	b := Policy{Allow: rules(t, "bash(git commit:*)"), Deny: rules(t, "bash(git add:*)"), Default: Ask()}
	src := Source{Name: "session", Trusted: true, Rank: 1}
	e := buildFor(t, a, WithObserver(func(context.Context, Verdict) {}))
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			switch i % 4 {
			case 0:
				_ = e.SetPolicy(ctx, b, "b")
			case 1:
				e.GrantSet(ctx, RuleSet{Source: src, Allow: rules(t, "bash(make:*)")})
			case 2:
				_ = e.SetPolicy(ctx, a, "a")
			case 3:
				e.Revoke(ctx, "session")
			}
		}
	}()
	var workers sync.WaitGroup
	for w := range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range 300 {
				run := "run_" + string(rune('a'+w)) + "_" + string(rune('0'+i%10))
				infos := batch(run, "git add -A", "git commit -m x", "git push")
				ds := make([]*agentturn.ToolDecision, len(infos))
				for k, info := range infos {
					d, err := e.Decide(ctx, info)
					if err != nil {
						t.Error(err)
						return
					}
					ds[k] = d
				}
				end := pendingOf(run, infos, ds)
				if len(end.Pending) == 0 {
					continue
				}
				if i%2 == 0 {
					if p, err := e.Reopen(ctx, end); err == nil {
						end.Pending = p
					}
				}
				var answers []agentturn.Answer
				for _, p := range end.Pending {
					if !p.Decision.Held {
						answers = append(answers, agentturn.Approve(p.Call.CallID).WithBy(ByHuman))
					}
				}
				got, err := e.Release(ctx, end, answers...)
				if err != nil {
					t.Error(err)
				}
				e.Resumed(ctx, end, got, ranAll)
			}
		}()
	}
	workers.Wait()
	close(stop)
	wg.Wait()
}

// Which questions a reviewer may answer after Reopen: those it could answer
// before, asked in the same words. The rest are the person's.
func TestReopenedQuestionsOfAReviewer(t *testing.T) {
	ctx := context.Background()
	ranked := func(rank int, s string) []Rule {
		out := rules(t, s)
		for i := range out {
			out[i].Source = Source{Name: "managed", Trusted: true, Rank: rank}
		}
		return out
	}
	const push = "bash(git push:*)"
	add := rules(t, "bash(git add:*)")
	same := Policy{Allow: add, Ask: rules(t, push), Default: Ask()}
	tests := []struct {
		name          string
		before, after Policy
		asked, left   string
	}{
		{"the same question", same, same, "call_b", ""},
		{"another question", same, Policy{Allow: add, Default: Ask()}, "", "call_b (bash)"},
		{"a held call that asks now", same, Policy{Ask: rules(t, push), Default: Ask()}, "call_b", "call_a (bash)"},
		{"the person's own", Policy{Allow: add, Ask: ranked(1, push), Default: Ask()}, Policy{Allow: add, Ask: ranked(0, push), Default: Ask()}, "", "call_b (bash)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _, end := changedRules(ctx, t, "SetPolicy", tt.before, tt.after, nil, "git add -A", "git push")
			pending, err := e.Reopen(ctx, end)
			if err != nil {
				t.Fatal(err)
			}
			end.Pending = pending
			var asked []string
			_, err = e.Answers(ctx, ReviewerFunc(func(_ context.Context, info agentturn.ToolCallInfo, _ Verdict) (Review, error) {
				asked = append(asked, info.Call.CallID)
				return Review{Outcome: Approved}, nil
			}), end)
			if strings.Join(asked, " ") != tt.asked || (err == nil) != (tt.left == "") || err != nil && !strings.HasSuffix(err.Error(), ": "+tt.left) {
				t.Errorf("asked about %v, %v", asked, err)
			}
		})
	}
}

// The rules change while the reviewer judges the call after a cut-off one
// the policy allowed to run again: that one is read again, and runs only
// when they still allow it. Resumed reports what came of it.
func TestAnswersReadsACutOffCallAgain(t *testing.T) {
	ctx := context.Background()
	const cut = "The call was cut off before it finished and may have run; it was not run again. "
	safe := agenttool.New("read", "A tool", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
		agenttool.WithReplay(func(context.Context, json.RawMessage) agenttool.Replay { return agenttool.ReplaySafe }))
	call := &openresponses.FunctionCall{CallID: "c", Name: "read", Arguments: `{"path":"a"}`}
	for name, tt := range map[string]struct {
		after Policy
		want  agentturn.Answer
	}{
		"denied": {Policy{Deny: rules(t, "read"), Default: Ask()}, refusedAnswer("c", "denied by read",
			cut+"Denied by policy: denied by read. Do not pursue the same outcome through a workaround, indirect execution or policy circumvention.")},
		"asked about":   {Policy{Ask: rules(t, "read"), Default: Ask()}, refusedAnswer("c", "not released: approval required by read", cut+"It now needs approval. Call it again to ask for approval.")},
		"still allowed": {Policy{Allow: rules(t, "read"), Default: Ask()}, agentturn.Approve("c").WithBy(ByPolicy).WithReason("run again: replay safe; allowed by read")},
	} {
		t.Run(name, func(t *testing.T) {
			j := &journal{}
			e := buildFor(t, Policy{Allow: rules(t, "read"), Default: Ask()}, WithObserver(j.observe))
			infos := batch("run_1", "make")
			end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
			end.Pending = slices.Insert(end.Pending, 0, agentturn.PendingCall{Call: call, Reason: agentturn.PendingUnknown, Tool: safe})
			r := ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
				return Review{Outcome: Approved}, e.SetPolicy(ctx, tt.after, "a mode change")
			})
			got, err := e.Answers(ctx, r, end)
			if err != nil || len(got) != 2 || !reflect.DeepEqual(got[0], tt.want) || got[1].Output != nil {
				t.Fatalf("answers = %s, %v\nwant first %s", dump(got), err, dump([]agentturn.Answer{tt.want}))
			}
			j.verdicts = nil
			e.Resumed(ctx, end, got, &agentturn.RunEnd{RunID: "run_2"})
			if vs := j.all(); len(vs) != 2 || vs[0].Reason != tt.want.Reason || (vs[0].Action == agentturn.Block) != (tt.want.Output != nil) {
				t.Errorf("reported %s", reported(vs))
			}
		})
	}
}

// Every refusal of a run is kept until it is resumed, however many.
func TestResumedReportsEveryRefusal(t *testing.T) {
	ctx := context.Background()
	j := &journal{}
	e := buildFor(t, Policy{Deny: rules(t, "bash"), Default: Ask()}, WithObserver(j.observe))
	const n = 1100
	end := &agentturn.RunEnd{RunID: "run_1"}
	var approvals []agentturn.Answer
	for i := range n {
		c := bash(fmt.Sprintf("c%d", i), "rm x").Call
		end.Pending = append(end.Pending, agentturn.PendingCall{Call: c, Reason: agentturn.PendingDeferred, Decision: &agentturn.ToolDecision{Action: agentturn.Defer, By: ByPolicy, Reason: "asked"}})
		approvals = append(approvals, agentturn.Approve(c.CallID).WithBy(ByHuman))
	}
	got, err := e.Release(ctx, end, approvals...)
	if err != nil {
		t.Fatal(err)
	}
	e.Resumed(ctx, end, got, ranAll)
	if len(j.all()) != n || len(e.refusals) != 0 {
		t.Errorf("%d of %d reported, %d runs kept", len(j.all()), n, len(e.refusals))
	}
}

// A refusal belongs to the run it was given in, also of a call Reopen found
// denied in a run before it: it is reported once, for that run, and gone.
func TestARefusalBelongsToTheRunOfItsRelease(t *testing.T) {
	ctx := context.Background()
	after := Policy{Allow: rules(t, "bash(git add:*)"), Deny: rules(t, "bash(git push:*)"), Default: Ask()}
	for _, reopen := range []bool{false, true} {
		e, j, end := changedRules(ctx, t, "SetPolicy", waited(t), after, nil, "git add -A", "git push")
		ok := agentturn.Approve("call_b").WithBy(ByHuman)
		if reopen {
			var err error
			if end.Pending, err = e.Reopen(ctx, end); err != nil {
				t.Fatal(err)
			}
		}
		got, err := e.Release(ctx, end, ok)
		if err != nil {
			t.Fatal(err)
		}
		next := &agentturn.RunEnd{RunID: "run_2", Pending: end.Pending}
		e.Resumed(ctx, end, got, next)
		if got, err = e.Release(ctx, next, ok); err != nil {
			t.Fatal(err)
		}
		e.Resumed(ctx, next, got, ranAll)
		vs := slices.DeleteFunc(j.all(), func(v Verdict) bool { return v.CallID != "call_b" })
		if len(vs) != 1 || vs[0].RunID != "run_2" || vs[0].Action != agentturn.Block || len(e.refusals) != 0 {
			t.Errorf("reopened=%t: %+v, %d runs kept", reopen, vs, len(e.refusals))
		}
	}
}
