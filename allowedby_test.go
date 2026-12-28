package agentpolicy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// allowedBy says what allowed each part of v's call, "" for nothing.
func allowedBy(v Verdict) string {
	var out []string
	for _, a := range v.AllowedBy {
		switch {
		case a.Rule == nil:
			out = append(out, "default")
		case a.Confined:
			out = append(out, "confined "+a.Rule.cite())
		default:
			out = append(out, a.Rule.cite())
		}
	}
	return strings.Join(out, ", ")
}

func TestAVerdictNamesWhatAllowedEveryPart(t *testing.T) {
	ctx := context.Background()
	// The parts of a line, and one no rule names for a line that writes a file.
	splits := map[string]ToolMatcher{"edit": {Match: PrefixMatcher("path")}, "bash": {Match: PrefixMatcher("command"), Subjects: func(ctx context.Context, args json.RawMessage) ([]Subject, error) {
		subjects, err := shellSplit(ctx, args)
		if cmd, _ := stringField(args, "command"); strings.Contains(cmd, "--output") {
			sentinel, _ := json.Marshal(map[string]string{"command": "$(...) " + cmd})
			subjects = append(subjects, Subject{Args: sentinel, Text: cmd})
		}
		return subjects, err
	}}}
	reads := rules(t, "bash(cd:*) bash(cat:*) bash(git log:*)")
	lax, strict := Policy{Allow: reads, Default: Allow()}, Policy{Allow: reads, Ask: rules(t, "bash(git push:*)"), Default: Ask()}
	tainted := WithConstraints(func(context.Context, agentturn.ToolCallInfo) ([]Subject, error) {
		return []Subject{{Tool: "tainted", Args: json.RawMessage(`{}`)}}, nil
	})
	hook := func(d agentturn.ToolDecision) Option { return WithHooks(hookOn("cat", d)) }
	approves := WithReviewer(ReviewerFunc(func(context.Context, agentturn.ToolCallInfo, Verdict) (Review, error) {
		return Review{Outcome: Approved}, nil
	}), nil)
	tests := []struct {
		name    string
		policy  Policy
		opts    []Option
		command string
		action  agentturn.ToolAction
		rule    string // the verdict's own, as it was
		want    string
	}{
		{"the default allows the rest", lax, nil, "cd x && rm -rf y", agentturn.Allow, "bash(cd:*)", "bash(cd:*), default"},
		{"in a pipe", lax, nil, "cat a | python b", agentturn.Allow, "bash(cat:*)", "bash(cat:*), default"},
		{"a part no rule names", lax, nil, "git log --output=f", agentturn.Allow, "bash(git log:*)", "bash(git log:*), default"},
		{"rules allow every part", strict, nil, "cd x && cat a && git log", agentturn.Allow, "bash(cd:*)", "bash(cd:*), bash(cat:*), bash(git log:*)"},
		{"one part", strict, nil, "cat a", agentturn.Allow, "bash(cat:*)", "bash(cat:*)"},
		{"the default alone", lax, nil, "make", agentturn.Allow, "", "default"},
		{"a constraint allows nothing", strict, []Option{tainted}, "cat a", agentturn.Allow, "bash(cat:*)", "bash(cat:*)"},
		{"a hook with nothing to say", strict, []Option{hook(agentturn.ToolDecision{Reason: "fine"})}, "cat a", agentturn.Allow, "bash(cat:*)", "bash(cat:*)"},
		{"a rewrite is what ran", lax, []Option{hook(agentturn.ToolDecision{Args: json.RawMessage(`{"command":"cat a | tee b"}`)})}, "cat a", agentturn.Allow, "bash(cat:*)", "bash(cat:*), default"},

		{"an ask", strict, nil, "cat a && make", agentturn.Defer, "", ""},
		{"a rule's ask", strict, nil, "cat a && git push", agentturn.Defer, "bash(git push:*)", ""},
		{"a hook's ask", lax, []Option{hook(agentturn.ToolDecision{Action: agentturn.Defer, Reason: "asks"})}, "cat a", agentturn.Defer, "", ""},
		{"a hook's block", lax, []Option{hook(agentturn.ToolDecision{Action: agentturn.Block, Reason: "no"})}, "cat a", agentturn.Block, "", ""},
		{"an answering hook", strict, []Option{WithAnsweringHooks(hookOn("cat", agentturn.ToolDecision{Reason: "yes"}))}, "cat a && make", agentturn.Allow, "", ""},
		{"a reviewer", strict, []Option{approves}, "cat a && make", agentturn.Allow, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var j journal
			e, err := Build(tt.policy, splits, append(tt.opts, WithObserver(j.observe))...)
			if err != nil {
				t.Fatal(err)
			}
			info := bash("c1", tt.command)
			decide(t, ctx, e, info)
			v := j.all()[0]
			if v.Action != tt.action || ruleString(v.Rule) != tt.rule || allowedBy(v) != tt.want {
				t.Errorf("%s by rule %q, allowed by %q, want %s by rule %q, allowed by %q", actionName(v.Action), ruleString(v.Rule), allowedBy(v), actionName(tt.action), tt.rule, tt.want)
			}
			if w, err := e.Would(ctx, info); err != nil || tt.name != "a reviewer" && allowedBy(w) != tt.want {
				t.Errorf("Would is allowed by %q, %v", allowedBy(w), err)
			}
			if _, data := v.Record(); strings.Contains(string(data), "allowed_by") || strings.Contains(string(data), "AllowedBy") {
				t.Errorf("on the record: %s", data)
			}
		})
	}
}

func TestAConfinedPartIsNotAllowedByItsAskRule(t *testing.T) {
	var j journal
	e, err := Build(Policy{Ask: rules(t, "bash"), Default: Allow()}, nil, WithObserver(j.observe))
	if err != nil {
		t.Fatal(err)
	}
	info := call("c1", "bash", `{"command":"ls"}`)
	info.Tool = sandboxedBash()
	decide(t, context.Background(), e, info)
	if got := allowedBy(j.all()[0]); got != "confined bash" {
		t.Errorf("allowed by %q", got)
	}
}

// A person's "yes, always" is a rule from then on, and its source says whose.
func TestAGrantedRuleAllowsUnderItsSource(t *testing.T) {
	ctx := ContextWithGrantScope(context.Background(), "conversation_1")
	var j journal
	e := buildFor(t, Policy{Default: Ask()}, WithObserver(j.observe))
	e.GrantSet(ctx, RuleSet{Source: Source{Name: "person", Trusted: true}, Allow: rules(t, "bash(make test)")})
	decide(t, ctx, e, bash("c1", "make test"))
	vs := j.all()
	last := len(vs) - 1
	for _, v := range vs[:last] {
		if v.Grant == "" || v.AllowedBy != nil {
			t.Errorf("the grant's own verdict: %+v", v)
		}
	}
	if by := vs[last].AllowedBy; len(by) != 1 || by[0].Rule == nil || by[0].Rule.Spec != "make test" || by[0].Rule.Source.Name != "person" {
		t.Errorf("allowed by %+v", by)
	}
}

// Whatever ends the policy's word for a call takes the list with it.
func TestWhatAPersonOrAStopDecidedIsAllowedByNoRule(t *testing.T) {
	ctx := context.Background()
	pushAsks := Policy{Allow: rules(t, "bash(ls:*)"), Ask: rules(t, "bash(push:*)"), Default: Ask()}

	// Approved for one use.
	j := &journal{}
	e := buildFor(t, pushAsks, WithObserver(j.observe))
	e.ApproveOnce(ctx, bash("c0", "push").Call)
	decide(t, ctx, e, bash("c1", "push"))
	for _, v := range j.all() {
		if v.Action != agentturn.Allow || v.AllowedBy != nil {
			t.Errorf("approved once: %+v", v)
		}
	}

	verdicts := func(j *journal) (out []string) {
		for _, v := range j.all() {
			out = append(out, v.CallID+" "+actionName(v.Action)+" "+allowedBy(v))
		}
		return out
	}
	// Answered in the run: the call beside is released, or stopped by a
	// refusal that ends the turn.
	ends := WithHooks(hookOn("push", agentturn.ToolDecision{Terminate: true}))
	for _, tt := range []struct {
		name   string
		answer agenttool.Answer
		want   []string
	}{
		{"accepted", agenttool.Answer{Action: agenttool.ActionAccept}, []string{"call_a allow bash(ls:*)", "call_b allow "}},
		{"declined", agenttool.Answer{Action: agenttool.ActionDecline}, []string{"call_a block ", "call_b block "}},
	} {
		j = &journal{}
		asking, _ := askingCtx(tt.answer)
		decideAll(t, asking, buildFor(t, pushAsks, WithObserver(j.observe), WithAskInRun(), ends), batch("run_1", "ls", "push"))
		if got := verdicts(j); !slices.Equal(got, tt.want) {
			t.Errorf("%s in the run: %q, want %q", tt.name, got, tt.want)
		}
	}
	// An answer stands for a call a rule allows by the time it is decided.
	j = &journal{}
	asking, _ := askingCtx(agenttool.Answer{Action: agenttool.ActionAccept})
	e = buildFor(t, pushAsks, WithObserver(j.observe), WithAskInRun())
	infos := batch("run_1", "ls", "make")
	decide(t, asking, e, infos[0])
	if err := e.Grant(ctx, rules(t, "bash(make)")[0]); err != nil {
		t.Fatal(err)
	}
	decide(t, asking, e, infos[1])
	if vs := j.all(); vs[len(vs)-1].By != ByHuman || vs[len(vs)-1].AllowedBy != nil {
		t.Errorf("answered before a grant: %+v", vs[len(vs)-1])
	}
	// A call cut off, whose rewrite a rule allows and its tool will not run
	// again with.
	j = &journal{}
	keyed := agenttool.New("bash", "A shell", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
		agenttool.WithReplay(func(context.Context, json.RawMessage) agenttool.Replay { return agenttool.ReplayKeyed }))
	cut := &agentturn.RunEnd{RunID: "run_1", Pending: []agentturn.PendingCall{{Call: bash("c1", "ls").Call, Reason: agentturn.PendingAborted, Tool: keyed, IdempotencyKey: "k"}}}
	e = buildFor(t, pushAsks, WithObserver(j.observe), WithHooks(hookOn("ls", agentturn.ToolDecision{Args: json.RawMessage(`{"command":"ls -l"}`)})))
	if _, err := answersResumed(ctx, e, &judge{}, cut); err != nil {
		t.Fatal(err)
	}
	if vs := j.all(); len(vs) != 1 || vs[0].Action != agentturn.Block || !strings.Contains(vs[0].Reason, "rewrote the arguments") || vs[0].AllowedBy != nil {
		t.Errorf("not run again: %+v", vs)
	}

	// Answered at the run's end: a held call keeps what allowed it, over its
	// release, and a stop takes it away.
	for _, tt := range []struct {
		name   string
		answer agentturn.Answer
		want   string
	}{
		{"approved", agentturn.Approve("call_b"), "call_a allow bash(ls:*)"},
		{"refused", agentturn.Refuse(openresponses.NewFunctionCallOutput("call_b", "no")), "call_a block "},
	} {
		j = &journal{}
		e = buildFor(t, pushAsks, WithObserver(j.observe))
		infos := batch("run_1", "ls", "push")
		end := pendingOf("run_1", infos, decideAll(t, ctx, e, infos))
		released(ctx, t, e, end, tt.answer)
		if got, want := verdicts(j), []string{"call_a defer bash(ls:*)", "call_b defer ", tt.want}; !slices.Equal(got, want) {
			t.Errorf("%s at the end: %q, want %q", tt.name, got, want)
		}
	}
}
