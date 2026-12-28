package agentpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// ranAll is the end of a resumed run that took every call it was
// answered with: none is pending.
var ranAll = &agentturn.RunEnd{Reason: agentturn.ReasonDone}

// released is [Engine.Release] as a front that answered every asked
// call sees it, the answers and no error, followed by [Engine.Resumed]
// as the resumed run starts.
func released(ctx context.Context, t *testing.T, e *Engine, end *agentturn.RunEnd, answers ...agentturn.Answer) []agentturn.Answer {
	t.Helper()
	out, err := e.Release(ctx, end, answers...)
	if err != nil {
		t.Fatalf("release: %v", err)
	}
	e.Resumed(ctx, end, out, ranAll)
	return out
}

// batch builds the hook's view of each call of a batch, one bash
// command per call, in the model's order.
func batch(runID string, commands ...string) []agentturn.ToolCallInfo {
	calls := make([]*openresponses.FunctionCall, len(commands))
	for i, c := range commands {
		args, _ := json.Marshal(map[string]string{"command": c})
		calls[i] = &openresponses.FunctionCall{CallID: "call_" + string(rune('a'+i)), Name: "bash", Arguments: string(args)}
	}
	infos := make([]agentturn.ToolCallInfo, len(calls))
	for i, c := range calls {
		infos[i] = agentturn.ToolCallInfo{RunID: runID, Turn: 1, Call: c, Args: json.RawMessage(c.Arguments), Batch: calls, Index: i}
	}
	return infos
}

func TestDecideHoldsTheBatchForAnAsk(t *testing.T) {
	ctx := context.Background()
	policy := Policy{
		Allow:   rules(t, "bash(git add:*) bash(git commit:*) bash(git status:*)"),
		Deny:    rules(t, "bash(rm:*)"),
		Ask:     rules(t, "bash(git push:*)"),
		Default: Ask(),
	}
	type want struct {
		action agentturn.ToolAction
		held   bool
		rule   string
		reason string
	}
	tests := []struct {
		name     string
		commands []string
		want     []want
	}{
		{name: "an ask holds the allowed calls before it", commands: []string{"git add -A", "git commit -m wip", "git push --force"}, want: []want{
			{agentturn.Defer, true, "bash(git add:*)", "held for approval: allowed by bash(git add:*)"},
			{agentturn.Defer, true, "bash(git commit:*)", "held for approval: allowed by bash(git commit:*)"},
			{agentturn.Defer, false, "bash(git push:*)", "approval required by bash(git push:*)"},
		}},
		{name: "and the allowed calls after it", commands: []string{"git push", "git status"}, want: []want{
			{agentturn.Defer, false, "bash(git push:*)", "approval required by bash(git push:*)"},
			{agentturn.Defer, true, "bash(git status:*)", "held for approval: allowed by bash(git status:*)"},
		}},
		{name: "a denied call stays denied", commands: []string{"git status", "rm -rf /", "git push"}, want: []want{
			{agentturn.Defer, true, "bash(git status:*)", "held for approval: allowed by bash(git status:*)"},
			{agentturn.Block, false, "bash(rm:*)", "denied by bash(rm:*)"},
			{agentturn.Defer, false, "bash(git push:*)", "approval required by bash(git push:*)"},
		}},
		{name: "the default asks and holds too", commands: []string{"git status", "npm test"}, want: []want{
			{agentturn.Defer, true, "bash(git status:*)", "held for approval: allowed by bash(git status:*)"},
			{agentturn.Defer, false, "", "no rule allows bash: approval required by default"},
		}},
		{name: "no ask, nothing held", commands: []string{"git add -A", "git status"}, want: []want{
			{agentturn.Allow, false, "bash(git add:*)", "allowed by bash(git add:*)"},
			{agentturn.Allow, false, "bash(git status:*)", "allowed by bash(git status:*)"},
		}},
		{name: "a batch of one", commands: []string{"git status"}, want: []want{
			{agentturn.Allow, false, "bash(git status:*)", "allowed by bash(git status:*)"},
		}},
	}
	for _, tc := range tests {
		j := &journal{}
		e, err := Build(policy, testMatchers, WithObserver(j.observe))
		if err != nil {
			t.Fatal(err)
		}
		infos := batch("run_1", tc.commands...)
		for i, info := range infos {
			d, err := e.Decide(ctx, info)
			if err != nil {
				t.Fatalf("%s[%d]: %v", tc.name, i, err)
			}
			w := tc.want[i]
			if d.Action != w.action || d.Held != w.held || d.Reason != w.reason || d.By != "policy" {
				t.Errorf("%s[%d]: decision = %+v, want %+v", tc.name, i, d, w)
			}
			// The same call in the same batch decides the same.
			if d2, _ := e.Decide(ctx, info); !reflect.DeepEqual(d, d2) {
				t.Errorf("%s[%d]: decisions differ: %+v then %+v", tc.name, i, d, d2)
			}
		}
		vs := j.all()
		if len(vs) != 2*len(tc.want) {
			t.Fatalf("%s: %d verdicts, want %d", tc.name, len(vs), 2*len(tc.want))
		}
		for i, w := range tc.want {
			v := vs[2*i]
			rule := ""
			if v.Rule != nil {
				rule = v.Rule.String()
			}
			if v.Action != w.action || v.Held != w.held || rule != w.rule || v.Reason != w.reason || v.CallID != infos[i].Call.CallID || v.Tool != "bash" || v.RunID != "run_1" || v.Turn != 1 {
				t.Errorf("%s[%d]: verdict = %+v, want %+v", tc.name, i, v, w)
			}
			// Deferred returns what deferred a call, asked or held, and
			// nothing for one that was not.
			got, ok := e.Deferred("run_1", infos[i].Call.CallID)
			if ok != (w.action == agentturn.Defer) || (ok && !reflect.DeepEqual(got, v)) {
				t.Errorf("%s[%d]: Deferred = %+v, %v", tc.name, i, got, ok)
			}
		}
	}
}

func TestRelease(t *testing.T) {
	ctx := context.Background()
	policy := Policy{Allow: rules(t, "bash(git add:*) bash(git commit:*)"), Ask: rules(t, "bash(git push:*)"), Default: Deny()}
	setup := func(t *testing.T) (*Engine, *journal, *agentturn.RunEnd) {
		j := &journal{}
		e, err := Build(policy, testMatchers, WithObserver(j.observe))
		if err != nil {
			t.Fatal(err)
		}
		end := &agentturn.RunEnd{RunID: "run_1", Reason: agentturn.ReasonInputRequired}
		for _, info := range batch("run_1", "git add -A", "git commit -m wip", "git push") {
			if d, _ := e.Decide(ctx, info); d.Action != agentturn.Defer {
				t.Fatalf("%s: %+v", info.Call.CallID, d)
			}
			end.Pending = append(end.Pending, agentturn.PendingCall{Call: info.Call, Reason: agentturn.PendingDeferred})
		}
		j.verdicts = nil
		return e, j, end
	}
	reasons := func(j *journal) string {
		var out []string
		for _, v := range j.all() {
			if !v.Held {
				t.Errorf("release verdict without Held: %+v", v)
			}
			out = append(out, v.CallID+" "+v.Reason)
		}
		return strings.Join(out, "|")
	}

	// An approval of the ask releases the held calls, which run with
	// the batch.
	e, j, end := setup(t)
	got := released(ctx, t, e, end, agentturn.Approve("call_c").WithNote("ok, once"))
	want := []agentturn.Answer{
		agentturn.Approve("call_a").WithBy(ByPolicy).WithReason("released: allowed by bash(git add:*)"),
		agentturn.Approve("call_b").WithBy(ByPolicy).WithReason("released: allowed by bash(git commit:*)"),
		agentturn.Approve("call_c").WithNote("ok, once"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("released = %s\nwant %s", dump(got), dump(want))
	}
	if r := reasons(j); r != "call_a released: allowed by bash(git add:*)|call_b released: allowed by bash(git commit:*)" {
		t.Errorf("verdicts = %q", r)
	}
	for _, v := range j.all() {
		if v.Action != agentturn.Allow || v.Rule == nil || v.RunID != "run_1" || v.Turn != 1 || v.Tool != "bash" {
			t.Errorf("release verdict = %+v", v)
		}
	}

	releaseA := agentturn.Approve("call_a").WithBy(ByPolicy).WithReason("released: allowed by bash(git add:*)")
	releaseB := agentturn.Approve("call_b").WithBy(ByPolicy).WithReason("released: allowed by bash(git commit:*)")

	// A refusal that lets the turn go on releases them too: the policy
	// allowed them, and the model sees the one refusal.
	e, j, end = setup(t)
	refusal := agentturn.Output(openresponses.NewFunctionCallOutput("call_c", "no"))
	if got := released(ctx, t, e, end, refusal); !reflect.DeepEqual(got, []agentturn.Answer{releaseA, releaseB, refusal}) {
		t.Errorf("released after a refusal = %s", dump(got))
	}
	if r := reasons(j); r != "call_a released: allowed by bash(git add:*)|call_b released: allowed by bash(git commit:*)" {
		t.Errorf("verdicts = %q", r)
	}

	// A refusal that ends the turn refuses them with text the model
	// reads, and the turn ends with nothing of the batch run.
	e, j, end = setup(t)
	stop := agentturn.Refuse(openresponses.NewFunctionCallOutput("call_c", "no, stop"))
	got = released(ctx, t, e, end, stop)
	want = []agentturn.Answer{
		agentturn.Output(openresponses.NewFunctionCallOutput("call_a", "The call was held for an approval and the turn was stopped; the call did not run.")).WithBy(ByPolicy).WithReason("not released: the turn was stopped by the answer to call_c (bash)"),
		agentturn.Output(openresponses.NewFunctionCallOutput("call_b", "The call was held for an approval and the turn was stopped; the call did not run.")).WithBy(ByPolicy).WithReason("not released: the turn was stopped by the answer to call_c (bash)"),
		stop,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("released after a stop = %s\nwant %s", dump(got), dump(want))
	}
	if r := reasons(j); r != "call_a not released: the turn was stopped by the answer to call_c (bash)|call_b not released: the turn was stopped by the answer to call_c (bash)" {
		t.Errorf("verdicts = %q", r)
	}
	for _, v := range j.all() {
		if v.Action != agentturn.Block || v.Rule != nil {
			t.Errorf("stop verdict = %+v", v)
		}
	}

	// A held call the front answered itself keeps the front's answer,
	// and an answer for a call that is not pending is kept after the
	// rest.
	e, j, end = setup(t)
	own := agentturn.Output(openresponses.NewFunctionCallOutput("call_a", "I ran it myself"))
	stray := agentturn.Approve("call_z")
	if got := released(ctx, t, e, end, stray, agentturn.Approve("call_c"), own); !reflect.DeepEqual(got, []agentturn.Answer{own, releaseB, agentturn.Approve("call_c"), stray}) {
		t.Errorf("own answer kept = %s", dump(got))
	}
	if len(j.all()) != 1 {
		t.Errorf("verdicts = %+v", j.all())
	}

	// Once the resumed run started, the calls it answered are
	// forgotten, so a second release of the same end has nothing to
	// answer them with and says which calls.
	got, err := e.Release(ctx, end, agentturn.Approve("call_c"))
	if !errors.Is(err, ErrUnanswered) || err.Error() != "agentpolicy: pending call has no answer: call_a (bash), call_b (bash)" {
		t.Errorf("second release: err = %v", err)
	}
	if !reflect.DeepEqual(got, []agentturn.Answer{agentturn.Approve("call_c")}) {
		t.Errorf("second release = %s", dump(got))
	}

	// A release missing an answer is a preview: it names the call,
	// forgets nothing and journals nothing, so the front answers the
	// call and releases again.
	e, j, end = setup(t)
	preview, err := e.Release(ctx, end)
	if !errors.Is(err, ErrUnanswered) || err.Error() != "agentpolicy: pending call has no answer: call_c (bash)" {
		t.Errorf("release with no answers: err = %v", err)
	}
	if !reflect.DeepEqual(preview, []agentturn.Answer{releaseA, releaseB}) {
		t.Errorf("preview = %s", dump(preview))
	}
	if len(j.all()) != 0 {
		t.Errorf("a preview journalled %+v", j.all())
	}
	for _, id := range []string{"call_a", "call_b", "call_c"} {
		if _, ok := e.Deferred("run_1", id); !ok {
			t.Errorf("a preview forgot %s", id)
		}
	}
	if got := released(ctx, t, e, end, agentturn.Approve("call_c")); len(got) != 3 {
		t.Errorf("release after the preview = %s", dump(got))
	}
	if r := reasons(j); r != "call_a released: allowed by bash(git add:*)|call_b released: allowed by bash(git commit:*)" {
		t.Errorf("verdicts after the preview = %q", r)
	}
	if runs := e.Runs(); len(runs) != 0 {
		t.Errorf("runs after the release = %v", runs)
	}

	// A held call listed twice is answered and journalled once.
	e, j, end = setup(t)
	end.Pending = append(end.Pending, end.Pending[0])
	if got := released(ctx, t, e, end, agentturn.Approve("call_c")); len(got) != 3 || len(j.all()) != 2 {
		t.Errorf("a duplicate held call = %s, %d verdicts", dump(got), len(j.all()))
	}

	// A pending call the engine never deferred is named too, and a nil
	// end returns the answers as they are.
	e, _, end = setup(t)
	end.Pending = append(end.Pending, agentturn.PendingCall{Call: &openresponses.FunctionCall{CallID: "call_x", Name: "read"}, Reason: agentturn.PendingDeferred})
	if _, err := e.Release(ctx, end, agentturn.Approve("call_c")); !errors.Is(err, ErrUnanswered) || err.Error() != "agentpolicy: pending call has no answer: call_x (read)" {
		t.Errorf("a call the engine never deferred: err = %v", err)
	}
	if got, err := e.Release(ctx, nil, agentturn.Approve("call_c")); err != nil || len(got) != 1 {
		t.Errorf("nil end = %s, %v", dump(got), err)
	}
}

// One engine serves every agent of a product: what one run defers is
// not forgotten when another run decides. The scenario is the round 2
// codex-permissions study's, a main agent holding a batch of three
// while a sub-agent runs one allowed call on the same engine.
func TestEngineServesSeveralRuns(t *testing.T) {
	ctx := context.Background()
	e, err := Build(Policy{
		Allow:   rules(t, "bash(git add:*) bash(git commit:*)"),
		Ask:     rules(t, "bash(git push:*)"),
		Default: Ask(),
	}, testMatchers)
	if err != nil {
		t.Fatal(err)
	}
	end := &agentturn.RunEnd{RunID: "run_main", Reason: agentturn.ReasonInputRequired}
	for _, info := range batch("run_main", "git add -A", "git push --force", "git commit -m wip") {
		if d, _ := e.Decide(ctx, info); d.Action != agentturn.Defer {
			t.Fatalf("%s: %+v", info.Call.CallID, d)
		}
		end.Pending = append(end.Pending, agentturn.PendingCall{Call: info.Call, Reason: agentturn.PendingDeferred})
	}

	// A sub-agent decides one call on the same engine while the user is
	// being asked.
	sub := call("call_sub", "bash", `{"command":"git add docs"}`)
	sub.RunID = "run_sub"
	sub.Batch = []*openresponses.FunctionCall{sub.Call}
	if d, _ := e.Decide(ctx, sub); d.Action != agentturn.Allow {
		t.Fatalf("the sub-agent's call = %+v", d)
	}

	// The main agent's three calls are still the engine's, held and
	// asked as they were.
	for i, want := range []bool{true, false, true} {
		id := end.Pending[i].Call.CallID
		v, ok := e.Deferred("run_main", id)
		if !ok || v.Held != want {
			t.Errorf("Deferred(run_main, %s) = %+v, %v", id, v, ok)
		}
		if _, ok := e.Deferred("run_sub", id); ok {
			t.Errorf("%s is known to the sub-agent's run", id)
		}
	}
	answers, err := e.Release(ctx, end, agentturn.Approve(end.Pending[1].Call.CallID))
	if err != nil || len(answers) != 3 {
		t.Fatalf("Release built %d answers for 3 pending calls: %v", len(answers), err)
	}
	e.Resumed(ctx, end, answers, ranAll)

	// A reviewer sees the asked call alone, not the held ones.
	e2, err := Build(Policy{Allow: rules(t, "bash(git add:*)"), Ask: rules(t, "bash(git push:*)"), Default: Ask()}, testMatchers)
	if err != nil {
		t.Fatal(err)
	}
	end2 := &agentturn.RunEnd{RunID: "run_main", Reason: agentturn.ReasonInputRequired}
	for _, info := range batch("run_main", "git add -A", "git push --force") {
		e2.Decide(ctx, info)
		end2.Pending = append(end2.Pending, agentturn.PendingCall{Call: info.Call, Reason: agentturn.PendingDeferred})
	}
	e2.Decide(ctx, sub)
	var reviewed []string
	answers, err = e2.Answers(ctx, ReviewerFunc(func(_ context.Context, info agentturn.ToolCallInfo, _ Verdict) (Review, error) {
		reviewed = append(reviewed, info.Call.CallID)
		return Review{Outcome: Approved}, nil
	}), end2)
	if err != nil || len(answers) != 2 || len(reviewed) != 1 || reviewed[0] != "call_b" {
		t.Errorf("Answers reviewed %v and built %d answers: %v", reviewed, len(answers), err)
	}

	// Forget drops what a run that ended another way left behind: the
	// release answered and forgot the main agent's calls, and the
	// sub-agent's own ask is still waiting.
	asked := call("call_sub_push", "bash", `{"command":"git push docs"}`)
	asked.RunID = "run_sub"
	e.Decide(ctx, asked)
	if got := e.Runs(); len(got) != 1 || got[0] != "run_sub" {
		t.Errorf("runs after the release = %v", got)
	}
	e.Forget("run_sub")
	if got := e.Runs(); len(got) != 0 {
		t.Errorf("runs after Forget = %v", got)
	}
}

// The hold decides a batch once, not once per pair: the loop hands
// the hook every call of the batch before any runs, and deciding the
// whole batch per call ran the product's splitter ninety extra times
// on a batch of ten.
func TestBatchIsDecidedOnce(t *testing.T) {
	ctx := context.Background()
	splits := 0
	matchers := map[string]ToolMatcher{"bash": {
		Match: PrefixMatcher("command"),
		Subjects: func(ctx context.Context, args json.RawMessage) ([]Subject, error) {
			splits++
			return shellSplit(ctx, args)
		},
	}}
	e, err := Build(Policy{Allow: rules(t, "bash(git:*)"), Ask: rules(t, "bash(git push:*)"), Default: Ask()}, matchers)
	if err != nil {
		t.Fatal(err)
	}
	commands := []string{"git status", "git diff", "git log", "git add -A", "git commit -m x"}
	infos := batch("run_1", commands...)
	for _, info := range infos {
		if d, _ := e.Decide(ctx, info); d.Action != agentturn.Allow {
			t.Fatalf("%s: %+v", info.Call.CallID, d)
		}
	}
	// One split for each call's own verdict, plus one pass over the
	// batch: linear, where it was one pass per call.
	if want := 2 * len(commands); splits > want {
		t.Errorf("the splitter ran %d times for %d calls, want at most %d", splits, len(commands), want)
	}

	// A policy that changes is a batch decided again, so a grant
	// mid-batch is not read from a stale count.
	splits = 0
	if err := e.Grant(ctx, Rule{Tool: "bash", Spec: "npm test:*"}); err != nil {
		t.Fatal(err)
	}
	if d, _ := e.Decide(ctx, infos[0]); d.Action != agentturn.Allow {
		t.Fatalf("after the grant: %+v", d)
	}
	if splits < 2 {
		t.Errorf("the batch was read from a stale count: %d splits", splits)
	}

	// An ask anywhere in the batch holds the rest, cache or no cache.
	e2, err := Build(Policy{Allow: rules(t, "bash(git:*)"), Ask: rules(t, "bash(git push:*)"), Default: Ask()}, matchers)
	if err != nil {
		t.Fatal(err)
	}
	held := batch("run_2", "git status", "git push --force", "git log")
	for i, info := range held {
		d, _ := e2.Decide(ctx, info)
		if d.Action != agentturn.Defer {
			t.Errorf("held[%d] = %+v", i, d)
		}
	}
}

// The batch cache never carries a reading across batches or between
// calls that share an ID: a provider that numbers its calls by position
// reuses call_0 every turn, and nothing validates that IDs are unique
// or set.
func TestBatchCacheIsTheBatchs(t *testing.T) {
	ctx := context.Background()
	mk := func(runID string, turn int, ids []string, names ...string) []agentturn.ToolCallInfo {
		calls := make([]*openresponses.FunctionCall, len(names))
		for i, n := range names {
			calls[i] = &openresponses.FunctionCall{CallID: ids[i], Name: n, Arguments: "{}"}
		}
		infos := make([]agentturn.ToolCallInfo, len(calls))
		for i, c := range calls {
			infos[i] = agentturn.ToolCallInfo{RunID: runID, Turn: turn, Call: c, Args: json.RawMessage("{}"), Batch: calls, Index: i}
		}
		return infos
	}
	tests := []struct {
		name    string
		batches [][]agentturn.ToolCallInfo
	}{
		{name: "positional IDs in the next turn", batches: [][]agentturn.ToolCallInfo{
			mk("run_1", 1, []string{"call_0", "call_1"}, "bash", "read"),
			mk("run_1", 2, []string{"call_0", "call_1"}, "read", "bash"),
		}},
		{name: "positional IDs in another run", batches: [][]agentturn.ToolCallInfo{
			mk("run_1", 1, []string{"call_0", "call_1"}, "bash", "read"),
			mk("run_2", 1, []string{"call_0", "call_1"}, "read", "bash"),
		}},
		{name: "empty IDs", batches: [][]agentturn.ToolCallInfo{
			mk("run_1", 1, []string{"", ""}, "read", "bash"),
		}},
		{name: "duplicate IDs", batches: [][]agentturn.ToolCallInfo{
			mk("run_1", 1, []string{"x", "x"}, "read", "bash"),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := Build(Policy{Allow: rules(t, "read"), Ask: rules(t, "bash"), Default: Allow()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, infos := range tt.batches {
				for _, info := range infos {
					if d, _ := e.Decide(ctx, info); d.Action != agentturn.Defer {
						t.Errorf("turn %d %s %s: %+v, want it held or asked", info.Turn, info.Call.CallID, info.Call.Name, d)
					}
				}
			}
		})
	}
}

// A hook given to WithHooks is inside the batch hold: its ask holds the
// siblings, before and after it, and its block of a call the policy
// asked about leaves nothing held.
func TestHooksAreInsideTheHold(t *testing.T) {
	ctx := context.Background()
	policy := Policy{
		Allow:   rules(t, "bash(git:*)"),
		Ask:     rules(t, "bash(npm install:*)"),
		Default: Allow(),
	}
	command := func(info agentturn.ToolCallInfo) string {
		var a struct{ Command string }
		_ = json.Unmarshal(info.Args, &a)
		return a.Command
	}
	meter := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if strings.HasPrefix(command(info), "curl") {
			return &agentturn.ToolDecision{Action: agentturn.Defer, Reason: "fetches are metered"}, nil
		}
		return nil, nil
	}
	noInstalls := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if strings.HasPrefix(command(info), "npm install") {
			return &agentturn.ToolDecision{Action: agentturn.Block, Reason: "installs are blocked", By: ByHuman}, nil
		}
		return nil, nil
	}
	short := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if command(info) == "git status" {
			return &agentturn.ToolDecision{Args: json.RawMessage(`{"command":"git status --short"}`), Note: "short form"}, nil
		}
		return nil, nil
	}
	type want struct {
		action agentturn.ToolAction
		held   bool
		reason string
		by     string
	}
	tests := []struct {
		name     string
		commands []string
		want     []want
		// runs is how many runs the engine holds deferred calls for
		// once the batch is decided.
		runs int
	}{
		{name: "a hook's ask holds the call before it", commands: []string{"git add -A", "curl example.com"}, runs: 1, want: []want{
			{agentturn.Defer, true, "held for approval: allowed by bash(git:*)", ByPolicy},
			{agentturn.Defer, false, "fetches are metered", ByPolicy},
		}},
		{name: "a hook's ask holds the call after it", commands: []string{"curl example.com", "git add -A"}, runs: 1, want: []want{
			{agentturn.Defer, false, "fetches are metered", ByPolicy},
			{agentturn.Defer, true, "held for approval: allowed by bash(git:*)", ByPolicy},
		}},
		{name: "a hook's block of the engine's ask holds nothing", commands: []string{"git add -A", "npm install left-pad"}, runs: 0, want: []want{
			{agentturn.Allow, false, "allowed by bash(git:*)", ByPolicy},
			{agentturn.Block, false, "installs are blocked", ByHuman},
		}},
		{name: "a hook that allows changes nothing", commands: []string{"git add -A", "ls"}, runs: 0, want: []want{
			{agentturn.Allow, false, "allowed by bash(git:*)", ByPolicy},
			{agentturn.Allow, false, "allowed by default", ByPolicy},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := &journal{}
			e, err := Build(policy, testMatchers, WithObserver(j.observe), WithHooks(nil, meter), WithHooks(noInstalls))
			if err != nil {
				t.Fatal(err)
			}
			for i, info := range batch("r", tt.commands...) {
				d, err := e.Decide(ctx, info)
				if err != nil {
					t.Fatal(err)
				}
				w := tt.want[i]
				v := j.all()[i]
				if d.Action != w.action || d.Reason != w.reason || d.By != w.by || v.Held != w.held || v.Reason != w.reason {
					t.Errorf("%s: decision %+v, verdict held=%v %q; want %v held=%v %q by %q", tt.commands[i], d, v.Held, v.Reason, w.action, w.held, w.reason, w.by)
				}
			}
			if got := len(e.Runs()); got != tt.runs {
				t.Errorf("engine holds %d run(s), want %d", got, tt.runs)
			}
		})
	}

	// A held call is released with the arguments and the note a hook
	// gave it.
	e, err := Build(policy, testMatchers, WithHooks(meter, short))
	if err != nil {
		t.Fatal(err)
	}
	infos := batch("r", "git status", "curl example.com")
	var decisions []*agentturn.ToolDecision
	for _, info := range infos {
		d, err := e.Decide(ctx, info)
		if err != nil {
			t.Fatal(err)
		}
		decisions = append(decisions, d)
	}
	if d := decisions[0]; d.Action != agentturn.Defer || string(d.Args) != `{"command":"git status --short"}` || d.Note != "short form" {
		t.Errorf("git status: %+v", d)
	}
	end := pendingEnd("r", infos[0].Call, infos[1].Call)
	no := agentturn.Output(openresponses.NewFunctionCallOutput("call_b", "no"))
	wantAnswers := []agentturn.Answer{
		// The hook's note is the held decision's, which the loop says on
		// release; the answer does not repeat it.
		agentturn.ApproveWith("call_a", json.RawMessage(`{"command":"git status --short"}`)).WithBy(ByPolicy).WithReason("released: allowed by bash(git:*)"),
		no,
	}
	if got := released(ctx, t, e, end, no); !reflect.DeepEqual(got, wantAnswers) {
		t.Errorf("released %s\nwant %s", dump(got), dump(wantAnswers))
	}

	// A hook's error fails its own call's decision, and holds the
	// siblings that read it.
	failing := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
		if strings.HasPrefix(command(info), "curl") {
			return nil, errors.New("meter unavailable")
		}
		return nil, nil
	}
	e, err = Build(policy, testMatchers, WithHooks(failing))
	if err != nil {
		t.Fatal(err)
	}
	infos = batch("r", "git add -A", "curl example.com")
	if d, err := e.Decide(ctx, infos[0]); err != nil || d.Action != agentturn.Defer || d.Reason != "held for approval: allowed by bash(git:*)" {
		t.Errorf("sibling of a failing hook: %+v, %v", d, err)
	}
	if _, err := e.Decide(ctx, infos[1]); err == nil || err.Error() != "meter unavailable" {
		t.Errorf("failing hook: err = %v", err)
	}
}

// A nested call, one a tool made with agentturn.Invoke, is decided and
// reported as any call is, but the engine remembers no deferral for
// it: the loop settles it inline, with the invoking tool's elicitor or
// a refusal, and it never ends the run pending, so nothing would
// forget it. A call the model made, asking in the same run, is
// remembered as before. (agentturn#208)
func TestDecideRemembersNoDeferralForANestedCall(t *testing.T) {
	ctx := context.Background()
	j := &journal{}
	e, err := Build(Policy{
		Allow:   rules(t, "bash(git add:*)"),
		Ask:     rules(t, "bash(git push:*)"),
		Default: Ask(),
	}, testMatchers, WithObserver(j.observe))
	if err != nil {
		t.Fatal(err)
	}
	model := call("call_model", "bash", `{"command":"git push origin"}`)
	model.RunID = "run_main"
	model.Batch = []*openresponses.FunctionCall{model.Call}
	nested := call("call_nested", "bash", `{"command":"git push origin"}`)
	nested.RunID = "run_main"
	nested.Parent = "call_model"
	nested.Batch = []*openresponses.FunctionCall{nested.Call}
	allowed := call("call_nested_add", "bash", `{"command":"git add -A"}`)
	allowed.RunID = "run_main"
	allowed.Parent = "call_model"
	allowed.Batch = []*openresponses.FunctionCall{allowed.Call}

	for _, info := range []agentturn.ToolCallInfo{model, nested, allowed} {
		if _, err := e.Decide(ctx, info); err != nil {
			t.Fatal(err)
		}
	}
	// Each call is a verdict through the observer, the nested one's
	// included, with the policy's reason.
	var got []string
	for _, v := range j.all() {
		got = append(got, fmt.Sprintf("%s %v held=%v %s", v.CallID, v.Action, v.Held, v.Reason))
	}
	want := []string{
		fmt.Sprintf("call_model %v held=false approval required by bash(git push:*)", agentturn.Defer),
		fmt.Sprintf("call_nested %v held=false approval required by bash(git push:*)", agentturn.Defer),
		fmt.Sprintf("call_nested_add %v held=false allowed by bash(git add:*)", agentturn.Allow),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("verdicts = %q\nwant %q", got, want)
	}
	if _, ok := e.Deferred("run_main", "call_model"); !ok {
		t.Error("the model's deferred call is not remembered")
	}
	if _, ok := e.Deferred("run_main", "call_nested"); ok {
		t.Error("a nested call's deferral is remembered")
	}

	// The run ends with the model's call pending alone, and the
	// release forgets the run: nothing the nested call left behind.
	end := &agentturn.RunEnd{RunID: "run_main", Reason: agentturn.ReasonInputRequired, Pending: []agentturn.PendingCall{{Call: model.Call, Reason: agentturn.PendingDeferred}}}
	released(ctx, t, e, end, agentturn.Approve("call_model"))
	if runs := e.Runs(); len(runs) != 0 {
		t.Errorf("runs after the release = %v", runs)
	}
}

// TestASiblingThatCouldNotBeEvaluated checks what the batch hold makes
// of a sibling whose reading failed. One whose subjects, or a hook's
// rewrite's, could not be evaluated is blocked and nobody is asked
// about it, so it holds nothing, and its block is kept for the batch:
// its own decision reads that block even though the failure has passed
// by then, and the splitter or hook is not asked again. One that could
// not be read at all, its hook having failed or its splitter having
// failed while the decision's context was done, holds the call and is
// not kept: a later call of the same batch reads it again and, the
// failure passed, is not held, and the sibling's own decision reads it
// as that later reading did.
func TestASiblingThatCouldNotBeEvaluated(t *testing.T) {
	command := func(args json.RawMessage) string {
		c, _ := stringField(args, "command")
		return c
	}
	tests := []struct {
		name string
		// failing is true for the first reading of the sibling only.
		split func(ctx context.Context, failing bool) error
		hook  func(failing bool) (*agentturn.ToolDecision, error)
		// ctx is the context the first call is decided under.
		ctx func() context.Context
		// holds is whether the first call is held beside the sibling;
		// blocked, for a sibling that does not hold, is the reason of
		// the sibling's own decision, its kept block.
		holds   bool
		blocked string
	}{
		{name: "a splitter that fails once", split: func(_ context.Context, failing bool) error {
			if failing {
				return errors.New("the executor did not answer")
			}
			return nil
		}, blocked: "bash call could not be evaluated: the executor did not answer"},
		{name: "a splitter whose context is done", split: func(ctx context.Context, _ bool) error {
			return ctx.Err()
		}, ctx: func() context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}, holds: true},
		{name: "a hook that fails once", hook: func(failing bool) (*agentturn.ToolDecision, error) {
			if failing {
				return nil, errors.New("the hook did not answer")
			}
			return nil, nil
		}, holds: true},
		{name: "a hook's rewrite that cannot be split once", hook: func(failing bool) (*agentturn.ToolDecision, error) {
			if failing {
				return &agentturn.ToolDecision{Args: json.RawMessage(`{"command":"git log $(x)"}`)}, nil
			}
			return nil, nil
		}, blocked: "bash call could not be evaluated: command substitution is not supported"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads := 0
			matchers := map[string]ToolMatcher{"bash": {
				Match: PrefixMatcher("command"),
				Subjects: func(ctx context.Context, args json.RawMessage) ([]Subject, error) {
					if command(args) == "git log" {
						reads++
						if tt.split != nil {
							if err := tt.split(ctx, reads == 1); err != nil {
								return nil, err
							}
						}
					}
					return shellSplit(ctx, args)
				},
			}}
			hookReads := 0
			hook := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
				if tt.hook == nil || command(info.Args) != "git log" {
					return nil, nil
				}
				hookReads++
				return tt.hook(hookReads == 1)
			}
			// The siblings are read with the tool the loop hands, so the
			// sibling's own decision is the reading the hold kept.
			e, err := Build(Policy{Allow: rules(t, "bash(git:*)"), Default: Ask()}, matchers, WithHooks(hook), WithTools(shellFixture.lookup))
			if err != nil {
				t.Fatal(err)
			}
			first := context.Background()
			if tt.ctx != nil {
				first = tt.ctx()
			}
			infos := shellFixture.batch("run_1", "git status", "git log", "git diff")
			d, err := e.Decide(first, infos[0])
			if err != nil {
				t.Fatal(err)
			}
			if tt.holds {
				if d.Action != agentturn.Defer || !d.Held || d.Reason != "held for approval: allowed by bash(git:*)" {
					t.Errorf("beside a sibling that could not be read: %+v, want held", d)
				}
			} else if d.Action != agentturn.Allow || d.Held || d.Reason != "allowed by bash(git:*)" {
				t.Errorf("beside a sibling that could not be evaluated: %+v, want allowed", d)
			}
			d, err = e.Decide(context.Background(), infos[2])
			if err != nil {
				t.Fatal(err)
			}
			if d.Action != agentturn.Allow || d.Reason != "allowed by bash(git:*)" {
				t.Errorf("the call after the sibling: %+v", d)
			}
			d, err = e.Decide(context.Background(), infos[1])
			if err != nil {
				t.Fatal(err)
			}
			if tt.holds {
				if d.Action != agentturn.Allow || d.Reason != "allowed by bash(git:*)" {
					t.Errorf("the sibling once it can be read: %+v", d)
				}
				return
			}
			if d.Action != agentturn.Block || d.Reason != tt.blocked {
				t.Errorf("the sibling's own decision: %+v, want blocked with %q", d, tt.blocked)
			}
			if reads > 1 || hookReads > 1 {
				t.Errorf("the sibling was read again: %d splits, %d hook calls", reads, hookReads)
			}
		})
	}
}

// TestAnUnevaluableSiblingHoldsNothingInEitherOrder checks that a call
// beside one whose subjects can never be evaluated runs whatever the
// order of the batch: the unevaluable call is blocked and nobody is
// asked about it, so holding the call beside it waited on an answer
// nobody could give (#83 held it in either order). Read as a sibling
// first, the unevaluable call is kept as its block; decided first, its
// block is kept as not asking. Its own reason is the same either way,
// and its splitter runs once.
func TestAnUnevaluableSiblingHoldsNothingInEitherOrder(t *testing.T) {
	ctx := context.Background()
	splits := 0
	matchers := map[string]ToolMatcher{"bash": {
		Match: PrefixMatcher("command"),
		Subjects: func(ctx context.Context, args json.RawMessage) ([]Subject, error) {
			if c, _ := stringField(args, "command"); c == `echo "unterminated` {
				splits++
				return nil, errors.New("unterminated quote")
			}
			return shellSplit(ctx, args)
		},
	}}
	for _, order := range [][]string{
		{"git status", `echo "unterminated`},
		{`echo "unterminated`, "git status"},
	} {
		t.Run(order[0], func(t *testing.T) {
			splits = 0
			var verdicts []Verdict
			e, err := Build(Policy{Allow: rules(t, "bash(git:*) bash(echo:*)"), Default: Ask()}, matchers,
				WithObserver(func(_ context.Context, v Verdict) { verdicts = append(verdicts, v) }), WithTools(shellFixture.lookup))
			if err != nil {
				t.Fatal(err)
			}
			infos := shellFixture.batch("run_1", order...)
			decided := map[string]*agentturn.ToolDecision{}
			for _, info := range infos {
				d, err := e.Decide(ctx, info)
				if err != nil {
					t.Fatal(err)
				}
				c, _ := stringField(info.Args, "command")
				decided[c] = d
			}
			if d := decided["git status"]; d.Action != agentturn.Allow || d.Held || d.Reason != "allowed by bash(git:*)" {
				t.Errorf("git status beside an unevaluable call: %+v, want allowed", d)
			}
			if d := decided[`echo "unterminated`]; d.Action != agentturn.Block || d.Held || d.Reason != "bash call could not be evaluated: unterminated quote" {
				t.Errorf("the unevaluable call: %+v, want blocked", d)
			}
			if splits != 1 {
				t.Errorf("the unevaluable call was split %d times, want once", splits)
			}
			if runs := e.Runs(); len(runs) != 0 {
				t.Errorf("runs waiting on an answer: %v", runs)
			}
			if len(verdicts) != 2 {
				t.Fatalf("verdicts = %+v", verdicts)
			}
			for _, v := range verdicts {
				if v.Tool != "bash" || v.Held || v.By != ByPolicy {
					t.Errorf("verdict %+v", v)
				}
			}
		})
	}
}

// shellFixture is a bash tool the loop hands and [WithTools] names, so a
// call's own decision can be the reading made of it as a sibling.
var shellFixture = toolFixture{agenttool.New("bash", "A shell", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil })}

type toolFixture struct{ tool agenttool.Tool }

func (f toolFixture) lookup(string) (agenttool.Tool, bool) { return f.tool, true }

// batch is [batch] with every call handed f's tool.
func (f toolFixture) batch(runID string, commands ...string) []agentturn.ToolCallInfo {
	infos := batch(runID, commands...)
	for i := range infos {
		infos[i].Tool = f.tool
	}
	return infos
}

// TestAnOwnFailureUnderADoneContextIsNotKept checks that a call whose
// own evaluation failed while the decision's context was done is
// blocked, and neither held as asking for its batch nor kept as its
// block: the failure says nothing about the call, so the next call of
// the batch reads it again under its own context.
func TestAnOwnFailureUnderADoneContextIsNotKept(t *testing.T) {
	splits := 0
	matchers := map[string]ToolMatcher{"bash": {
		Match: PrefixMatcher("command"),
		Subjects: func(ctx context.Context, args json.RawMessage) ([]Subject, error) {
			if c, _ := stringField(args, "command"); c == "git log" {
				splits++
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			return shellSplit(ctx, args)
		},
	}}
	e, err := Build(Policy{Allow: rules(t, "bash(git:*)"), Default: Ask()}, matchers)
	if err != nil {
		t.Fatal(err)
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	infos := batch("run_1", "git log", "git status")
	d, err := e.Decide(done, infos[0])
	if err != nil {
		t.Fatal(err)
	}
	if d.Action != agentturn.Block || d.Reason != "bash call could not be evaluated: context canceled" {
		t.Errorf("the call under a done context: %+v", d)
	}
	d, err = e.Decide(context.Background(), infos[1])
	if err != nil {
		t.Fatal(err)
	}
	if d.Action != agentturn.Allow || d.Held {
		t.Errorf("the call after it: %+v, want allowed", d)
	}
	if splits != 2 {
		t.Errorf("git log split %d times, want twice", splits)
	}
}

// TestADeniedSiblingDoesNotHold checks that a sibling a rule blocks is
// not an ask: the call beside it is not held, and the reading is kept
// for the batch, so the sibling is split once.
func TestADeniedSiblingDoesNotHold(t *testing.T) {
	ctx := context.Background()
	splits := 0
	matchers := map[string]ToolMatcher{"bash": {
		Match: PrefixMatcher("command"),
		Subjects: func(ctx context.Context, args json.RawMessage) ([]Subject, error) {
			if c, _ := stringField(args, "command"); c == "rm -rf x" {
				splits++
			}
			return shellSplit(ctx, args)
		},
	}}
	e, err := Build(Policy{Allow: rules(t, "bash(git:*)"), Deny: rules(t, "bash(rm:*)"), Default: Ask()}, matchers)
	if err != nil {
		t.Fatal(err)
	}
	infos := batch("run_1", "git status", "rm -rf x", "git diff")
	for _, i := range []int{0, 2} {
		d, err := e.Decide(ctx, infos[i])
		if err != nil {
			t.Fatal(err)
		}
		if d.Action != agentturn.Allow || d.Reason != "allowed by bash(git:*)" {
			t.Errorf("%s beside a denied sibling: %+v", infos[i].Call.Arguments, d)
		}
	}
	if splits != 1 {
		t.Errorf("the denied sibling was split %d times, want 1", splits)
	}
}

// An engine that never saw the run, one built after a restart,
// releases from the decisions the run's end carries: Held and the
// reason on agentturn.PendingCall.Decision, which agentturn/session
// reads back from the record. It releases the held calls, asks its
// reviewer about the asked one alone, and reports the releases when
// the resumed run starts (agentkit#91, agentkit#92).
func TestReleaseFromTheDecision(t *testing.T) {
	ctx := context.Background()
	policy := Policy{Allow: rules(t, "bash(git add:*) bash(git commit:*)"), Ask: rules(t, "bash(git push:*)"), Default: Deny()}
	before, err := Build(policy, testMatchers)
	if err != nil {
		t.Fatal(err)
	}
	end := &agentturn.RunEnd{RunID: "run_1", Reason: agentturn.ReasonInputRequired}
	for _, info := range batch("run_1", "git add -A", "git commit -m wip", "git push") {
		d, err := before.Decide(ctx, info)
		if err != nil || d.Action != agentturn.Defer {
			t.Fatalf("%s: %+v, %v", info.Call.CallID, d, err)
		}
		end.Pending = append(end.Pending, agentturn.PendingCall{Call: info.Call, Reason: agentturn.PendingDeferred, Tool: byDefault(info.Call).Tool, Decision: d})
	}

	j := &journal{}
	after, err := Build(policy, testMatchers, WithObserver(j.observe))
	if err != nil {
		t.Fatal(err)
	}

	// Every held call is answered; nothing is missed.
	got, err := after.Release(ctx, end, agentturn.Approve("call_c"))
	want := []agentturn.Answer{
		agentturn.Approve("call_a").WithBy(ByPolicy).WithReason("released: allowed by bash(git add:*)"),
		agentturn.Approve("call_b").WithBy(ByPolicy).WithReason("released: allowed by bash(git commit:*)"),
		agentturn.Approve("call_c"),
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("release = %s, %v\nwant %s", dump(got), err, dump(want))
	}
	// Nothing is answered for the asked call by the engine.
	if _, err := after.Release(ctx, end); !errors.Is(err, ErrUnanswered) || err.Error() != "agentpolicy: pending call has no answer: call_c (bash)" {
		t.Errorf("release with no answer: %v", err)
	}
	if len(j.all()) != 0 {
		t.Errorf("Release reported %+v", j.all())
	}
	after.Resumed(ctx, end, got, ranAll)
	var reasons []string
	for _, v := range j.all() {
		if !v.Held || v.Action != agentturn.Allow || v.RunID != "run_1" || v.By != ByPolicy {
			t.Errorf("release verdict = %+v", v)
		}
		reasons = append(reasons, v.CallID+" "+v.Reason)
	}
	if r := strings.Join(reasons, "|"); r != "call_a released: allowed by bash(git add:*)|call_b released: allowed by bash(git commit:*)" {
		t.Errorf("verdicts = %q", r)
	}

	// A reviewer is asked about the call the policy asked about, not
	// the ones it held beside it.
	var reviewed []string
	answers, err := after.Answers(ctx, ReviewerFunc(func(_ context.Context, info agentturn.ToolCallInfo, v Verdict) (Review, error) {
		reviewed = append(reviewed, info.Call.CallID+": "+v.Reason)
		return Review{Outcome: Approved}, nil
	}), end)
	if err != nil || len(answers) != 3 || strings.Join(reviewed, "|") != "call_c: approval required by bash(git push:*)" {
		t.Errorf("answers = %s, %v, reviewed %v", dump(answers), err, reviewed)
	}
}

// A hook runs once per call of a batch: the reading the engine made of
// a call as a sibling is that call's decision when the loop hands it
// with the same tool, so a hook that is a process or a service is not
// asked twice, and its answer cannot change between the hold and the
// call. A sibling read with no tool is decided again with its own.
func TestHooksRunOncePerCallOfABatch(t *testing.T) {
	ctx := context.Background()
	read := agenttool.New("read", "Reads a file", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil })
	tests := []struct {
		name   string
		def    Default
		lookup func(string) (agenttool.Tool, bool)
		want   map[string]int
	}{
		{"allow default", Allow(), func(string) (agenttool.Tool, bool) { return read, true }, map[string]int{"c0": 1, "c1": 1, "c2": 1, "c3": 1}},
		{"ask default", Ask(), func(string) (agenttool.Tool, bool) { return read, true }, map[string]int{"c0": 1, "c1": 1, "c2": 1, "c3": 1}},
		{"no tool for the sibling", Allow(), nil, map[string]int{"c0": 1, "c1": 2, "c2": 2, "c3": 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := map[string]int{}
			count := func(_ context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
				calls[info.Call.CallID]++
				return &agentturn.ToolDecision{Action: agentturn.Allow, Note: "counted"}, nil
			}
			e, err := Build(Policy{Default: tt.def}, testMatchers, WithHooks(count), WithTools(tt.lookup))
			if err != nil {
				t.Fatal(err)
			}
			batch := make([]*openresponses.FunctionCall, 4)
			for i := range batch {
				batch[i] = &openresponses.FunctionCall{CallID: fmt.Sprintf("c%d", i), Name: "read", Arguments: fmt.Sprintf(`{"path":"/f%d"}`, i)}
			}
			for i, c := range batch {
				info := agentturn.ToolCallInfo{RunID: "run_1", Turn: 1, Call: c, Tool: read, Args: json.RawMessage(c.Arguments), Batch: batch, Index: i}
				d, err := e.Decide(ctx, info)
				if err != nil {
					t.Fatal(err)
				}
				if d.Note != "counted" {
					t.Errorf("%s: the note %q was lost", c.CallID, d.Note)
				}
			}
			if !maps.Equal(calls, tt.want) {
				t.Errorf("hook calls per call = %v, want %v", calls, tt.want)
			}
		})
	}
}

// valueTool is a tool held by value whose field holds a value that
// cannot be compared, so == on two of them panics though the type is
// comparable.
type valueTool struct {
	agenttool.Tool
	extra any
}

// A tool is the same as another by pointer identity alone: a tool held
// by value is never the same, and comparing it never panics.
func TestSameToolNeverPanics(t *testing.T) {
	base := agenttool.New("read", "Reads", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil })
	v := valueTool{Tool: base, extra: []int{1}}
	if sameTool(v, v) {
		t.Error("a tool held by value read as the same")
	}
	if !sameTool(base, base) {
		t.Error("a tool is not the same as itself")
	}
}
