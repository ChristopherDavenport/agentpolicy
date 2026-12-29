package agentpolicy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// A reader that does not know FactCall.Implied takes an implied call as
// one of the claim's own. Under every policy here it decides the claim as
// strictly as one that knows the mark or more so, and either is as strict
// as one that never saw the implied call: a deny or an ask for it holds
// with and without the mark, and nothing is allowed that was not.
func TestAnImpliedCallReadWithoutItsMarkIsOnlyStricter(t *testing.T) {
	type claim struct{ outer, implied string }
	claims := []claim{{"env rm x", "rm x"}, {"timeout 5 go test", "go test"}, {"/bin/rm x", "rm x"}}
	list := []string{"", "bash", "bash(rm:*)", "bash(env:*)", "bash(timeout 5 go test)", "bash(/bin/rm:*)", "bash(go test:*)"}
	matchers := map[string]ToolMatcher{"bash": {Match: GlobMatcher("command")}}
	command := func(s string) json.RawMessage {
		b, _ := json.Marshal(map[string]string{"command": s})
		return b
	}
	decide := func(p Policy, calls ...agenttool.FactCall) agentturn.ToolAction {
		t.Helper()
		e, err := Build(p, matchers)
		if err != nil {
			t.Fatal(err)
		}
		bash := agenttool.New("bash", "Runs a line", func(context.Context, agenttool.NoArgs) (string, error) { return "", nil },
			agenttool.WithFacts(func(context.Context, json.RawMessage) (agenttool.Facts, error) {
				return agenttool.Facts{Calls: calls}, nil
			}))
		args := calls[0].Args
		c := &openresponses.FunctionCall{CallID: "c", Name: "bash", Arguments: string(args)}
		v, err := e.Would(context.Background(), agentturn.ToolCallInfo{Call: c, Tool: bash, Args: args, Batch: []*openresponses.FunctionCall{c}})
		if err != nil {
			t.Fatal(err)
		}
		return v.Action
	}
	for _, c := range claims {
		outer := agenttool.FactCall{Args: command(c.outer), Text: c.outer}
		known := agenttool.FactCall{Args: command(c.implied), Text: c.implied, Implied: true}
		unknown := known
		unknown.Implied = false
		for _, def := range []Default{Allow(), Ask(), Deny()} {
			for _, allow := range list {
				for _, ask := range list {
					for _, deny := range list {
						p := Policy{Allow: rules(t, allow), Ask: rules(t, ask), Deny: rules(t, deny), Default: def}
						before, with, without := decide(p, outer), decide(p, outer, known), decide(p, outer, unknown)
						if restrictiveness(with) < restrictiveness(before) || restrictiveness(without) < restrictiveness(with) {
							t.Errorf("%q, default %s, allow %q, ask %q, deny %q: %s without the implied call, %s with it, %s with its mark not known", c.outer, def, allow, ask, deny, actionName(before), actionName(with), actionName(without))
						}
						word, _, _ := strings.Cut(c.implied, " ")
						if strings.HasPrefix(deny, "bash("+word) && (with != agentturn.Block || without != agentturn.Block) {
							t.Errorf("%q under deny %q: %s, and %s with the mark not known", c.outer, deny, actionName(with), actionName(without))
						}
					}
				}
			}
		}
	}
}
