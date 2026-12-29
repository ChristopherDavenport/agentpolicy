# agentpolicy

Decisions for Go agents over Open Responses: what an agent may do, and
what may enter or leave its window. One rule grammar, one engine that
becomes the loop's `BeforeToolCall`, guards that become
`BeforeModelCall`, `OutputGuard` and `ShouldStopAfterTurn`, an answer
source for the calls the engine defers, and a journal of every
verdict.

It sits above [`agentturn`](https://github.com/ChristopherDavenport/agentturn)
and produces its hook values; the loop never learns it exists. The
root package and `guard` never call a model or open a socket. Only
`classify` takes an `openresponses.Streamer`.

```sh
go get github.com/ChristopherDavenport/agentpolicy
```

## Rules

A rule is a tool name, or a name with a specifier in parentheses. It
is the grammar of a skill's `allowed-tools`, and a specifier may
contain spaces:

```go
rules, err := agentpolicy.ParseRules("read bash(git status:*) bash(npm test:*)")
```

What a specifier means belongs to the tool. A product registers a
matcher per tool that takes specifiers. `GlobMatcher` is the
reference's pattern over one string argument, the one a settings file
copied from its documentation needs: a `*` anywhere stands for any run
of characters, so `git log * main` matches `git log --oneline main`,
and a trailing `:*` is a wildcard at a word boundary, so `ls:*`
matches `ls -la` and not `lsof`. `PrefixMatcher` is the simpler
`<prefix>:*` or an exact value, and reads those patterns differently.
A rule with a specifier for a tool without a matcher does not build.

A rule may say why it exists. `Rule.Note` is not part of the grammar;
a product's settings parser fills it from a comment or a field beside
the rule, and it follows the rule in the reason the model reads:
`denied by bash(curl:*): outbound network is proxied; use fetch`. A
note from a named source the user has not trusted is left out of the
reason, since the model would read a repository's text in the
harness's voice; it stays on `Verdict.Rule` for the record and the
front.

A rule's tool name may be a glob, `mcp__*`, which the deny and ask
lists honour: a `*` stands for any run of characters, and nothing
folds case. In the allow list only a server glob builds, `mcp__gh__*`
for every tool of the one MCP server `gh`, as the reference allows one
server's tools; any other glob there, `mcp__*` or `B*`, does not, and
no glob takes a specifier, since a glob names no matcher. A product
whose settings write a server as `mcp__gh` reads it as `mcp__gh__*`.

Rules a product did not write are spelled with the reference's tool
names, `Bash`, `Read`, `Edit`, and one of those names may govern
several of a product's tools. An alias table says which:

```go
agentpolicy.WithAliases(map[string][]string{
	"Bash": {"bash"},
	"Read": {"read", "grep", "glob"},
	"Edit": {"edit", "write"},
})
```

`Build` expands a rule whose name has an entry into one rule per tool,
so a skill's `allowed-tools` line and a settings file copied out of
the reference's documentation build against a product's own tools, and
`Engine.Policy` reports the rules as they are evaluated. A name with
no entry is a tool's own name and still fails closed.

## A policy

```go
policy := agentpolicy.Policy{
	Allow:   must(agentpolicy.ParseRules("read bash(git status:*) bash(npm test:*)")),
	Deny:    must(agentpolicy.ParseRules("bash(rm:*) bash(curl:*)")),
	Ask:     must(agentpolicy.ParseRules("bash(git push:*) edit")),
	Default: agentpolicy.Ask(),
}
eng, err := agentpolicy.Build(policy, map[string]agentpolicy.ToolMatcher{
	"bash": {Match: agentpolicy.PrefixMatcher("command"), Subjects: shell.Split},
	"edit": {Match: agentpolicy.PrefixMatcher("path")},
}, agentpolicy.WithObserver(record))

cfg.BeforeToolCall = eng.BeforeToolCall()
```

Precedence is deny, then ask, then allow, then the default, always. A
deny blocks the call with `denied by bash(rm:*)` as its error output;
an ask defers it, the run ends with the call pending, and the front
answers through `Agent.Resume`. The default must be set: a deny list
on its own never allows everything else by accident. `Engine.Would`
gives the verdict `Decide` would, without the batch hold and without
deciding anything, for a front that shows which rule will match before
the call is made. It is a preview: it asks no reviewer and uses up no
approval, so nothing is to be run on its word.

A deny with no specifier denies every call of its tool, so the tool is
not offered at all: the model never sees it and plans nothing around
it, as in the reference. A carve-out in the deny list that reaches it,
`read read(!/repo/README.md)`, lets some calls through, so the tool
stays offered and the decision refuses the rest. `Engine.Filter` drops those tools from a
list, `Engine.ToolProvider` is the hook value over a list that
changes, and `Engine.Removes` names the rule for a front that shows
what a policy withheld.

```go
cfg.ToolProvider = eng.ToolProvider(mcp.Tools)
```

A tool list that changes needs a policy that can change with it.
`Engine.SetPolicy(ctx, p, reason)` replaces the rules without
rebuilding the matchers and without replacing the config the loop
holds, which `SetConfig` refuses while a run is active, so a tool an
MCP server announces mid-session is not parked by an `Ask()` default
for an approval nobody will give. The replacement reaches the observer
as a verdict of its own, `replaced the policy: <reason>`, before any
call decided under it, and its record names the new default and
sources. A policy that cannot be re-derived covers the tools it has
not seen with a bare name or a tool-name glob in the deny or ask list.

An ask holds its batch. When the model asks for `git add -A`,
`git commit -m wip` and `git push --force` in one turn and the policy
asks about the push, the two calls it allows are deferred too, with
`Verdict.Held` set, so nothing runs while the user reads the question.
The front asks about the calls `Engine.Deferred` reports as not held,
and `Release` answers the rest from the user's answer:

```go
answers, err := eng.Release(ctx, end, agentturn.Approve(callID).WithNote("last time"))
next, err := agent.Resume(ctx, answers...)
eng.Resumed(ctx, end, answers, next) // settle the calls next no longer lists as pending
```

A release is two phases. `Release` builds the answers and changes
nothing, so a `Resume` that does not start leaves the engine as it
was and the front answers again. `Resumed`, given the end `Resume`
returned, settles each answered call that end no longer lists as
pending: it forgets the call and reports its release, or the verdict
`Answers` reached for it, through the observer. A run that failed as
it started returns an end with the calls still pending, so nothing is
settled and nothing reported twice when the front answers again. Every
`Resume` is a run of its own; what the engine keeps for a call the
resumed run still lists moves to that run, so a front answers the end
each `Resume` returns until its calls are taken. `Answers` keeps its
answers the same way and gives them again without asking; a front
that escalates to another reviewer calls `Engine.ForgetAnswers(runID)`
first. A held call is known from what the engine remembers, or
from the `Held` mark on `agentturn.PendingCall.Decision`, which the
loop carries on the run's end and agentturn/session reads back from
the record, so an engine built after a restart knows the held calls too.

The rules may change while the batch waits: `SetPolicy`, a grant that
came or ended, or a new engine after a restart. `Release` then decides
each call it would run again, held or approved, under the rules in
force. That can only stop a call. One the rules now deny is refused,
even when the person approved it. A held one they now ask about is
refused with text that tells the model to call it again. Under rules
that did not change, nothing is read again, so a host whose hook now
answers otherwise calls `SetPolicy`, with the same policy if need be.

Call `Release` before every `Resume`, also when no call was held: it is
what reads the rules again. Resume with the answers of the last `Release`,
and call it again when time has passed: answers kept from an earlier one
were made under the rules of that moment.

A new engine needs `WithTools` or `WithToolsFor`, or the tool on the
pending call: a call whose tool it cannot find is refused. A front that
shows the questions again after a restart calls `Reopen` first, and
gives the agent what it returns:

```go
pending, err := eng.Reopen(ctx, end) // each call's question under the rules in force
err = agent.SetPending(pending)
end.Pending = pending
```

A call `Reopen` finds denied waits as held, so nobody is asked about it,
and `Release` refuses it.

The held calls run with the approved one, in the model's order. An
answer built with `agentturn.Refuse` ends the turn instead, and the
held calls are answered with text that says so; a plain refusal lets
them run, since the policy allowed them and the model sees the one
refusal. A pending call neither the front nor the engine answers is
`ErrUnanswered`, which names it, rather than a `Resume` that fails
with nothing to say.

A product that approves every call in place, as Cline does, builds
the engine `WithAskInRun()`: the engine asks the person about a
batch's asked calls through the elicitor on the hook's context
(`agentturn.Ask`) while the run waits, and decides the calls from the
answers by the release's rule: a plain decline refuses its own call
alone, the held calls are released once every ask is answered, and an
answer that stops the turn refuses them. The engine remembers nothing
for a call settled this way. A question nobody answers, or a sibling
that could not be read, its hook having failed or its context being
done, defers the call and those held beside it as before. A sibling
whose splitter or constraint source failed is blocked, and holds
nothing, since nobody is asked about it.

A product's own before-tool-call hooks go to `WithHooks`, which folds
their decisions into the engine's before the hold, strictest first: a
hook that asks holds the batch as a rule does, and a hook that blocks
a call the policy asked about leaves nothing held for it. A hook
chained after `Decide` with `agentturn.ChainBeforeToolCall` is outside
the hold, so the siblings of a call it defers run before anyone
answers. The engine reads a call's siblings to decide the hold, so a
hook is also called for a sibling before the loop hands it that
sibling's own call, and must decide a call the same way each time; the
sibling's reading is kept and is the call's own decision when the loop
hands the same call with the same tool, so with `WithTools` each hook
runs once per call. A hook that defers a call the policy already
defers adds its reason to the question, `no rule allows bash: approval
required by default; git touches the remote`, and its
`ToolDecision.Subject` names the part of the call it asks about.

```go
eng, err := agentpolicy.Build(policy, matchers,
	agentpolicy.WithHooks(meterFetches))
```

A hook whose allow should answer the policy's ask, as a reference
`PreToolUse` hook that allows `go version` skips the prompt, goes to
`WithAnsweringHooks` instead. It is asked only when the policy's own
ask rule or default deferred the call, and its allow never lifts a
deny, a `WithHooks` hook's ask or a hold.

One engine serves every agent: what it defers is remembered under the
call's own run, so a sub-agent deciding a call while the user reads a
question costs the main agent nothing. `Resumed` forgets the calls a
resumed run took, and `Engine.Forget(runID)` drops what an
abandoned run left behind. A nested call, one a tool made with
`agentturn.Invoke`, has a `ToolCallInfo.Parent`; its deferral is
reported as a verdict and not remembered, since the loop settles it
inline with the invoking tool's elicitor and it never ends the run
pending.

When a tool's `Subjects` splits a call, a shell command into its
subcommands say, every subject is decided and the verdicts fold: the
call is denied if any subject is, asked about if any is, and allowed
only when every subject is. `git status && rm -rf /` is denied, and
the model reads `denied by bash(rm:*) on "rm -rf /"; the call did not
run`, so it does not report the other half as having run. A
subject may name another tool, so a redirect target is checked against
the file tool's rules. The splitter is the product's; there is no
shell parser here. It is called with the decision's context, so one
that asks a remote executor what a call would touch is cancelled with
the decision, and an error, a cancelled context's included, blocks the
call. `Verdict.Subject` is the text of the subject the
verdict was made on, so a prompt about
`npm run build && ./scripts/deploy.sh --prod` says that the deploy
script is what it is asking about.

A subject with `Constrain` set is a constraint: it is checked against
its tool's deny and ask rules and nothing else, so it can refuse or
ask about a call but never allow one. A skill tool whose file reads
are constraints under `read` is refused by `deny read(.env)` and asked
about by an ask rule over secrets, while `allow read(.env)` does not
allow the skill call; that still takes the skill tool's own allow.
When no deny or ask rule fires for a constraint it adds nothing to the
fold, and the default does not apply to it. A splitter that returns
only constraints has the call itself decided before them.

`WithConstraints` adds constraints to every call, a tool with no
splitter included: a source returns `{Tool: "tainted"}` once the host,
keyed by `GrantScopeFromContext`, has seen untrusted content enter the
conversation, and `ask tainted` then asks before any call, a
`send_message` an MCP server added later among them.

A tool that claims what a call would touch, `agenttool.Factual`, is
split by its claim when no `Subjects` is registered for it: each
claimed call of the tool is a subject of it, and one naming another
tool is held to that tool's deny and ask rules and decided by the
default, never its allows, so `deny read(.env)` refuses a tool that
says it reads `.env` and `allow read` does not allow it. A claimed call
marked `Implied`, the `rm x` that `env rm x` starts, is held to deny and
ask rules and needs no allow of its own. A claim of nothing, or an
error, blocks the call; facts that are hints, from a server the host
does not trust, are constraints; and a claim's rewrite is what the call
runs with. `WithoutFacts()` turns claim reading off.

A call its tool says runs confined is not asked about by a bare ask
rule naming that tool, as both references skip a bare `Bash` ask for
a sandboxed command. The engine reads `agenttool.ConfinedBy` over the
call's tool and arguments, allows the call with `confined by
landlock+seccomp, so bash does not ask`, and puts what confined it on
`Verdict.Confined`. A deny rule applies whatever the sandbox, and so
does an ask rule with a specifier, which is how a policy still asks
about a call that leaves it: `bash(sandbox:escalated)` for a shell
whose escape hatch is an argument. A tool that claims no sandbox asks,
since the safe mistake is to ask. `WithConfinement` replaces the
reading or turns it off, and `WithTools(set.Lookup)` lets the hold see
the confinement of a call later in the batch than the one being
decided:

```go
eng, err := agentpolicy.Build(agentpolicy.AutoEdit(split), matchers,
	agentpolicy.WithTools(tools.Lookup))
```

Confinement is one bit: a tool says a call is confined, not what its
sandbox permits. Under a sandbox that permits writes, `Suggest` allows
every confined command `AutoEdit` does, `rm -rf src` included, so a
product whose sandbox permits writes passes `WithConfinement(nil)` with
`Suggest`, or a reading that answers confined only for a read-only
sandbox.

## Where rules come from

Settings files merge rather than override:

```go
policy, err := agentpolicy.Merge(
	agentpolicy.RuleSet{Source: managed, Deny: managedDeny},
	agentpolicy.RuleSet{Source: project, Ask: projectAsk, Allow: projectAllow},
	agentpolicy.RuleSet{Source: user, Allow: userAllow},
)
policy.Default = agentpolicy.Ask()
```

Every rule carries its `Source`. An untrusted source's allow rules are
withheld while its deny and ask rules apply. A specifier beginning
with `!` is a carve-out, and it reaches only rules of a source it does
not rank below, so a repository's `read(!.env.example)` cannot open a
`read(.env:*)` an administrator denied. `Engine.Sources` reports the
sources, with their paths and hashes, so a session can name the policy
in force.

A withheld rule is kept rather than dropped: `Policy.Withheld` and
`Engine.Withheld` hold the allow rules of the untrusted sources, so a
front asking whether to trust a folder can show what trusting it would
allow. Nothing evaluates that list; trusting a source is a merge again
with `Trusted` set.

## Always allow

```go
granted, reason := eng.GrantOver(ctx, verdict, agentpolicy.Rule{Tool: "bash", Spec: "git push:*", Source: local})
```

A grant that answers a prompt the default raised is a plain allow
rule. A grant that answers a prompt an ask rule raised must also keep
that rule from firing, since precedence alone would let it ask again:
`GrantOver` writes the carve-out `bash(!git push:*)` beside the ask
rule, under the grant's own source, or removes the rule when the grant
is bare. It may only when the grant's source ranks at or above the
rule's, and it says when it cannot, so a front drops the "always"
option and offers a one-time approval instead. A carve-out cancels a
rule of any source it does not rank below, so a repository's
`read(!.env.example)` still cannot open a `read(.env:*)` an
administrator denied. A grant never beats a deny.

What a product persists is one source's rules:

```go
set := eng.PolicyOf("local") // the local settings file's rules, grants and all
```

not `Engine.Policy`, which holds every merged file's rules and would
copy the managed and project files into the local one.

## A skill's rules

A skill's `allowed-tools` is a grant with no prompt behind it, so
there is no verdict to grant over, and an appended allow rule loses to
any ask rule naming the tool. `GrantSet` activates a rule set under
its source instead:

```go
granted, refused := eng.GrantSet(ctx, agentpolicy.RuleSet{Source: skill, Allow: rules})
defer eng.Revoke(ctx, skill.Name)
```

While the set is active, its allow rules shadow the ask rules they
cover, from other sources, of equal or lower rank: the team that asks
before every `Bash` gets the `git` commands of the commit skill it
wrote, and nothing else. A rule the set cannot activate is in
`refused` with the reason, as `GrantOver` reports one, so a front can
show what the skill asked for and did not get: a bare deny for the
tool, a bare ask rule from a source that outranks the set, a source
the user has not trusted, whose allow rules go to `Engine.Withheld`.

The set is keyed by its source, so a product activates a skill when
the skill tool returns it and calls `Revoke` at the turn boundary,
rather than merging every skill's rules into the policy before the run
and granting the tools of skills the model never opened.
`Engine.Grants` reports the sets in force; `Engine.Policy` holds only
what a product persists.

A set's bare deny, a skill's `disallowed-tools`, takes the tool out of
the offer as the policy's does: `Engine.Removes` and `Engine.Filter`
read the deny rules a decision reads, so under `ToolProvider` the tool
leaves the request on the turn after the set is activated and comes
back on the turn after `Revoke`.

One engine serves every agent of a product, so a set with no scope
decides every call the engine sees, a sub-agent's and another
conversation's included. A grant scope on the context keeps a skill to
the conversation that opened it:

```go
ctx = agentpolicy.ContextWithGrantScope(ctx, sessionID)
eng.GrantSet(ctx, agentpolicy.RuleSet{Source: skill, Allow: rules}) // decides calls under this scope only
defer eng.RevokeScope(ctx)                                           // when the conversation ends
```

A set is activated under the scope of its context, a call is decided
against the unscoped sets and those of its own context's scope, and
`Revoke` removes the set of its context's scope; a context with no
scope is the unscoped one, as before. Run every hook of the
conversation, and `GrantSet` and `Revoke` for it, under the same
context. A context derived from a scoped one carries the scope, so a
sub-agent run from a tool call is decided under its parent's scope
unless its context is given one of its own. A sub-agent with a scope of
its own that should still have what its parent was granted runs under
`ContextWithInheritedScope(ctx, parent)`: the parent's allow rules
answer for it what no rule names, and lift none of the asks, and what it
is granted stays its own. One engine's `Decide` is then every agent's
hook. `Engine.GrantsFor(ctx)`
lists the sets a call under `ctx` consults; `Engine.Grants` spans
every scope.

## A reviewer instead of a human

A reviewer answers what the policy asks about, while the run goes on or
once it has ended waiting. In the run:

```go
eng, err := agentpolicy.Build(policy, matchers,
	agentpolicy.WithReviewer(reviewer, func(ctx context.Context) bool { return personIsThere(ctx) }))
```

`Decide` puts the policy's own asks to it. An approval runs the call. A
refusal goes back to the model, `Denied by reviewer: <reason>. Do not
pursue the same outcome through a workaround, indirect execution or
policy circumvention.`, and the run goes on. Anything else, a failure
included, leaves the call to the person as if there were no reviewer, or
refuses it when nobody is there. The person's own asks, rules of a
source ranked above 0, never reach the reviewer, nor does a call a
hook asks about, and a deny is a deny. Each call is judged once.

After three refusals in a row, or ten in the last fifty, calls go to the
person, with `Verdict.AtBound` set, and with nobody there the run ends.
The count is the conversation's, its grant scope, and starts again when
a person answers or at `Engine.ResetReviews(ctx)`, for a new message of
theirs. A person who looks at a blocked call and wants it run says so
with `Engine.ApproveOnce(ctx, call)`: the same tool with the same
arguments is allowed once, whenever that is, and no rule is made.

`Review.JudgedBy` names where the judgement can be read, the judge's own
session say, and reaches the record as `judged_by`.

On a run that ended waiting:

```go
reviewer := classify.NewReviewer(model, "claude-sonnet-5", rubric, classify.WithTimeout(20*time.Second))
end, _ := agent.Prompt(ctx, prompt)
for end.Reason == agentturn.ReasonInputRequired {
	answers, err := eng.Answers(ctx, reviewer, end)
	if errors.Is(err, agentpolicy.ErrDenialBound) {
		break
	}
	end, _ = agent.Resume(ctx, answers...)
}
```

`Answers` gives the reviewer each call the policy itself asked about as the
hook saw it, with the verdict that deferred it, and returns one answer
per pending call. The person's own asks are kept from this reviewer too. An approval runs the call inside the loop, with the
reviewer's `Note` after the result when it gives one; the calls held
behind it are released with it. A refusal, a timeout and a failed
review each answer with a refusal the model reads, so nothing runs
that was not approved, and the refusal tells the model not to pursue
the same outcome by another route; a reviewer that sets `By:
ByPolicy` is read to the model as `Denied by policy`. A call an abort
cut off is not the reviewer's to approve, since its tool may have run.
When its tool says a second run is safe, `agenttool.ReplaySafe`, or
safe under its first run's key, `ReplayKeyed`, and the loop carries
that key, it is decided under the policy first, since a call a seeded
transcript left may have been waiting on the user: it runs again when
the policy allows it, goes to the reviewer when the policy itself asks, and is
refused when the policy denies it. When the reviewer does not approve
such a call, the model reads that it was cut off and may have run; an
approval with other arguments than the call would run with is refused
unless the tool says the rewrite is safe, since the loop would refuse
to run a keyed call again with them. A call the loop never handed over,
`PendingUndispatched`, is approved for the loop to put to the policy on
resume; one the session says never started, through
`WithNeverStarted`, is refused as never run; one whose pending call
carries the output it has where it ran off the path, `PendingCall.Ran`,
on a branch a rebase left or in the session a fork was made from, is
answered with that output, giving `RanWhere` as the reason; one
pending as `PendingRejected` is answered as refused before it ran, with
the reason the refusing decision gave, `PendingCall.Refused`, when the
record has one; and otherwise it is refused with text that says it may
have run, as is a call pending as `PendingAnswered`. A deferred
call held after its dispatch is reviewed when it may run again and
refused when it may not. After three consecutive refusals, or ten within the
last fifty reviews, the refusals are built with `agentturn.Refuse`, so
resuming with them appends the outputs and ends the run without a
model call, and `ErrDenialBound` tells the front why. A call that is the
person's, by their own ask or because a reviewer left it to them,
`LeftToPerson`, is returned as `ErrUnanswered`; the front adds the
person's answer to the others and calls `Release`. An answer the front
builds that is not the person's says so with `WithBy`, since one by nobody
is read as theirs. After a restart the engine decides a waiting call again
to tell whose it is, for which it needs the call's tool, `WithTools`, and
its decision; one it cannot tell is the person's.

## Guards

```go
input := guard.Chain{
	Guards:   []guard.Guard{guard.Limit(1 << 20), guard.Redact(), guard.Deny(injection)},
	Observer: record,
}
output := guard.Chain{Guards: []guard.Guard{guard.Redact()}, Observer: record}
cfg.BeforeModelCall = input.BeforeModelCall()
cfg.OutputGuard = output.OutputGuard()
```

An input guard sees the request's instructions beside its items, which
is where most of what enters an agent's window is: an AGENTS.md chain
read out of a checkout, a skill catalogue, a memory block the model
wrote. It may block, which stops the run as a guard stop before the
model is called, or rewrite, which
replaces the request's input for that call, and its instructions when
the verdict carries them. An output guard sees
each assistant message as the stream completes it, before the
transcript, the record or the front's `item_end` keeps it: it may
rewrite the message or withhold it behind a placeholder, `Withheld by
deny: matched denied pattern "..."` unless the chain sets its own, and
the run goes on. A chain that sets `Stop` stops the run instead, as a
guard stop with the message withheld, so neither the message nor the
pattern reaches the caller. The placeholder a chain builds is handed
the message as the guards before the blocking one left it, so a
placeholder that keeps part of the message never reads text a guard
ahead of it redacted. A guard over a finished turn,
`ShouldStopAfterTurn`, sees the response as the model produced it,
with the turn's other items, and can only stop the run, since those
items are already in the transcript; it does so as a guard stop, with
a `BlockedError` wrapping `agentturn.ErrGuard` on the run's end, so a
policy stop is told from a failure. Its subject says whether the turn
is `Final`, the run's answer rather than a turn of tool calls, so a
guard over what the user will read skips the rest; a turn a
terminating tool ends is final too, and the reference guards and
`classify` judge its answer, `Output.Answer()`, the tool's output that
both fronts serve. The two output
hooks see the same words, so a chain wired to both judges every
message twice: a rewriting chain belongs on `OutputGuard`, as above,
and `ShouldStopAfterTurn` is for a check no rewrite can answer, a
secret in a function call's arguments say. `Limit` bounds the wire
size, `Deny` matches patterns, `Secrets` blocks on a key or token and
`Redact` replaces one before the model reads it, or before a message
of the model's is kept; over a finished turn `Redact` reads only the
items the output guard never sees, so it does not stop the run on a
secret it already removed. `classify.New` builds a guard that asks a
model with a rubric.

An input guard may also quarantine items rather than rewrite them:
`Verdict.Quarantine` names items of the input, a tool output carrying
an injected instruction say, and the chain hands them to
`agentturn.Quarantine`, so this request and every later one leave them
out while the transcript keeps them. A chain with `Scope:
guard.FirstTurn` checks the input on a run's first model call alone,
and one with `Parallel` checks the guards that say they never rewrite,
`guard.ReadOnly`, at the same time, reporting what checking them in
order would.

## The record

Every decision, hold, release, grant, guard verdict and reviewer
answer is a `Verdict` through the observer: the run, the turn, the
call, the action, the rule that fired, the subject it fired on, who
decided and the reason. The decision the hook returns is what the
loop's recorder writes as the session format's `decision` entry on the
call, Block as `reject` with the reason and Defer as `hold`, and the
engine names itself there, so those entries read `by: policy`.

The answers `Release` and `Answers` build name their decider, for a held
call whoever allowed it, through `agentturn.Answer.By`, `policy` for the engine's own and `agent` or
`human` for a reviewer's, as `Review.By` says, and `Verdict.By` says
the same.

Every `WithObserver` adds an observer, called in the order given, so a
kit that records verdicts and an observer of the product's own both
see every one.

What the decision entry cannot carry, the rule that fired and its
note, a guard's verdict, a grant, what confined a call, reaches the
session as a `custom` entry under `agentpolicy:verdict`, which
`Verdict.Record` writes:

```go
agentpolicy.WithObserver(func(ctx context.Context, v agentpolicy.Verdict) {
	ns, data := v.Record()
	recorder.Annotate(ctx, ns, json.RawMessage(data))
})
```

A grant's or a revocation's record also names its kind (`grant`,
`grant_over`, `grant_set`, `revoke`, `revoke_scope`), its source and
the grant scope it was made under, as the members `grant`, `source`
and `scope`; an activation's record carries the set it kept (`set`)
and what it refused (`refused`), and a grant over's the ask rule it
answered (`over`). A reader that rebuilds a session's grants takes them
from there, in record order, which is the order the changes took
effect, and never parses the reason.

## Specification

[RFC 0001](docs/rfcs/0001-agent-policy.md) is the contract this module
binds: the grammar and its errors, the reference matchers, the
precedence as an algorithm, confinement, the batch hold, grants, the
answers to a deferred call, the guard contract and the verdict's
record. `testdata/policy/` is its conformance corpus, JSON a second
implementation runs: the grammar, the matchers, and decisions over
policies, sources, grants, subjects, confinement and a batch. A parser
of `allowed-tools`, or a front that shows which rule will match a call,
runs the same files.

## Development

```sh
make check
```

runs gofmt, `go mod tidy -diff`, vet, the dependency check,
staticcheck, govulncheck and the race tests. Tests are table-driven
and offline against the `echo` adapter. See `CONTRIBUTING.md`.
