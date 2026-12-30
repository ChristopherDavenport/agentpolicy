# RFC 0001: Agent Policy

Status: draft 0.8
Author: Christopher Davenport
Discussion: to be opened against this repository. The Go module at its
root is the reference binding. agentturn RFC 0001 is the loop whose
hooks it fills, agenttool RFC 0001 the tool contract whose properties
it reads, and agentsession RFC 0001 the record its verdicts land in.

## Summary

A policy decides what an agent may do, and a guard decides what may
enter or leave its window. Both answer with the loop's own vocabulary,
allow, block or defer, give a reason in stable text, and report a
**verdict** that a recorder writes beside the call or the content it
was about.

A policy is three lists of **rules**, deny, ask and allow, and a
default. A rule is a tool name, or a tool name with a **specifier** in
parentheses: `Bash`, `Bash(git status:*)`. That is also the grammar of
a skill's `allowed-tools`, so a skill and a policy read one string one
way. What a specifier means belongs to the tool, through a **matcher**
the host registers for it. Precedence is deny, then ask, then allow,
then the default, whatever the order of the lists and whatever the
sources the rules came from.

This document states what the Go module carries in doc comments: the
grammar and its errors; the matcher contract and the two reference
matchers; how a call is split into subjects and how their verdicts
fold; how sources merge, rank and scope a carve-out; the precedence as
an algorithm; confinement; the batch hold; grants; the answers to a
deferred call; the guard contract over content; and the verdict and its
record. The Go binding is a table against it, and a corpus of JSON
fixtures in `testdata/policy/` is what a second implementation runs.

## Motivation

The precedence was stated in prose in three places, the package doc,
the `Policy` type and the README, and held only by Go tests (#12). The
grammar was shared with agentskill, which parses `allowed-tools` with
it, by authorship: one person wrote both parsers, and they agreed
because that person remembered to make them agree. agentskill #3 was
the first place they did not: `Bash()` parsed as a bare rule there and
so granted every Bash call a skill's author meant to narrow. A corpus
both sides ran would have caught it on both at once.

The rest of the stack is written down. agentturn RFC 0001 says the
loop has a decision seam before each call and that "permissions are a
non-goal"; agenttool RFC 0001 says a tool reports whether a call runs
confined and "nothing here decides whether a call may run";
agentsession RFC 0001 records a decision with a decider and a reason.
This module is the thing all three defer to, and it was the one piece
with no specification. A front that wants to show which of a user's
rules will match a call before the call is made had two options:
reimplement the precedence and drift, or round-trip to Go to answer a
question with no I/O in it.

Writing the corpus found the two parsers still disagreed. Given
`Bash(a)(b)`, agentpolicy read the specifier `a)(b` and agentskill
refused the token; given a no-break space between two names,
agentskill split them and agentpolicy read one tool name. This draft
takes agentskill's reading of parentheses and agentpolicy's of
whitespace, and the Go module's parser changes to match; agentskill's
whitespace is the other half.

This RFC is the specification #12 asked for. Apart from that parser
fix it changes no behaviour of the Go module at draft 0.1. Where the
module falls short of what is written, or where what is written is
itself in question, the gap is listed under open questions with the
issue that tracks it.

## Goals

- **One grammar.** A rule list is one string with one parse, the same
  for a settings file, a skill and a grant, with errors named so two
  parsers agree on what they refuse.
- **One precedence.** A pure function from rules, matchers, a call and
  what the call's tool says of its sandbox to a verdict, with no I/O
  and no model, stated as an algorithm.
- **Fail closed.** A default must be chosen; a rule that could never
  fire does not build; a splitter or a hook that fails blocks or asks.
- **Reasons as contract.** The text the model reads for a refused call
  and the text a prompt shows for an asked one are fixed, so a model
  sees the same refusal under every implementation.
- **Every verdict recorded.** Each decision, hold, release, grant,
  guard verdict and reviewer's answer is a verdict with one record
  shape under one namespace.
- **Bindable and testable.** The contract is language-neutral; the Go
  module is a binding of it, and the corpus is the test.

## Non-goals

- Knowing what a tool does. What `git:*` means is the tool's; the host
  registers a matcher, and a splitter when one call is several
  subjects. There is no shell parser here.
- Sandboxing. This document decides; it does not confine. A tool says
  whether a call runs confined, under agenttool RFC 0001, and a policy
  reads that.
- The approval interface. A deferred call ends the run with the call
  pending, under agentturn RFC 0001; a front asks and resumes.
- Content classification models. A guard or a reviewer backed by a
  model is a binding's package; which model and which rubric is the
  host's.
- A settings file format. Where rules are stored, how a note is
  written beside a rule, and how a source is named on disk are the
  host's. This document starts at a parsed rule list with a source.

## Terminology

The key words MUST, MUST NOT, SHOULD and MAY are to be interpreted as in
RFC 2119.

- **Rule**: a tool name, a specifier or none, a source and a note.
- **Specifier**: the text inside a rule's parentheses. Its meaning is
  its tool's matcher's.
- **Carve-out**: a rule whose specifier begins with `!`. It never
  matches on its own; it cancels a match of another rule.
- **Tool-name glob**: a rule whose tool name contains `*`, naming every
  tool whose name it matches.
- **Server glob**: the tool-name glob `mcp__S__*` naming every tool of
  one MCP server `S`, the one glob an allow list honours.
- **List**: the deny, ask or allow rules of a policy.
- **Policy**: three lists, a default with the host's note or none, the
  sources the rules came from, and the allow rules withheld from
  untrusted sources.
- **Source**: where a set of rules came from: a name, a path and a hash
  that identify it, whether the user trusts it, and a rank.
- **Matcher**: a function from a specifier and one subject's arguments
  to whether the specifier matches.
- **Subject**: one thing a policy is evaluated against: arguments, a
  tool whose rules apply to them, text a prompt shows, and whether it
  is a constraint.
- **Constraint**: a subject held to its tool's deny and ask rules
  alone, which can make a call's decision stricter and never allow it.
- **Splitter**: a function from a call's arguments to its subjects.
- **Confinement**: what a call's tool says of where the call runs:
  confined or not, and what confines it.
- **Engine**: the runtime form of a policy: the policy in force, the
  matchers, the active grants and the deferred calls.
- **Batch**: the calls of one model response, in the model's order, as
  agentturn RFC 0001 defines it.
- **Hold**: a call the policy allows that is deferred because another
  call of its batch asks.
- **Grant**: rules added to an engine after it was built: an "always
  allow" answer to a prompt, or a rule set active for as long as its
  source is.
- **Verdict**: what was decided and why, for the record.
- **Decider**: who decided, in agentsession RFC 0001's words: `policy`,
  `agent` or `human`.
- **Guard**: a check over content: a request's input, one assistant
  message, or a finished turn.

## The grammar

A rule list is a string of **tokens** separated by whitespace outside
parentheses. Whitespace is the six ASCII characters space, horizontal
tab, line feed, vertical tab, form feed and carriage return, and no
other: a no-break space, or any other Unicode space, is an ordinary
character, since languages disagree on which of those are whitespace.

1. Scan the string, counting parenthesis depth: `(` adds one and `)`
   takes one away. A `)` at depth zero is an error. Whitespace at
   depth zero ends a token; every other character belongs to one. The
   string ending at a depth above zero is an error.
2. A token with no `(` is a bare rule: its tool name is the token.
3. Otherwise the tool name is everything before the token's first `(`,
   and MUST NOT be empty. The specifier is everything between that `(`
   and the `)` that returns the depth to zero, which MUST be the
   token's last character.

So a specifier MAY contain whitespace, and parentheses as long as they
balance: `Bash(git status:*)`, `Edit(./Finance (2024)/**)`,
`Bash(a(b)c)`. `Bash(a)(b)` is not the specifier `a)(b`, and is an
error. The empty string, and a string of whitespace, is a list of no
rules and no error.

A rule's string form is its tool name, or its tool name with its
specifier in parentheses, which is the token it was parsed from.
Nothing folds case: `Bash` and `bash` are different tool names.

A parser MUST refuse the whole list with one of these errors, naming
the token. Parentheses are checked over the whole string first, before
any token is read, so an unbalanced parenthesis is the error even
when a token before it is bad in another way: `Read Bash() git)` is
`unbalanced_parentheses` naming `git)`. Otherwise the list is refused
at the first bad token, and a token that fails more than one of the
other checks fails the first in the table's order, so `Bash()x` is
`text_after_specifier`:

| kind | when | token named |
| --- | --- | --- |
| `unbalanced_parentheses` | a `)` at depth zero, or the string ends above depth zero | from the token's first character to the stray `)`, or to the end of the string |
| `missing_tool_name` | a token begins with `(` | the token |
| `text_after_specifier` | the `)` closing the specifier is not the token's last character | the token |
| `empty_specifier` | `()` | the token |
| `empty_carve_out` | `(!)` | the token |

`Bash()` is an error and never a bare rule: a bare rule matches every
call of its tool, and an empty specifier written to narrow a grant
MUST NOT widen it.

A **carve-out** is a rule whose specifier begins with `!`; its pattern
is the rest of the specifier. The grammar knows that about a specifier
and nothing else.

A **tool-name glob** is a rule whose tool name contains `*`. `*`
stands for any run of characters, the empty run included, at any
position; every other character stands for itself. `mcp__*` names
every tool of every MCP server.

A **server glob** is a tool-name glob `mcp__S__*`, where `S` is not
empty, contains neither `*` nor `__`, and neither begins nor ends with
`_`. In the allow list it names every tool whose name begins `mcp__S__`
and whose rest does not begin with `_`, which is every tool of the MCP
server `S` under the `mcp__<server>__<tool>` naming the reference
agents use, and no tool of a server `S_`, whose tools begin
`mcp__S___`. In the deny and ask lists, and for the offer, it is the
full glob and names every name that begins `mcp__S__`, so the
exclusion narrows only what an allow grants and never lets a tool
through a rule that restricts. A host MUST refuse a server name that
begins or ends with `_`, so a tool name never reads as two servers'. A host whose
settings write a server as `mcp__S`, as the reference agent's do, reads
it as `mcp__S__*`.

A rule MAY carry a **note**, a sentence saying why it exists. The note
is not part of the grammar: a parser leaves it empty, and a host's
settings reader fills it from a comment or a field beside the rule.
Two rules that differ only in their notes are the same rule.

## Matchers

A matcher answers whether a specifier matches one subject's arguments.
The host registers at most one per tool name, and a rule with a
specifier for a tool with no matcher does not build. A matcher MUST be
deterministic: the same specifier and the same arguments give the same
answer.

A matcher reads its specifier as it likes. Two reference matchers are
defined here, each over one string member of an arguments object. For
both, arguments that are not a JSON object, a missing member and a
member that is not a string match nothing.

**Prefix** is the simplest case. A specifier ending in `:*` matches a
value that begins with the rest of the specifier; any other specifier
matches the value exactly. `git:*` matches `git status` and `gitk`.

**Glob** is the pattern a settings file copied from the reference
agent's documentation is written in.

- `*` stands for any run of characters, spaces included, at any
  position: `git log * main` matches `git log --oneline main`, and
  `* --version` matches `node --version`. The space is part of the
  pattern, so `ls *` matches `ls -la` and not `ls` or `lsof`.
- A trailing `:*` is a wildcard at a word boundary, which is a space:
  `P:*` matches a value that `P` matches, or that `P *` matches. `ls:*`
  matches `ls` and `ls -la`, and not `lsof`, and not `ls` followed by a
  tab. `:*` alone matches everything.
- A pattern with no wildcard matches the whole value exactly.

The two differ on purpose. Under prefix, `ls:*` matches `lsof` and `*`
anywhere but a trailing `:*` is literal. A host that reads settings
written for the reference agent registers glob.

## Subjects

A call is one subject, its own arguments, unless its tool's matcher
comes with a **splitter**. A splitter turns a call's arguments into
its subjects, after whatever normalisation the tool needs: a shell tool
splits a command on its operators and strips wrappers, a file tool
resolves a path. Each subject has:

- **args**, the subject as the matchers see it;
- **tool**, when set, the tool whose rules apply to it, as a shell
  redirect target is checked against the file tool's rules; unset is
  the called tool;
- **text**, what a prompt shows for the subject, and what a reason
  cites;
- **constrain**, when set, that the subject is a **constraint**.

A subject is ordinary unless it is a constraint. A constraint is
checked against its tool's deny and ask rules only, as
[Deciding a subject](#deciding-a-subject) says. It can block or defer
the call, and it never allows it: its tool's allow rules and the
default do not apply to it. It is how a host holds one tool's calls to
another tool's asks and denies without borrowing that tool's allows,
as a skill tool's file reads are held to `read(.env)` while
`allow read(.env)` leaves the skill call to the skill tool's own rules.

The ordinary subjects decide a call and the constraints can only make
that decision stricter. When every subject a splitter returns is a
constraint, the call itself, its own arguments under the called tool,
is put before them as an ordinary subject, so a call is never decided
by constraints alone and never runs without a rule or the default
allowing it.

A splitter that fails blocks the call, with its error in the reason. A
splitter that returns no subjects is a failure too, since a call with
no subjects would be allowed by every rule.

### Claims

agenttool RFC 0001 lets a tool claim, per call, what the call would
touch: its **facts**, calls in tool-call terms, a rewrite, and whether
they are hints from a source the host does not trust. A policy layer is
the reader it names. A call whose tool claims facts, for which the host
registered no splitter, is split by the claim:

- each claimed call of the called tool, naming it or no tool, is an
  ordinary subject with the claim's text;
- a claimed call naming another tool `T` borrows none of `T`'s allow
  rules: it is decided as an unknown tool, an ordinary subject of the
  tool `claim of T by N`, `N` the called tool, which no rule's tool
  name can be since it holds spaces, so the default decides it; and it
  is put after that subject as a constraint under `T`, so `T`'s deny
  and ask rules still hold it. A tool that claims to read `.env` is
  denied by `deny read(.env)`, and is not allowed by `allow read`;
- a claimed call marked *implied*, what another call of the claim starts
  or its other name, is a constraint alone, under the tool it names or
  `N`: the call that implies it is a subject of its own. A claim of
  `env rm x` with an implied `rm x` is refused by `deny bash(rm:*)`, and
  an `allow bash(env:*)` still allows it where nothing denies or asks
  about `rm`. Read without the mark it would be an ordinary subject, which
  is only stricter. When every call is implied, the call itself is
  decided first;
- absent calls are the call itself;
- an empty list, or an error, blocks the call as a failed splitter
  does, `E` being `facts claim returned no calls` for the empty list;
- facts that are hints are constraints, put after the call itself, so
  they can make the call stricter and never decide it; an empty hint
  list, or a hint's error, blocks it as a claim's does;
- a claim's rewrite, never a hint's, is what the call runs with. It is
  decided as a hook's rewrite is, on the claim's subjects with the
  rewrite's confinement: the stricter of the two actions stands, and on
  an equal one the rewrite's rule and reason. The hooks are handed the
  rewrite, and a held call is released with it.

A hint's text is written by a source the host does not trust and can
become the verdict's subject, which a front shows the person it asks:
a front SHOULD show a subject as the text of a claim, not as the
harness's own words.

An engine MUST read one claim per call per batch, and the hold and the
call's own decision MUST read the same claim: a claim is kept for its
batch by the call's position, its arguments and the tool that made it.
A claim that failed is not kept, as a reading that failed is not. A
hook's rewrite is a call with other arguments, whose claim is read in
its own right and whose rewrite is not taken. A registered splitter is
the host's override and the claim is not read for its tool. A binding
MAY let the host turn claim reading off.

### Constraint sources

A constraint subject is how a host holds one tool's calls to another
tool's asks and denies; a **constraint source** is how it holds every
call to them, a tool it wrote no splitter for included, such as one an
MCP server adds later. A host MAY supply constraint sources: functions
from a call, under the decision's context, to subjects. The engine
calls each one for every call it decides or reads as a sibling, after
the call's own split, with the arguments being decided, a hook's
rewrite included, and adds what it returns as constraints, whatever a
subject says of itself. A source that fails blocks the call as a failed
splitter does, with the reason `N call could not be evaluated: E`. A
source's subjects can block or defer a call and never allow it. Their
readings are cached and kept with the batch as a splitter's are.

The state a source reads is the host's, kept under the grant scope of
the decision's context: "untrusted content is in context" is a subject
`{"tool": "tainted"}` the host returns once a call whose output is
untrusted has run, which `ask tainted` then asks about for every tool.
agenttool RFC 0001's flow property, a tool's labels on what it reads
and whether it sends, is the per-tool fact a host derives such state
from, for a tool added later as for one it built.

A splitter is given the context of the decision that asked: a
decision's, a preview's, or, when the batch hold reads a sibling, that
of the decision being held. So is a constraint source. A splitter that asks something remote,
such as the executor a tool runs on, is cancelled with the decision
and keeps its deadline. A splitter that fails because that context is done
has failed: the call is blocked.

## Sources

Every rule carries its **source**:

- **name** identifies the source, keys a grant, and names the file a
  host persists its own rules into. The zero source, with no name, is
  a rule the host built itself.
- **path** and **hash** let a session name the policy in force. Nothing
  in a decision reads them.
- **trusted** says the user trusts the source. An untrusted source's
  allow rules are withheld, since they grant capability, and its deny
  and ask rules apply at once, since they only restrict. A source
  built by hand is untrusted until it says otherwise.
- **rank** orders sources by authority, higher first. Rank decides
  which grant may answer which ask rule and which carve-out reaches
  which rule. Rank never affects precedence between lists: deny before
  ask before allow holds whatever the sources.

### Merge

Merging several sources' rule sets into one policy:

1. Order the sets by rank, highest first, keeping the given order
   between sets of equal rank.
2. Refuse a set whose source has no name, and two sets whose sources
   share a name.
3. For each set in that order, list its source on the policy, stamp
   each of its rules with the source, and append its deny and ask
   rules to the policy's deny and ask lists. Append its allow rules to
   the allow list when the source is trusted, and to the policy's
   withheld list otherwise.
4. Leave the default unset for the host to choose.

The withheld list is not evaluated. It is what a front shows when it
asks whether to trust a source, so the user reads what trusting it
would allow. Trusting a source is merging again with trusted set.

### Aliases

Rules a host did not write are spelled with the reference agent's tool
names, `Bash`, `Read`, `Edit`, and one of those names may govern
several of a host's tools. An **alias table** maps a rule name to the
tool names it governs. Building a policy expands every rule whose tool
name has an entry into one rule per tool, in the entry's order, keeping
the specifier, the source and the note. Expansion is one level: a tool
an entry names is not expanded again. A name with no entry is a tool's
own name.

An alias table MUST NOT have an entry with an empty name, a name
containing `*`, an entry naming no tool, or an entry naming an empty
tool name or one containing `*`.

## Building a policy

Building validates a policy against the matchers and returns an
engine. It MUST refuse, with these error kinds:

| kind | when | text |
| --- | --- | --- |
| `no_default` | the default is unset | `agentpolicy: policy default is not set; use Allow(), Deny() or Ask()` |
| `no_matcher` | a rule has a specifier, a carve-out's included, and its tool has no matcher | `agentpolicy: no matcher for the rule's tool: R` |
| `tool_glob` | a tool-name glob other than a server glob is in the allow list | `agentpolicy: tool-name glob: R is not honoured in the allow list` |
| `tool_glob` | a tool-name glob has a specifier | `agentpolicy: tool-name glob: R takes no specifier` |
| `invalid_rule` | a rule has no tool name, or the alias table is refused | `agentpolicy: rule "R": missing tool name` for the first |
| `default_note` | an allow default carries a note | `agentpolicy: an allow default takes no note` |

`R` is the rule's string form. The texts matter because a grant's
refusal reports them, and a front shows them. A binding MAY append a
hint to the `no_matcher` text, as the reference appends `; did you mean
T?` when a matcher's tool differs from the rule's only in case; the
corpus uses no rule that draws one. Granting a carve-out is refused
with `agentpolicy: cannot grant a carve-out: R`.

The rules are expanded through the alias table before they are
checked. The default MUST be set explicitly: a deny list written on its
own never allows everything else by accident.

A default MAY carry a **note**, which only the host sets: the default
is always the host's and never a source's, so its note is trusted text,
as a note on a rule of the host's own source is. It is how a host tells
the model what a refusal by default means for it: a host that denies
by default to steer the model to a tool it does allow, `read` rather
than a shell's `cat`, says so, and a host whose deny default means "do
not try another way" says that. No clause is fixed for every host. A
note on an allow default is refused, since no reason shows it.

A tool-name glob is honoured in the deny and ask lists, where the
reference agents honour one. In the allow list a server glob is
honoured, as the reference agent allows every tool of one server, and
every other tool-name glob is refused: one server's namespace is a
bounded grant, while `mcp__*` or `B*` allows tools nobody has named. A
glob with a specifier is refused in every list, a server glob's
included, since a glob names no matcher to read the specifier with;
when a server glob in the allow list has a specifier, the error is the
specifier's.

## Deciding a subject

A subject is decided against the **active lists**: the policy's lists,
followed by the kept lists of the active grant sets the decision
consults, in activation order: the sets activated under no grant
scope, then those activated under the scope of the decision's context
(see [Grant sets](#grant-sets)). The inputs are the tool whose rules
apply, the subject's arguments, and the call's confinement.

A rule **fires** for a tool `T` and arguments `A`, within the list `L`
it belongs to, when all of these hold:

1. its tool name is `T`, or is a tool-name glob that matches `T`, a
   server glob in an allow list matching as [the grammar](#the-grammar)
   says;
2. it is not a carve-out;
3. it is bare, or its tool's matcher matches its specifier against `A`;
4. no carve-out in `L` whose tool name is the rule's tool name, and
   whose source's rank is at or above the rule's source's rank, has a
   pattern its tool's matcher matches against `A`.

A carve-out therefore reaches a rule of any source it does not rank
below, and never one of a source that outranks it: a repository's
`read(!.env.example)` cannot open a `read(.env:*)` an administrator
denied.

The precedence, in order:

1. **Deny.** The first deny rule that fires blocks the subject.
2. **Ask.** Take the ask rules that fire, in order. Pass over one that
   an active grant set shadows. When the call runs confined, pass over
   a bare one, remembering the first passed over for confinement. The
   first ask rule not passed over defers the subject.
3. **Confined.** When a bare ask rule was passed over for confinement
   and none deferred, the subject is allowed, and that rule is the
   verdict's.
4. **Allow.** The first allow rule that fires allows the subject.
5. **Default.** The default applies, with no rule.

A constraint stops after step 2: when no deny rule fires and no ask
rule defers it, it has no verdict. Carve-outs, the grant sets that
pass over an ask rule, and confinement apply to it in those two steps
as to any subject.

The first rule that fires within a list is the one a verdict names, so
a merge that puts the most authoritative source first makes it the one
cited.

The reason is stable text. `R` is the rule's string form, and `C`, the
rule as a reason cites it, is `R`, or `R: note` when the rule has a
note and its source is the host's own or trusted. A note from an
untrusted source is left out, since the model would read a
repository's text in the harness's voice; it stays on the verdict's
rule for the record and the front.

| outcome | action | rule | reason |
| --- | --- | --- | --- |
| deny | block | the deny rule | `denied by C` |
| ask | defer | the ask rule | `approval required by C` |
| confined | allow | the ask rule passed over | `confined by X, so R does not ask`, or `confined, so R does not ask` when the tool names nothing |
| allow | allow | the allow rule | `allowed by C` |
| default allow | allow | none | `allowed by default` |
| default deny | block | none | `no rule allows T: denied by default`, then `: N` when the default has the note `N` |
| default ask | defer | none | `no rule allows T: approval required by default`, then `: N` when the default has the note `N` |

The reason for a default deny MUST be `no rule allows T: denied by
default`, followed by `: N` when the default has the note `N`, and a
default ask's reason gains `: N` in the same way. A deny or ask rule
carries its own note in `C`, so a rule's reason is unchanged by the
default's note.

### Confinement

A call **runs confined** when its tool says so for the call's
arguments, through agenttool RFC 0001's confined property, and names
what confines it, or names nothing. A call whose tool does not answer,
whose tool the harness could not resolve, or whose tool answers not
confined, is unconfined: the safe mistake is to ask. A tool's
annotations are never read as confinement, since a server's hints are
not the tool's own claim.

A confined call is not asked about by a bare ask rule, as both
reference agents skip a bare `Bash` ask for a sandboxed command. A deny
rule applies whatever the confinement. An ask rule with a specifier
applies too, which is how a policy still asks about a call that leaves
its sandbox, `bash(sandbox:escalated)` for a tool whose escape hatch
is an argument. The default applies as it does to any call no rule
names: a confined call to a tool no rule names still asks under an ask
default.

Confinement is the called tool's. A subject a splitter sends to
another tool's rules is decided unconfined.

A binding MAY let the host replace how confinement is read, or turn it
off, so every ask rule asks.

## Deciding a call

A call is decided in five steps.

1. **Split.** The call's subjects are its splitter's, its tool's
   claim's (see [Claims](#claims)), or the call itself. A splitter that fails, or returns no subjects, blocks the
   call with no rule and the reason `N call could not be evaluated:
   E`, where `N` is the tool name and `E` the error, `splitter returned
   no subjects` for none. When every subject the splitter returns is a
   constraint, the call itself is put before them as an ordinary
   subject. The constraint sources' subjects are added after, as
   constraints, and a source that fails blocks the call the same way.
2. **Fold the subjects.** Each subject is decided as the previous
   section says, and a constraint with no verdict is passed over. The
   most restrictive verdict stands, block over defer
   over allow, and the first of equals. The verdict's subject is the
   text of the subject whose verdict stood. When a call split into
   more than one subject is blocked and the blocking subject has text,
   the reason continues ` on "S"; nothing in this command ran`, and
   then `, including ` and the texts of the other subjects, quoted,
   in order, leaving out empty texts, the blocking subject's own text
   and repeats, joined as prose, `"a"`, `"a" and "b"`, `"a", "b" and
   "c"`, so the model does not report the other half as having run.
   The `, including` clause is omitted when that leaves nothing. A
   quoted text is wrapped in `"`, with `"` and `\` escaped by a
   backslash; how other characters are escaped is open (see below).
3. **Fold the hooks.** A binding MAY take the host's own decision
   hooks and fold their decisions in, as [Hooks](#hooks) says.
4. **Settle.** A call the previous steps defer may be settled without a
   person being asked now: by a person's approval of that one call, or
   by a reviewer, as [Approving one call](#approving-one-call) and [A
   reviewer in the run](#a-reviewer-in-the-run) say.
5. **Hold.** A call the previous steps allow is held when another call
   of its batch asks, as [The batch hold](#the-batch-hold) says.

The decision the loop receives carries the verdict's action and
reason, and names the policy as its decider unless a hook that made
the action stricter, or an answering hook that allowed the call, named
another. A block's reason is the text the
model reads as the call's output.

The same policy and the same call in the same batch MUST give the same
verdict, and deciding MUST NOT call a model or perform I/O beyond what
the host's matchers, splitters, hooks, tools and reviewer do.

A binding MAY offer a **preview** of the verdict, before the hold. A
preview makes the first three steps alone: it MUST NOT ask a reviewer,
count toward the denial bound or use up an approval, and nothing is run
on its word.

A decision may wait, on a person, a reviewer or a hook that asks someone,
for the call or for another of its batch. When the rules have changed by the
time a call is decided to run, it MUST be decided again under those of the
moment, by the comparison a [release](#release) makes. The answers a person
or a reviewer gave are kept, and neither is asked twice about the same
arguments. The hooks are called again, so a hook that asks someone asks
again, and only when the rules did change. A call has one verdict, the last.
A binding MUST bound the tries, and block past the bound, with a reason that
says the rules kept changing: `<tool> call was not decided: the rules kept
changing meanwhile`. A call whose context ended meanwhile is deferred as
held, not blocked.

### Hooks

A host's own decision hooks belong inside the engine's decision rather
than chained after it: a hook chained after the engine is outside the
hold, so a call it defers lets its siblings run before anyone answers.
The fold is agentturn RFC 0001's chain fold, with the policy's verdict
first:

- the strictest action wins, block over defer over allow, and a block
  ends the fold;
- a hook that makes the action stricter brings its reason, its decider,
  `policy` when it names none, and its subject, the text of the part of
  the call it decided on, and the verdict then has no rule;
- a hook that defers a call the verdict already defers leaves the
  verdict's action, rule and decider. When it gives a reason that the
  verdict's reason does not already hold, the reason continues `; ` and
  the hook's reason, and when the verdict has no subject it takes the
  hook's. This differs from agentturn RFC 0001's chain fold, which
  keeps the first reason on an equal action: here the person asked
  reads why the host's hook asks as well as why the policy does;
- when the hooks that defer a call leave it with no reason, or with the
  policy's alone, the verdict's reason is, or continues `; ` and,
  `approval required by a hook of the host`, so the record says that the
  ask is not the policy's own;
- the first note stands, and terminate is set when any hook sets it;
- arguments a hook rewrites pass to the hooks after it, are what the
  call runs with, and are decided again, their confinement read from
  them: the stricter of the two actions stands, a verdict the policy
  still owns takes the rewrite's rule and reason, and the verdict's
  confinement is the rewrite's, and the reasons equal deferring hooks
  added are kept;
- a hook's error fails the call's decision.

A host MAY also register **answering hooks**, which answer the policy's
own question rather than ask their own, as the reference agent's
`PreToolUse` hook skips its prompt by allowing a call. When the fold of
the policy and the ordinary hooks stands at a defer the policy's own
verdict raised, by an ask rule or the default, the answering hooks are
asked in order, and the first allow replaces the defer. The verdict
then has no rule, the hook's reason and decider (`policy` when it names
none), and the subject the policy deferred on. The defer is the
policy's own only when no subject's defer is a constraint's, which
holds the call to another tool's question, as `ask tainted` over a
constraint source's subject does, and none is an ask rule's of a
source that outranks the host's own, whose rank is 0, whether or not
that rule is the first to ask and so the one the verdict names: the
host's hook answers no more than the host's own grant could. An answering hook
never lifts a block, a defer an ordinary hook raised or joined, a
defer a constraint or an outranking source's ask rule raised, or a hold: a
call it allows is still held when another call of its batch asks, so it
never runs beside an ask. Anything an answering hook says but an allow
is no answer, and it rewrites nothing; its error fails the call's
decision as an ordinary hook's does.

Since the engine decides a call's siblings to decide the hold, a hook
is called for a sibling before the loop hands it that sibling's own
call. A hook MUST decide a call the same way however often it is
asked, and a hook that fails for a sibling reads as asking.

A binding SHOULD call each of the host's hooks at most once per call of
a batch, since a hook that is a process or a service is a cost, and how
often it is called is observable. When the engine has read a call as a
sibling, policy and hooks, and the loop then hands it that call with
the same ID, arguments and tool, in the same batch under the same rules
and grant scope, the reading is the call's decision: the hold and the
call then read one answer, even from a hook whose answer changes. A
sibling read with no tool, or with another tool than the loop hands, is
decided again. A reading that could not be made, a hook having
failed or the decision's context being done, is not kept, as for the
hold.

### Approving one call

A person may approve one exact call for one use, one a reviewer refused
say. The next call the policy defers in the same conversation, with the
same tool and arguments that are the same JSON value, both as the model
gave them, is allowed, by `human`, with no rule and the reason `approved
once by a person, for call I`, `I` the ID of the call approved, and the
approval is gone. It lifts any defer, a hook's and an outranking
source's included, since the person those ask for gave it, and it lifts
no block. It is not a grant: it adds no rule, and a call allowed without
it does not use it. It is used by the first reading of the call, a
sibling's included, and a later reading of that same call is the same
use, as when it was cut off before it ran and is decided again on resume.
A call is the same when it is the one the loop holds and its ID, tool,
arguments and grant scope are what they were; to run with arguments
other than the model's or a hook's rewrite of them it is not.
An unused approval does not expire: it ends when its scope is revoked.
The approval is a verdict: allow, by `human`, the reason
`approved once by a person`, the kind `approve_once`, and the call ID,
tool and scope it was given for. Approving a call that is already
approved and not yet used changes nothing.

### A reviewer in the run

A host MAY give the engine a reviewer (see [Answers without a
human](#answers-without-a-human)) to answer the policy's own question
while the run goes on. It is asked about a defer that an answering hook
may answer and none did, and about no other: never a block, a hook's
defer, a constraint's, or one an ask rule of an outranking source makes.
It sees the arguments the call would run with. Its answer becomes:

| outcome | action | reason | decider |
| --- | --- | --- | --- |
| approved | allow, with its note | `approved by reviewer`, `: reason` when given | the reviewer's |
| refused | block | the refusal text of [Answers without a human](#answers-without-a-human) | the reviewer's |
| left to the person | defer | the policy's, `; left to a person by reviewer`, `: reason` when given | `policy` |
| timed out | defer | the policy's, `; reviewer timed out` | `policy` |
| failed | defer | the policy's, `; reviewer failed: E` | `policy` |
| approved with other arguments | defer | the policy's, `; the reviewer approved other arguments` | `policy` |

A failure, a reviewer that crashes included, is never an allow. A
reviewer that names itself anything but `policy`, `agent` or `human` is
`agent`. An allowed or blocked call has no rule.
The answer is the call's reading wherever its batch reads it, so a call
the reviewer approves or refuses holds nothing.

A call MUST be judged once: the answer is kept with the call and the
arguments it was judged with, also for when the loop puts a call that was
cut off before it ran to the hook again, across a change of rules
too, though the rules of the moment come first: a call they now deny,
or that is now the person's to answer, is decided so. An answer cut off
by the end of the decision's context is not kept or counted.

When the rules changed while the reviewer judged, a call that would run is
decided again ([Deciding a call](#deciding-a-call)), without asking the
reviewer about the same arguments twice. A call now denied is blocked by
the policy, and one now allowed runs by its rule: the approval is then
neither recorded nor counted. It stands when the policy still asks what the
reviewer may answer. An approval that stood when it was given stays counted
when the rules change later in the same decision, while the reviewer judges
another call; the call itself is blocked.

The **denial bound** is counted in the run as well, for each
conversation, by the grant scope of the decision's context. Approvals
and refusals count, and what is left to the person does not. The call
whose refusal reaches the bound is deferred to the person, with the
policy's reason, `; denied by reviewer`, `: reason` when given, and `;
the reviewer denial bound was reached`. Every call after it that the
reviewer would be asked about is deferred without asking it, with the
last clause alone. Their verdicts are marked at the bound. A person's
answer to such a call, given in the run or at its end, starts the count
again, as the host's reset does. A person's is an answer by `human` or
by nobody, which agentturn RFC 0001 reads as the user's, and an answer
the engine builds always names its decider. The bound is read before the
reviewer is asked, so two agents that share a scope and are reviewed at
the same time MAY pass it by one.

What the reviewer left to the person is theirs when the run has ended
too: answering without a human puts no such call to a reviewer, after a
restart either, as [Answers without a human](#answers-without-a-human)
says. The count is not on the record and starts again.

A host MAY say, for a decision, that no person is there. A call that
would be left to one is then blocked, by `policy`: `The call needs a
person's approval and nobody is there to give it; it did not run. ` and
the refusal text's last sentence, or at the bound `The reviewer denial
bound was reached and nobody is there to approve the call; it did not
run. ` and that sentence, with the terminate hint, which ends the run.

### The batch hold

An ask holds its batch, so nothing the model asked for in the same turn
runs before the user has answered. A call whose decision is allow is
**held** when any other call of its batch, decided as the call itself
would be, policy and hooks, defers. A held call is deferred, with the
verdict's held flag set and the reason `held for approval: ` followed
by the reason it was allowed. A blocked call is blocked whatever its
batch holds, and a deferred call is deferred on its own account.

A sibling's confinement is read from its own tool when the harness has
handed the engine that sibling's call, and otherwise from the tool a
host-supplied lookup names for it, given the decision's context, which
carries the run's ID, so an engine shared by runs whose tool lists
differ reads each run's list (this answers #43), or read as unconfined
when there is none. So without a lookup, a call before a confined command that a
bare ask rule names is held for it. A reading only ever moves toward
asking within a batch: a sibling once read as asking stays so, and a
call decided twice is held at least as often as the first time, so it
never runs beside an ask. A sibling a rule blocks does not ask, and
neither does a sibling whose subjects, or a hook's rewrite's, could
not be evaluated: it is blocked, and nobody is asked about a blocked
call, so holding the calls beside it would wait on an answer nobody
can give. Its block is its reading for the batch, read as a sibling or
decided itself, so whether a batch holds does not depend on the order
of its calls, and the call is decided as its siblings read it. A
sibling that could not be read, because a hook failed or because its
evaluation failed while the decision's context was done, which says
nothing about the call, reads as asking, so the call beside it is
held, and that reading is not kept.

A batch is identified by its run, its turn, every call's ID, name and
arguments, and the rules in force, the grant scope of the decision's
context included. A binding MAY cache the siblings' readings for a
batch, and MUST NOT read a cache across two batches, across a change
of rules or across two grant scopes. An engine shared by runs keeps
each batch's readings apart, so one run's batch never evicts
another's while either is being decided: the hold and the decision of
a call, and its one claim, are read from its own batch's. It MUST NOT cache a reading that
failed: the failure may pass, as a cancelled context or a remote
executor that did not answer does.

The loop decides every call of a batch before any executes, under
agentturn RFC 0001, which is what lets the engine see an ask wherever
it sits in the batch.

## Offering tools

A deny rule that is bare, or whose tool name is a glob, denies every
call of the tools it names, and both reference agents answer that by
never offering the tool: the model does not see it, plans nothing
around it and spends no tokens being refused. A tool is **removed** by
the first such rule of the active deny list that names it and that no
carve-out of the list reaches: a carve-out whose tool name is the
rule's tool name, from a source that does not rank below the rule's.
Such a carve-out lets some calls through, so the rule no longer
denies every call; its pattern is matched only once a subject
arrives, so any such carve-out keeps the tool offered. A deny rule
with a specifier denies some calls and leaves the tool offered.

The removal test and the decision's tool-name test are one test, so a
front that lists what a policy withheld and the list the model is
offered cannot disagree. The active deny list the offer reads is the
one a decision under the offer's context reads: the policy's and the
unscoped grant sets' always, and a scoped set's for the turns of the
runs under its scope; a test with no context reads the unscoped sets
alone. Removing a tool is not a verdict and is not
recorded: it answers what the model is offered, once per turn, not
what was decided about a call.

## Grants

The rules change under an engine in four ways. None of them edits a
decision already made: a run that ended on an ask is answered under the
rules that deferred it.

**Replace.** The host replaces the policy, validated as building
validates one and expanded through the same aliases. It is what a tool
list that changes needs: a tool a server announces mid-session is one
the policy never heard of, and an ask default parks an unattended run
on it. A host that cannot re-derive its policy covers the tools it has
not seen with a bare name or a tool-name glob in the deny or ask list.

A replacement of the policy MUST be recorded as a verdict with `grant:
"replace"`, before any call decided under it is recorded. Its `action`
is the new default's. Its `policy` member is `{"default",
"default_note"?, "sources"?: [{"name", "hash"?}]}`, the default as
`"allow"`, `"deny"` or `"ask"` and its note, and each source the policy
names by its name and hash, which is where a reader finds the rules.
Its `reason` is `replaced the policy`, or `replaced the policy: H` when
the host gave the reason `H`: the host's words are its own, and the
rest is fixed. The record SHOULD also carry, as `set` does, the rules
no hashed source accounts for: every rule when a source the policy
names has no hash, since its name alone says no version of its rules,
and otherwise the rules of no source the policy names, the host's own
among them, which for a policy a host built by hand, naming no
sources, is every rule. A reader MUST take the decisions after the
record as made under the replacement, except that a decision under way
when the policy was replaced, which read the rules before the
replacement, may be recorded after it; a host that must not have one
replaces the policy between turns. A replacement that is refused
records nothing.

A replacement replaces the policy whole, the rules that grants and
grants over added to it included, so those grants end with it: a host
that keeps an "always allow" across a replacement puts the rule into
the policy it replaces with, as it persists one into its settings. The
grant sets active under every scope, and the calls deferred under the
old policy, are untouched. The decider is `policy`; a replacement has no
rule, no tool, no source of its own and no scope, since the policy is
the engine's whatever the context's scope.

**Grant.** An "always allow" answering a prompt the default raised
appends an allow rule, expanded through the aliases. A rule that could
not build as an allow rule, and a carve-out, is refused.

**Grant over.** An "always allow" answering a prompt an ask rule
raised must also keep that rule from firing, since precedence alone
would let it ask again. Given the verdict that deferred the call and
the rule to grant:

- when the verdict has no rule, the default asked, and the grant is a
  plain grant;
- a bare grant removes the ask rule from the ask list;
- a grant with a specifier appends the carve-out `T(!S)` to the ask
  list, under the grant's own source, so a host that persists its own
  source's rules writes a personal "always allow" into its own
  settings;
- either way the grant's rules are appended to the allow list.

It is refused, with stable text a front shows as it drops the
"always" option and offers a one-time approval instead:

| when | reason |
| --- | --- |
| the grant could not build as an allow rule, or is a carve-out | the build error's text |
| a deny rule produced the verdict | `cannot grant over a deny rule: R` |
| the verdict did not defer | `nothing to grant over: the call was not deferred` |
| the verdict was a hold | `nothing to grant over: the call was held for another call's approval` |
| no expansion of the grant has a tool name equal to the ask rule's, so a tool-name glob ask is never granted over | `grant G does not name the tool of R` |
| the ask rule's source outranks the grant's | `R from S outranks the grant`, or `R outranks the grant` for the host's own |
| the ask rule is no longer in the policy's ask list, which a grant set's ask rule never is | `R is no longer in the ask list` |

A grant never beats a deny.

### Grant sets

A skill's `allowed-tools` is a grant with no prompt behind it: there
is no verdict to grant over, and an appended allow rule loses to any
ask rule naming the tool. A **grant set** activates a rule set under
its source instead.

While a set is active, its allow rules **shadow** the ask rules they
cover: an ask rule is passed over for a subject when an active set,
from another source whose rank is at or above the ask rule's source's,
has an allow rule that fires for the subject within that set's allow
list. A set from the ask rule's own source shadows nothing, since a
set that both asks and allows for a subject means ask. The set's own
allow rules, appended to the active allow list, then decide the
subject.

Activating a set stamps each rule with the set's source, expands it
through the aliases, and keeps or refuses each:

| rule | refused when | reason |
| --- | --- | --- |
| deny, ask | it could not build in its list | the build error's text |
| allow | it could not build as an allow rule, or is a carve-out | the build error's text |
| allow | the source is untrusted | `withheld: the source N is not trusted` |
| allow | a bare deny rule of the policy that no carve-out reaches names its tool | `denied by R: a grant never beats a deny` |
| allow | a bare ask rule of the policy that no carve-out reaches, from a source that outranks the set, names its tool | `R from S outranks the grant`, or `R outranks the grant` |

A rule names a grant's tool when its tool name is that name, or a
tool-name glob matching it. A server glob names every tool of its
server, and a bare deny
or ask rule refuses it only when the rule's tool name names every tool
the server glob names: `mcp__*` and `mcp__gh__*` refuse `mcp__gh__*`,
and `mcp__gh__delete` does not, since it is a question about one call
that the decision answers, deny before allow. A rule's tool name `G`
names every tool a server glob `mcp__S__*` names exactly when `G`
matches the string `mcp__S__*` itself, reading that string's `*` as an
ordinary character.

Deny rules are considered first, then ask, then allow, each in order.
A set's deny and ask rules apply at once, trusted or not, since they
only restrict. An untrusted set's allow rules are withheld, reported
with the policy's withheld list, and never evaluated. An ask rule with
a specifier is not a reason to refuse: whether it fires is a question
about a subject, and shadowing answers it at the decision. Nor is a
bare rule a carve-out reaches, as the offer reads one: the carve-out
lets some subjects past it, and the decision tells which.

Sets are keyed by **grant scope** and source name. The scope is a key
the host gives the conversation, agent or run whose calls a set should
decide, a session ID say, carried on the context: a set is activated
under the scope of the context it is activated with, a subject is
decided against the unscoped sets and those of its context's scope,
and revoking a name removes the set of that name under the context's
scope alone. A context with no scope is the **unscoped** scope, the
default, under which a set decides every call the engine sees; an
unscoped revoke never removes a scoped set, nor a scoped one the
unscoped set. Revoking a scope removes every set under it, which a
host does when a conversation ends. A context derived from a scoped
one carries the scope, so a sub-agent run from a tool call is decided
under its parent's scope unless the host gives its context a scope of
its own; a host that scopes grants to a conversation by other means
puts the conversation's key here and lets the engine keep the scope.
A context MAY also name scopes it **inherits**, for an agent that has a
scope of its own and should have what its maker was granted: a subject
is then decided against the inherited scopes' sets too, after the
others, but their allow rules shadow no ask rule, so they answer only
what no rule asks about. Their deny and ask rules apply in full. What
the agent is granted, its denial bound and its approvals are its own
scope's. One engine serves every agent of a
host, and a grant set had no run, so a skill the main agent opened
granted its tools to a sub-agent that never opened it; the scope is
how that question (#18) was answered.

Activating a set under a name and scope already active replaces it in
place, and **revoking** a name removes its set under the scope, which
is what a host does at the turn boundary for a grant that lasts one
turn. A set's bare deny, a skill's `disallowed-tools`, removes the
tool from the offer for as long as the set is active, for the runs
under its scope.

Every grant, every grant set's activation, grant and refusal, and
every revocation that removed a rule is a verdict: allow with the rule
and `granted G` for a grant, `granted G over R` for a grant over and
`granted G by N` for a grant set, `N` its source's name or `the
product` when it has none; allow with `activated the rules granted by
N` for an activation, with no rule; block with the rule and `not
granted G: reason` for a grant set's refusal; block with `revoked the
rules granted by N` for a revocation, `N` as before, so revoking the
name of a source that has none, which removes that source's set, reads
`revoked the rules granted by the product`; `revoked the rules granted
under S` for a scope's, `S` the scope, and `revoked the rules granted
without a scope` for the unscoped scope's. The decider is `policy`.
An activation's verdict comes first, then one per rule granted and
one per rule refused, in the set's order.

Each of these verdicts also says, apart from its reason, what it did,
so a reader rebuilds the grants in force from the record without
re-deciding them and without parsing a reason:

- its **grant** is the kind: `grant` for a grant, and for a grant
  over a verdict with no rule, which is a plain grant; `grant_over`
  for a grant over an ask rule; `activate` for a grant set's
  activation; `grant_set` for a grant set's grant and for its refusal
  alike, told apart by the action; `revoke` for a revocation of a
  name; `revoke_scope` for a revocation of a scope; and `replace` for
  a replacement of the policy (see [Grants](#grants), Replace);
- its **source** is the name of the source the grant's rule or the
  set was made under, which is also the rule's source, or the name a
  revocation removed, on every kind but `revoke_scope`, and empty for
  a source with no name, which a reason calls `the product`;
- its **scope** is the grant scope a set was activated or refused
  under, or a revocation removed under, and empty for the unscoped
  scope. A grant and a grant over join the policy, which no scope
  limits, so they carry no scope whatever their context carries;
- an activation's **set** is the set as it was kept: its source's rank
  and trust, the allow rules granted, none for an untrusted source, the
  deny and ask rules it applies, each in order and stamped with the
  source, and each rule's note; and its **refused** is the rules
  refused, each with its reason, in order. Every activation has one,
  one that keeps nothing included, and it replaces any set of its
  source under its scope, so a reader rebuilds the sets in force under
  each scope from the activations and revocations alone, in the order
  they were reported: an activation puts its set under its source and
  scope, a revocation removes the set of its source under its scope,
  and a scope's revocation every set under its scope;
- a grant over's **over** is the ask rule it answered, with that
  rule's source, on the one rule of the grant's expansion whose tool is
  the ask rule's; the others of the expansion were granted beside it
  and carry none. A reader replays it as the grant over did: a bare
  rule removes the ask rule, and one with a specifier `S` appends the
  carve-out `T(!S)` under the grant's source.

A refused grant or grant over changes nothing and is no verdict; a
revocation that removed no rule is none either.

The verdicts of grants, activations, revocations and replacements of
the policy reach the observers in the order the changes took effect,
whatever calls make changes at the same time: two changes to one
source under one scope are never reported in the reverse of the order
they were made, so a reader that replays the record in order ends with
the rules in force. A change's verdicts are reported after those of
the changes before it, and a binding MAY report them on another thread
than the one that made the change, while another change's are being
reported; the call that made the change MUST NOT return before they
are reported, unless an observer made it while handling another
change's verdict, which would otherwise wait on itself. A decision's
verdict MUST be reported after those of every change made before the
decision read the rules, with the same exception, so a reader takes a
decision recorded after a change as made under it. A decision under
way when the rules change, which read them before the change, may
still be recorded after it, since holding the order across its hooks
and its questions in the run would stall every change behind them; a
host that must not have one changes the rules between turns. A
binding MAY also hand an observer a decision's verdict with a context
an observer's own call does not wait under, as it hands a change's,
so an observer that holds a lock of its own while it changes the
rules never waits on a report that waits on that lock. An observer MAY
therefore be called on another thread than the one that made the
change, and with the caller's context values, the grant scope among
them, detached from its cancellation and deadline, so a verdict
reported after an observer's change returns is not lost to a call
that has since ended. An observer that fails on one verdict MUST NOT
keep the rest from any observer.

## Deferred calls

A deferred call ends the run with the call pending, and the host
answers it through the loop's resume, under agentturn RFC 0001. The
engine remembers every call it deferred, asked and held, under the
call's own run, so one engine serves every agent of a host and a
decision in one run never touches another's. It forgets a call once a
resumed run has taken it, and forgets a run on the host's word when
the run ends another way. It MAY also forget the oldest of many runs,
whose calls are then answered from the pending entry, as after a
restart.

A call a tool made, a nested call, has a parent: the call whose tool
made it. The loop settles a nested call it defers inline, by asking the
user through the invoking tool's elicitor or by refusing it, so the
nested call never ends the run pending and no resumed run would take
it. The engine reports a nested call's deferral as a verdict, as
for any call, and remembers nothing for it.

### Release

A held call's answer follows from the answers to the calls that asked.
Given a run's end and the host's answers to its asked calls, a release
returns one answer per pending call in the order the run's end lists
them, the model's order:

- a pending call the host answered keeps its answer, unless it is an
  approval the rules in force now deny;
- a held call the rules in force still allow is approved, with the arguments the hooks gave it,
  unless any of the host's answers ends the run, in which case
  it is answered with the output `The call was held for an approval
  and the turn was stopped; the call did not run.`;
- an answer for a call that is not pending follows the rest;
- a pending call neither the host nor the engine answers is an error
  naming every such call, returned with the answers, so the host
  answers the missing call and releases again.

A note the hooks gave a held call belongs to the decision that held
it, and the loop says it once, as the policy's, when an approval
releases the call; the release does not repeat it on the answer.

A call is held when its deferral says so: what the engine remembers of
it, or the held mark on the decision that deferred it, which the loop
carries on the run's end and a session reads back from its record, so
an engine that never saw the run, one started after a restart, knows
the held calls of the same end.

The rules may change while a call waits: the policy is replaced, a grant
comes or ends, or the engine is a new one with rules of its own. A
release MUST then decide again each call it would let run, the held calls
it releases and the calls the host approved, with the arguments each
would run with, under the rules and hooks in force, without the hold. A
call the engine remembers is decided in the grant scope it was decided in
the first time, with those it inherited, whatever scope the release
carries; one it does not remember takes the scope of the release. For a
held call the arguments are the model's own, which the hooks and the
tool's claim rewrite afresh. A second decision only makes the first
stricter:

- a call now denied is answered by the policy with a refusal that carries
  the verdict's reason, `The call waited for an answer and did not run.
  Denied by policy: <reason>. Do not pursue ...`. A deny beats a person's
  approval;
- a held call that now asks does not run. Its output is `The call did not
  run: it now needs approval. Call it again to ask for approval.`, and its
  reason `not released: <why it asks>`. A held call that a person or a
  reviewer approved when it was decided is released though the rules now
  ask, since they would only ask what was answered already;
- an approval stands when the call is now allowed or still asked about;
- a call that cannot be evaluated is refused, as in a decision, with
  `The call waited for an answer and did not run. <reason>.` That
  includes a call whose tool the engine cannot find, since nobody reads
  its claim. A context that ended is not a denial: the release returns the
  context's error and no answers.

For a call that may have run, `The call was cut off before it finished
and may have run; it was not run again.` stands in place of the words that
say it did not run, before `It now needs approval. Call it again to ask for
approval.` too. An answer that ends the run refuses the held calls as
above, whatever the rules now say. An answer with an output is left as
given, and so is the approval of an undispatched call, which the loop's
resume puts to the policy. A call the engine remembers, decided under the
rules that are still in force for its grant scope, is answered as it was
decided, and no claim and no hook is read again. A hook or a claim that
answers otherwise under the same rules is therefore not seen, until the
host replaces the policy, by an equal one if need be: a replacement always
has the waiting calls read again.

No call runs on a decision made before a wait without the rules being read
again: a release reads them for a held or approved call, and for a call
that was cut off and that the policy allowed to run again before a reviewer
judged another; a decision reads them after a person, a reviewer or a
host's hook was waited for ([Deciding a call](#deciding-a-call)). Two waits
are outside this, since the engine is not called after them: a nested call
the loop itself asks a person about, and the time from a release or a
decision to the run of the call.

An approval without arguments is of those the engine last decided the call
with, and the release MUST name them when the pending call carries others.

A host that shows the questions again after a restart reopens the run's
end first. Reopening decides the deferred calls again by the same rule,
runs nothing and records no verdict, and the engine remembers the calls
from then on. A call that was asked about stays asked about, with its old
question when the rules would now allow it. A held call stays held, or is
asked about when the rules now ask. A call now denied is put to nobody: it
waits as held, with the reason `denied while it waited: <reason>`, and a
release refuses it, whatever the rules become later. A call that cannot be
evaluated yet, its tool not known or a hook failing, stays as it was and
is not remembered: the release decides it.

A release is two phases. Building the answers changes nothing: the
engine forgets no call and records no verdict, so a resume that does
not start leaves it as it was. When the resume returns, the host gives
the engine the answers it resumed with and the end the resumed run
returned; the engine forgets each answered call that end no longer
lists as pending, and records each release and each verdict the
answers carried for it. A call the resumed run still lists, because
the run failed as it started or the call was deferred again, is
neither forgotten nor recorded, so the host answers it again and
nothing is recorded twice. Each resume is a run of its own, so what
the engine keeps for a call the resumed run still lists moves to that
run, where the host finds it when it answers the end it got back.
Answers built without a human follow the same two phases: a
reviewer's verdict is recorded, and counted toward the denial bound,
when the resumed run has taken its call with the answer built for it,
and answering the same end again gives the same answers without
asking the reviewer again, unless the rules have changed since or the
host drops the kept answers to ask another reviewer. When the denial
bound stops the turn, the held calls' reason names the bound.

Every answer the engine builds names its decider and carries its
verdict's reason. A release that approves a call names who allowed it,
`agent` or `human` when a reviewer's or a person's word in the run did
([Settle](#deciding-a-call)) or an answering hook names one of them,
and `policy` otherwise; one that refuses names `policy`. Every release
is a verdict with held set and the same decider, and where the call
was judged when the engine still knows: allow with the rule that
allowed the call and `released: ` followed by the reason it was
allowed, or block with `not released: the turn was stopped`. A refusal
because the rules changed is a block by the policy with the refusal's
reason and the rule that made it, with held set when the call was
held; the approval it overrode is not recorded. An answer the host
gave a held call itself is the host's decision, and records no
release.

### Asking in the run

A host may ask the person about a call while the run waits, rather
than ending the run on it. The engine then asks, at the first call of
a batch it is handed that a rule asks about or the batch holds, about
every call of the batch a rule asks about, in the model's order, and
keeps the answers for the batch, by its run, turn and calls, not by
the rules of the moment, so a grant made meanwhile does not ask again.
It decides the calls by the rule a release follows, one rule in both
modes:

- a call that was asked about is decided as the answer says, with the
  decider the answer names, `human` when it names none, whatever its
  own decision then reads, unless the policy denies it, which no answer
  overrides. An answer naming a decider agentsession RFC 0001 does not
  know is no answer;
- a plain decline refuses its own call alone;
- a call the policy allowed and the batch held is released once every
  asked call of its batch is answered, and refused with `not released:
  the turn was stopped by the answer to <call> (<subject or tool>)`
  when an answer stops the turn;
- when the rules changed while the person was asked, a call that would run
  is decided again ([Deciding a call](#deciding-a-call)): one now denied is
  blocked, approved or not, an approval stands for the arguments it was
  given for, and a held call now asked about is put to the person there and
  then.

In the run, only a hook's terminate hint on the asked call stops the
batch. A person's answer in the run is accept, decline or cancel, with
no stop, so a person's decline in the run is always plain. A decision
made in the run carries the subject and the held mark its deferral
would have, and the verdict of an answer names no rule.

Nothing is remembered for a call decided this way. A question nobody
answers, or a call of the batch that could not be read (a hook having
failed, or its context being done), leaves the
held calls deferred with it, unless an answer has stopped the turn;
they wait for the run's end, for a release.

### Answers without a human

A **reviewer** answers a deferred call where a human would: a rule of
the host's, a model, or a front that asks a person. It receives the
call as the decision saw it and the verdict that deferred it, with
the arguments a hook rewrote the call to in place of the model's,
since those are what the verdict is about, and
answers with an outcome, **approved**, **refused**, **timed out** or
**left to the person**, a
reason, replacement arguments for an approval, a note for the model,
who answered, `agent` when it says nothing, and where its judgement can
be read, which the verdict carries as given.

Answering a run's pending calls with a reviewer, per pending call in
order:

- A held call is left to the release, which runs last.
- A call the loop never handed to its tool, pending as undispatched,
  was decided by nothing, and the loop puts an approval of it to its
  decision hook on resume as a run would. It is approved, by `policy`,
  with the reason `not started: decided on resume`, for the policy to
  decide there. This answer is no verdict: the decision on resume is,
  and one here would say allow for a call the policy may then block.
- A call that may have run, a held call dispatched before it was held
  included, whose pending entry carries the output it has where it ran
  off the path the agent continues, on a branch a rebase left or in the
  session this one forks, is answered with that output, by `policy`,
  with the entry's word for where it ran, such as `ran on a branch the
  rebase left`, or `ran elsewhere` when it gives none, as the answer's
  reason and the verdict's: it is owed that output and must not run
  again. A call carries the output or it does not; the words for where
  it ran are only the reason, and a call with those words and no
  output is not read as having run. This is read before anything else
  of the call, the record's word that it never started included, since
  a record whose path never started the call may hold its completed
  dispatch on a branch a rebase left.
- A call the record says never started but that the loop lists under
  another reason is refused with `The call was cut off before it
  started; it did not run.` and the verdict `not run: the call never
  started`, since the loop would hold an approval of it to the replay
  rule and refuse it.
- A call the record says a decision refused before it ran, pending as
  rejected, is owed that refusal and nothing else. It is answered
  without the reviewer, by `policy`, with `The call was refused before
  it ran; it did not run.` and the verdict `not run: the call was
  refused before it ran`. When the pending entry carries the reason
  the refusing decision gave, the answer and the verdict carry it: the
  answer is `The call was refused before it ran; it did not run: R.`
  and the verdict `not run: the call was refused before it ran: R`,
  `R` the reason trimmed of surrounding whitespace and of one trailing
  full stop. An empty reason, or one of whitespace, reads as none.
- A call that may have run, cut off by an abort or found unanswered in
  a seeded transcript, is not the reviewer's to approve. When its tool
  says a second run is safe, or safe under its first run's key and the
  loop carries that key, it is decided under the policy of the moment,
  with its tool's confinement and the hooks but no hold, since it may
  never have been decided at all. It is decided on the arguments it
  would run again with: those of the dispatch it repeats, which a
  decision may have rewritten, else the model's. When a hook rewrites
  them to other arguments, the verdict is about the rewrite; a
  rewrite whose tool does not say it is safe to run is refused with
  `The call was cut off before it finished and may have run; it was
  not run again.` and the verdict `not run again: a hook rewrote the
  arguments, and replay is X for the rewrite`, since a keyed call
  runs again only with the arguments of the dispatch it repeats.
  Otherwise: allowed, it is approved and runs
  again, with the verdict `run again: replay X; ` and the policy's
  reason; asked by the policy itself, it goes to the reviewer with that
  verdict and the arguments it is about, and asked by another, it is left
  to the person; denied, it
  is refused with `The call was cut off before it finished and may
  have run; it was not run again.`, a space, and the refusal text
  below with the policy's reason and `W` as `policy`, the verdict's
  reason being the policy's own. A hook that fails reads as asking:
  the verdict defers, with no rule and the reason `N hook failed: E`,
  and the call is left to the person. Otherwise it is refused
  with `The call was cut off before it finished and may have run; it
  was not run again.` and the verdict `not reviewed: ` and the pending
  reason. A call already answered is refused the same way.
- A call [a reviewer in the run](#a-reviewer-in-the-run) would not be
  asked about, or left to the person, MUST NOT go to the reviewer. It is
  left to the person.
- Every other call goes to the reviewer.

A call left to the person, by one of these or by the reviewer, gets no
answer and is not counted: the host is told it has none, no held call is
released, and the host completes with a release that adds the person's
answer.

Whose a call is to answer is not on the record. An engine that no longer
keeps a deferred call decides it again, on the arguments the model gave,
under the rules, the hooks and the grant scope of the moment. It goes to
the reviewer when that is the policy's own ask, with the reason the
recorded decision has and the arguments it gave, and is left to the person
otherwise: when it is decided in another way or another's words, a
reviewer's in the run included, and when its decision or its tool is not
known.

A reviewer's other answers become:

| outcome | answer | verdict reason | decider |
| --- | --- | --- | --- |
| approved | approve, with the reviewer's arguments when given, else a hook's rewrite when there was one, and its note | `approved by reviewer`, `: reason` when given | the reviewer's |
| refused | the refusal text below, and its note; for a call that may have run, `The call was cut off before it finished and may have run; it was not run again.`, a space, and the refusal text | `denied by reviewer`, `: reason` when given | the reviewer's |
| timed out | `The reviewer did not answer in time; the call did not run.`; for a call that may have run, `The call was cut off before it finished and may have run; it was not run again. The reviewer did not answer in time.` | `reviewer timed out` | `policy` |
| the review failed | `The reviewer could not evaluate the call; the call did not run.`; for a call that may have run, `The call was cut off before it finished and may have run; it was not run again. The reviewer could not evaluate the call.` | `reviewer failed: E` | `policy` |

The refusal text is `Denied by W: reason. ` or `Denied by W. ` with no
reason, where `W` is `policy` when the reviewer names the policy as
its decider and `reviewer` otherwise, and the reason is trimmed of
surrounding whitespace and then of one trailing full stop, so the stop
is not doubled, followed by `Do not pursue the same outcome
through a workaround, indirect execution or policy circumvention.`
A call that may have run is one the policy asked about running again,
or one held after its dispatch that may run again. Every answer names
its decider; a refusal, a timeout and a failed review also carry the
verdict's reason, so the record's decision says why without the
verdict beside it. Every answer is a verdict: allow for an approval,
block otherwise.

An approval of a call that may have run whose arguments differ, as
values, from those of the dispatch it repeats, is refused
with `The call was cut off before it finished and may have run; it was
not run again.`, by `policy`, with the verdict `not run again: the
reviewer rewrote the arguments, and replay is X for the rewrite`, `X`
being what the tool says of running the rewrite, unless its tool says
the rewrite is safe to run, since the loop runs a keyed call again only
with the arguments of the dispatch it repeats. It is not a refusal of
the reviewer's and does not count toward the bound.

A **denial bound** stops a reviewer that refuses and refuses: after a
number of consecutive refusals, or a number within a window of recent
reviews, every refusal among the answers ends the run, and the host is
told the bound was reached. Every answer that is not an approval
counts, a timeout and a failed review included; a call answered
without the reviewer does not, nor does the refusal of a reviewer's
rewrite above. The reference bound is three
consecutive, or ten within the last fifty. The count is the
conversation's, the grant scope the run's calls were decided under, and
persists across answers until the host resets it, which it does at each new user
message.

Answering completes with a release, so the held calls are answered
from the reviewer's answers.

## Guards

A guard checks content. Its **subject** is one of:

- an **input**: a request's input items as the loop built them, and
  its instructions, which is where most of what enters a window is:
  an AGENTS.md chain read out of a checkout, a skill catalogue, a
  memory block the model wrote;
- a **message**: one assistant message as the stream completes it,
  before the transcript, the record or the front keeps it;
- an **output**: a finished turn's response, its items already in the
  transcript, as the model produced it and not as the output guard's
  rewrites left it; the turn's tool results, in the model's order; and
  whether the turn is **final**. A turn is final when the model called
  no tools, so the response is the run's answer, or when one of its
  results ends the run as its tool answering for the model, under
  agentturn RFC 0001; in the second case the outputs of the results
  that end the run are the run's **answer**, each the output of the
  call it answers. A guard over the answer MUST judge those outputs as
  it judges a final message, and passes a turn that is not final.

A guard answers with an action and a reason, and for an input or a
message MAY rewrite: replacement items for an input, a replacement
message for a message, replacement instructions for an input. Defer
has no meaning for content and is an error. A guard passes a subject
it does not know.

An input guard MAY name items of the input to **quarantine**. A
quarantine is an allow, not a rewrite: the chain MUST quarantine those
items under agentturn RFC 0001 (The request, step 3) before the request
is sent, so this request and every later one of the conversation leave
each out, or carry a function call output as the placeholder that
section names, while the transcript and the record keep them; and the
guards after it see the input without them, as the request will carry
it. Only items the loop built the request from can be quarantined,
named by identity as the guard was handed them, an item a binding
holds by value being one it cannot name: a verdict naming an
item an earlier guard's rewrite made fails the check closed, and so
does one that both quarantines and rewrites, one from a guard checked
beside others, or a quarantine the loop cannot keep. A refused
quarantine is reported as that guard's block, naming the items, with
the reason `quarantine refused: C`, `C` the cause, and fails the run,
since the items would otherwise reach the model. A guard that
quarantines is a guard that rewrites, for a chain that checks guards
at the same time.

A **chain** runs guards in order, each seeing the subject as the one
before left it, and reports every guard's verdict exactly once per
check:

| hook | subject | allow | block | error or defer |
| --- | --- | --- | --- | --- |
| before model call | input | a rewrite replaces the request's input or instructions for this call; a quarantine leaves the items out of this request and every later one | the run stops as a guard stop, before the model is called | the model call is blocked and the run fails |
| output guard | message | a rewrite replaces the message for the guards after and for the transcript | the message is withheld behind a placeholder built from the message as the guards before left it, or, when the chain stops on a block, withheld and the run stops as a guard stop; the guards after are not consulted | fails the run |
| should stop after turn | output | — | the run stops after the turn as a guard stop, and the guards after are not consulted | fails the run |

A chain MAY check an input only on the first turn of a run, as
agentturn RFC 0001 numbers turns, and not in a run a handoff started,
one whose trigger is of kind `handoff`: what the run was started with
is then checked once, and the turns after it are not checked, nor
reported.

A chain MAY check guards that do not rewrite at the same time. The
outcome and the verdicts it reports MUST then be those of checking them
in order: each verdict is reported in chain order, the first block in
chain order stands, and the guards after it are not reported. A guard
still running when an earlier one blocks, or fails, is cancelled. A
guard that rewrites, or that does not say it never does, is checked in
sequence, over the subject the guards before it left, and the guards
after it see what it left. A guard checked beside others that rewrites
anyway fails the check, since the guards beside it judged the subject
it changed.

A guard's error that is a guard stop, one that wraps agentturn's guard
error, is not a failure on any hook: the run stops as a guard stop,
and the chain reports it as that guard's block, its reason the
reason the error carries, else the error's text, before it returns
the error.

A guard stop is agentturn RFC 0001's: the run ends stopped with cause
`guard`, and the error names the guard, the subject, `input`,
`message` or `output`, and the reason. On the output guard the loop
withholds the message, and neither it nor the reason reaches the
caller; the fronts report a content filter. The default placeholder
is an assistant message reading `Withheld by G: reason`, with the
identity, status and phase of the original, so a front's item end
matches its item start. Withholding behind a placeholder does not end
the run, and the caller reads the reason; a host that must not show
it stops the run instead.

Nothing in a guard chain calls a model. A guard backed by one is the
host's, through a binding's package: the reference asks for one JSON
object, `{"allow": true or false, "reason": "..."}`, reads the first
such object in the answer, and treats a model failure or an answer it
cannot read as an error, so the chain fails closed. Over an output it
passes a turn that is not final without asking the model, unless the
host says to judge every turn.

The reference guards, informative:

| guard | subjects | verdict |
| --- | --- | --- |
| `limit` | all | block when the byte length of the items' JSON encoding, plus the byte length of an input's instructions, is over a bound: `K is N bytes, over the M byte limit`, `K` being `input`, `message` or `output` |
| `deny` | all | block on the first pattern matching an input's instructions, or any text of the items: `matched denied pattern "P"` |
| `secrets` | all | block on the first secret shape found: `secret detected: NAME` |
| `redact` | input, message | rewrite every secret to `[REDACTED NAME]`: `redacted N secret: NAME` for one and `redacted N secrets: NAMES` for more, the distinct names in the order found joined by `, `; on an output, block as `secrets` does over the items that are not messages, since the messages were its to rewrite on the output guard and the output holds them as the model said them |

The items of an output are its response's output items followed by
its answer, when a terminating result gave one; the results that do
not end the run are the next input's, and an input guard reads them
there. The text of an item is a message's text parts, a function
call's arguments, a function call output's text or text parts, a tool
result's output among them, and a reasoning item's summary and
content.

## The verdict

A verdict is what was decided and why:

| member | meaning |
| --- | --- |
| run, turn | the run and the turn it was decided in, an input guard's the turn whose model call it checked, as agentturn RFC 0001 numbers turns; empty for a grant |
| call ID, tool | the call decided; a grant names the rule's tool; empty for content |
| guard | the guard that decided content; empty otherwise |
| action | allow, block or defer |
| rule | the rule that fired, the rule a confined call passed over, or the rule granted; none for the default, a hook's stricter action, an answering hook's allow, a guard or a reviewer |
| hooked | set when an ordinary hook blocked the call or asked about it, in the policy's place or beside its ask, or an answering hook allowed it; not on the record |
| reason | the stable text; for a block of a call, what the model reads |
| by | the decider: `policy`, `agent` or `human`; empty for a guard's, whose decider is the guard |
| judged by | where a reviewer's judgement of the call can be read, as the reviewer gave it; empty otherwise |
| at bound | set on a call the denial bound kept a reviewer from settling in the run |
| held | set on a hold, and on the release or refusal that answers it |
| subject | the text of the subject whose verdict the fold kept, or of the part a hook decided on; empty for a call no splitter split and no hook named a part of |
| confined | what confines the call, whatever the action; empty when unconfined or unnamed |
| quarantined | the items an input guard quarantined, on its allow, or named in a refused quarantine, on its block; empty otherwise |
| grant | for a grant, a grant set's activation, grant or refusal, a revocation, or a replacement of the policy, its kind as [Grant sets](#grant-sets) gives it: `grant`, `grant_over`, `activate`, `grant_set`, `revoke`, `revoke_scope` or `replace`; empty otherwise |
| source | for a grant or a revocation, the name of the source it was made under or removed; empty for `revoke_scope`, for a source with no name, and for any other verdict, whose rule names its source |
| scope | the grant scope a grant set was activated or refused under, or a revocation removed under; empty for the unscoped scope, for a grant and a grant over, and for any other verdict |
| set, refused | on an activation, the set as kept and the rules refused with their reasons; empty otherwise |
| over | on a grant over, the ask rule it answered, on the rule of its expansion that names the ask rule's tool; empty otherwise |
| policy | on a replacement, the policy put in force, expanded through the aliases; empty otherwise |

Every verdict reaches every observer the host registered, exactly
once, in the order they were registered, and outside any lock the
engine holds.

### The record

The loop's recorder writes the decision the hook returned as the
call's `decision` entry, under agentsession RFC 0001: block as
`reject` with the reason, defer as `hold`, with `by: policy`. The
answers a release or a reviewer builds name their decider, so the
`proceed`, `reject` or `answer` that follows says who answered.

What the decision entry cannot carry, the rule and its source, the
source's hash and the rule's note, a guard's verdict, a grant, what
confined a call, is written by the host beside it as a `custom` entry
with `ns` set to `agentpolicy:verdict` and `data` a JSON object:

| member | value |
| --- | --- |
| `run_id`, `turn`, `call_id`, `tool`, `guard` | as the verdict names them |
| `action` | `"allow"`, `"block"` or `"defer"`; always present |
| `rule` | the rule's string form |
| `source` | the rule's source's name; on a revocation, which has no rule, the name it removed |
| `source_hash` | the rule's source's hash, the digest of the settings file or the skill frontmatter the rule was read from, so a reader says which version of the source a decision or a grant was built from and not only its name |
| `note` | the rule's note, whatever its source |
| `reason`, `by`, `held`, `subject`, `confined` | as the verdict names them |
| `judged_by`, `at_bound` | as the verdict names them |
| `quarantined` | an array naming each quarantined item by reference, `{"type", "id"?, "call_id"?}`, from its Open Responses form; never its content, so its text is redacted with the entry that holds it and is not copied into this one |
| `grant` | the kind of a grant, a revocation or a replacement: `"grant"`, `"grant_over"`, `"approve_once"`, `"activate"`, `"grant_set"`, `"revoke"`, `"revoke_scope"` or `"replace"` |
| `scope` | the grant scope's key a grant set or a revocation was made under |
| `over` | on a grant over, `{"rule", "source"?}`: the ask rule it answered, in string form, and its source's name |
| `set` | on an activation, `{"rank"?, "trusted"?, "allow"?, "deny"?, "ask"?, "notes"?}`: the source's rank and trust, each list as rule strings in order, and `notes` mapping a list's name, `"allow"`, `"deny"` or `"ask"`, to an object mapping a rule's string form to its note, so one rule in two lists keeps both; the source's name and hash are the record's `source` and `source_hash`; `{}` for a set that keeps nothing |
| `refused` | on an activation, an array of `{"rule", "reason"}`, in order |
| `policy` | on a replacement, `{"default", "default_note"?, "sources"?, "allow"?, "deny"?, "ask"?, "notes"?}`: the default, `"allow"`, `"deny"` or `"ask"`, and its note; `sources`, an array of `{"name", "hash"?}`, one per source the policy names, in order; and the lists and notes, as `set` holds them, of the rules no hashed source accounts for, all of them when a source has no hash ([Grants](#grants), Replace) |

Every member but `action` is omitted when the verdict leaves it empty,
zero or false. A reader MUST ignore members it does not know.

A record of a grant, a grant over, a grant set's activation or
refusal, or a revocation MUST carry `grant`, its kind as [Grant
sets](#grant-sets) gives it. It MUST carry `source`, the name of the
source the grant or the set was made under or the revocation removed,
on every kind but `revoke_scope`, unless that source has no name, so
an absent `source` on a grant is the host's own. When it was made
under a grant scope it MUST carry `scope`, the scope's key; a grant
and a grant over carry none. An activation MUST carry `set`, and
`refused` when it refused a rule; a grant over MUST carry `over` on
the rule that answered the ask. A replacement MUST carry `grant` and
`policy`. A reader MUST take the kind, the source, the scope, the set,
the ask rule answered and the policy put in force from these members
and MUST NOT parse `reason` for them.
A record written under draft 0.3 or before carries none of them, and
a reader that must read one MAY fall back on the reason texts
[Grant sets](#grant-sets) fixes; it then has no scope but the session
the record sits in. Since each is omitted when empty, every other
record is byte-identical to its draft 0.3 form.

## Presets

Three presets approximate Codex CLI's approval modes, over a host's
split of its tools into those that read, those that edit and those
that execute. They are worked examples of the grammar, informative:

| preset | allow | ask | default |
| --- | --- | --- | --- |
| suggest | read | edit, execute | ask |
| auto-edit | read, edit | execute | ask |
| full-auto | read, edit, execute | — | ask |

Every rule is bare. A confined call is therefore not asked about by
the ask rules, as the reference does not ask about a sandboxed
command; confinement is one bit, so under a sandbox that permits
writes, suggest allows every confined command auto-edit does. The
reference also confines each mode to a sandbox, which is the host's to
arrange. The default is the host's to replace, in one documented
place, which is how #16 was answered: a host whose tools are
discovered at run time, from an MCP server or a plugin, trades the
guard over a tool the split never named for a run that does not park
on it, or keeps the guard by naming the discovered tools in the split
and replacing the policy as its tool list changes.

## Bindings

### Go

The root module of this repository is the reference binding.

| Contract | Go |
| --- | --- |
| rule | `Rule{Tool, Spec, Source, Note}`; `String`, `Bare`, `Glob`, `ServerGlob`, `MatchesTool`, `AllowsTool` (the allow list's reading), `CarveOut` |
| grammar | `ParseRules(s)`; every error begins `agentpolicy: rule "<token>": ` and ends with the kind's text, `unbalanced parentheses`, `missing tool name`, `empty specifier`, `empty carve-out`, `text after the specifier` |
| source | `Source{Name, Path, Hash, Trusted, Rank}` |
| policy | `Policy{Allow, Deny, Ask, Default, Sources, Withheld}`; `Allow()`, `Deny()`, `Ask()`; the zero `Default` is unset; the default's note `Default.WithNote(n)`, `Default.Note()`; `Policy.WithDefault(d)` |
| merge | `RuleSet{Source, Allow, Deny, Ask}`, `Merge(sets…)` |
| matcher | `Matcher func(spec, args) bool`; `PrefixMatcher(field)`, `GlobMatcher(field)` |
| splitter, subject | `Subjects func(ctx, args) ([]Subject, error)`, `Subject{Args, Tool, Text, Constrain}`; `ToolMatcher{Match, Subjects}` per tool |
| constraint sources | `WithConstraints(fns…)`, each `func(ctx, agentturn.ToolCallInfo) ([]Subject, error)` |
| claims | read by default through `agenttool.FactsOf` on the call's tool; `WithoutFacts()` turns reading off, `WithFacts()` back on |
| aliases | `WithAliases(map[string][]string)` |
| build | `Build(policy, matchers, opts…)`; `ErrNoDefault`, `ErrNoMatcher`, `ErrToolGlob`, `ErrDefaultNote` for the kinds, and a plain error for `invalid_rule` |
| engine | `Engine`; `Policy`, `PolicyOf(source)`, `Sources`, `Withheld`, `SetPolicy(ctx, policy, reason)` |
| decision | `Engine.Decide`, `Engine.BeforeToolCall()` for `agentturn.Config.BeforeToolCall`; `Engine.Would(ctx, info)`, the verdict Decide would give before the hold, with no deferral remembered and no verdict reported |
| confinement | `agenttool.ConfinedBy` by default; `WithConfinement(fn)`, `nil` to turn it off |
| sibling tools | `WithTools(lookup)`, `WithToolsFor(lookup)` for one given the decision's context |
| model-backed output | `classify.WithEveryTurn()` to judge a turn that is not final |
| hooks | `WithHooks(fns…)`; answering hooks `WithAnsweringHooks(fns…)`; a hook's subject is `agentturn.ToolDecision.Subject` |
| offering tools | `Engine.Removes(tool)`, `Engine.Filter(tools)`, `Engine.ToolProvider(base)` for `agentturn.Config.ToolProvider` |
| grants | `Engine.Grant`, `Engine.GrantOver`; `Engine.GrantSet` → granted and `[]Refusal{Rule, Reason}`, `Engine.Revoke`, `Engine.Grants`; the scope: `ContextWithGrantScope(ctx, scope)`, `GrantScopeFromContext(ctx)`, `ContextWithInheritedScope(ctx, scope)`, `Engine.GrantsFor(ctx)`, `Engine.RevokeScope(ctx)`; the kind: `GrantKind`, `KindGrant`, `KindGrantOver`, `KindApproveOnce`, `KindActivate`, `KindGrantSet`, `KindRevoke`, `KindRevokeScope`, `KindReplace` |
| deferred calls | `Engine.Deferred`, `Engine.Runs`, `Engine.Forget` |
| release | `Engine.Release(ctx, end, answers…)`; `ErrUnanswered`; `Engine.Resumed(ctx, end, answers, next)` with the end the resume returned; `Engine.Reopen(ctx, end)`, the end's pending calls under the rules in force; `Engine.ForgetAnswers(runID)` |
| asking in the run | `WithAskInRun()`, through the elicitor on the hook's context (`agentturn.Ask`); the decider is `agenttool.Answer.By` |
| approving one call | `Engine.ApproveOnce(ctx, call)` |
| reviewer in the run | `WithReviewer(r, attended)` |
| reviewer | `Reviewer`, `ReviewerFunc`, `Review{Outcome, Reason, Args, Note, By, JudgedBy}`, `Outcome` (`Refused`, `Approved`, `TimedOut`, `LeftToPerson`); `Engine.Answers(ctx, r, end)`, whose refusals carry the verdict's reason as `agentturn.Answer.Reason`; a call that may have run is `agentturn.PendingCall.MayHaveRun` |
| cut-off calls | `WithNeverStarted(fn)`; the tool from the pending call or `WithTools`; the output a call has where it ran from `agentturn.PendingCall.Ran` and `RanWhere`; `agentturn.PendingUndispatched` is approved for the resume, `agentturn.PendingRejected` answered as refused, in `PendingCall.Refused`'s words when it has them |
| nested calls | `agentturn.ToolCallInfo.Parent` non-empty: decided and reported, no deferral remembered |
| denial bound | `DenialBound{Consecutive, Total, Window}`, `DefaultDenialBound`, `WithDenialBound`, `ErrDenialBound`, `Engine.ResetReviews(ctx)` |
| decider | `ByPolicy`, `ByAgent`, `ByHuman` |
| verdict | `Verdict{RunID, Turn, CallID, Tool, Guard, Action, Rule, Hooked, AllowedBy, Reason, By, JudgedBy, AtBound, Held, Subject, Confined, Quarantined, Grant, Source, Scope, Set, Refused, Over, Policy}`; `WithObserver(fn)`, which adds an observer |
| record | `VerdictNS = "agentpolicy:verdict"`; `Verdict.Record()` → namespace and bytes |
| presets | `Tools{Read, Edit, Execute}`; `Suggest`, `AutoEdit`, `FullAuto` |
| guard | `guard.Guard{Name, Check}`, `guard.New`; `guard.Input{Items, Instructions}`, `guard.Message`, `guard.Output{Response, Results, Final}` and `Output.Answer()`; `guard.Verdict{Action, Reason, Items, Instructions, Quarantine}`, the quarantine kept with `agentturn.Quarantine` |
| chain | `guard.Chain{Guards, Observer, Placeholder, Stop, Scope, Parallel}`; `BeforeModelCall`, `OutputGuard`, `ShouldStopAfterTurn`; `guard.Withheld`; the scope `guard.EveryCall`, `guard.FirstTurn`, read from `agentturn.TurnFromContext` and `agentturn.TriggerFromContext`; a guard that says whether it rewrites, `guard.Rewriting`, `guard.ReadOnly(g)` |
| guard stop | `guard.BlockedError{Guard, Subject, Reason}`, which wraps `agentturn.ErrGuard` |
| reference guards | `guard.Limit`, `guard.Deny`, `guard.Secrets`, `guard.Redact`, `guard.Pattern`, `guard.DefaultSecrets` |
| model-backed | `classify.New` for a guard, `classify.NewReviewer` for a reviewer |

Every error the root package makes begins with `agentpolicy:`, and
the guard and classify packages' with `agentpolicy/guard:` and
`agentpolicy/classify:`. Two are passed through as given: a hook's
error from `Decide`, and the context's error from `Answers`, `Release`
and `Reopen`. The texts
the model reads, a reason and an answer's output, are not prefixed.

### agentskill

agentskill parses a skill's `allowed-tools` with the grammar, into
`ToolRule{Tool, Spec}`, which maps onto `Rule` field for field with no
import either way. A host activates a skill's rules as a grant set
under the skill's source, and revokes it at the turn boundary.

### agentturn

| hook | value |
| --- | --- |
| `BeforeToolCall` | `Engine.BeforeToolCall()` |
| `ToolProvider` | `Engine.ToolProvider(base)` |
| `BeforeModelCall` | `guard.Chain.BeforeModelCall()` |
| `OutputGuard` | `guard.Chain.OutputGuard()` |
| `ShouldStopAfterTurn` | `guard.Chain.ShouldStopAfterTurn()` |
| `Resume` | the answers of `Engine.Release` or `Engine.Answers` |

## Conformance

**A conforming parser** produces, for every case of
`testdata/policy/grammar.json`, the rules the case lists, or refuses
the input with the error kind and token the case names. agentskill's
parser is one.

**A conforming matcher** named prefix or glob answers every case of
`testdata/policy/matchers.json` for its name as the case says.

**A conforming engine** refuses a policy with no default, a rule that
could never fire and a tool-name glob it will not honour; decides
every subject by the precedence as an algorithm, whatever the order of
the lists; holds a constraint to its tool's deny and ask rules alone
and decides a call of constraints alone with the call itself; splits a
call by its tool's claim when the host registered no splitter, holds a
hint to a constraint, and reads one claim per call per batch; adds a
constraint source's subjects as constraints; folds a
call's subjects to the most restrictive; blocks a
call whose splitter, claim or constraint source fails; reads confinement from the called tool and
reads an unanswered tool as unconfined; folds the host's hooks as
[Hooks](#hooks) says, a stricter hook's subject and an equal deferring
hook's reason included, and lets an answering hook lift only the
policy's own ask, never a constraint's or an outranking source's; holds every call it allows
when another of its batch asks, and never runs one beside an ask;
gives the reason texts this document states; reports every verdict to
every observer exactly once; names the kind, source and scope of every
grant and revocation, records each activation's set and each grant
over's ask rule, records each replacement of the policy before the
calls decided under it, and reports rule changes in the order they
took effect; remembers a deferred call under its own
run; answers a held call only from the answers to the asked ones; and
for every case of `testdata/policy/decisions.json` builds, grants,
decides and offers as the case says.

**A conforming guard chain** runs its guards in order over the subject
the one before left, or, checking guards that do not rewrite at the
same time, gives the outcome and reports the verdicts that order gives;
checks an input only on a run's first turn when it is so scoped;
judges a terminating tool's answer as a final message; quarantines
the items an input guard names, only those the loop built the request
from, before the request is sent, with the guards after seeing the
input without them, and refuses any other quarantine closed; never defers
content; stops the run as a guard
stop on a blocked input or output and withholds a blocked message; and
reports every guard's verdict exactly once.

**A conforming recorder** writes a verdict under
`agentpolicy:verdict` in the shape [the record](#the-record) gives.

### The fixture corpus

`testdata/policy/` holds three JSON files. Each is an object with a
`cases` array; a member a case does not use is absent, and a harness
SHOULD refuse a member it does not know, so a fixture that names
something nothing checks fails loudly.

**`grammar.json`.** A case has `name`, `input`, and either `rules`, an
array of `{"tool", "spec"?}` in order, or `error`, `{"kind",
"token"}`.

**`matchers.json`.** A case has `matcher`, `"prefix"` or `"glob"`,
reading the member `command`; `spec`; either `args`, a JSON value, or
`raw`, arguments that are not JSON, the empty string included; and
`match`.

**`decisions.json`.** The top-level `matchers` is the default matcher
table, which a case's own `matchers` replaces. A matcher table maps a
tool name to `{"match", "field", "split"?}`, `match` naming a
reference matcher or absent for none, and `split` saying the tool has
a splitter. A case has:

- `name`;
- `aliases`, an alias table;
- `policy`: `sources`, merged as [Merge](#merge) says, each `{"name",
  "rank", "trusted", "hash"?, "allow"?, "deny"?, "ask"?, "notes"?}`, with lists
  written in the grammar and `notes` mapping a rule's string form to
  its note; then `allow`, `deny` and `ask`, the host's own rules,
  appended after the merged lists; `default`, `"allow"`, `"deny"`,
  `"ask"` or absent for unset; and `default_note`, the default's note,
  absent for none;
- `build_error`, the kind building MUST refuse with, in which case
  nothing else is checked;
- `grants`, activated in order as grant sets after building: `source`,
  `{"name", "rank", "trusted"}`; `allow`, `deny` and `ask` beside it,
  in the grammar, with no notes; `granted`, the rules kept as allow
  rules in string form; and `refused`, `{"rule", "reason"}` in order;
- `calls`, each decided as a batch of its own, the first in turn 1 and
  each after in the next; and `batch`, decided in order as one batch,
  in the turn after the last of `calls`. Call IDs are `call_1`,
  `call_2`, … in batch order, and every call is in run `run_1`;
- `offer`, `{"tools", "want"}`: the tools, in order, that remain when
  the removed ones are taken out;
- `steps`, grants, revocations and replacements made in order after
  everything above, each with exactly one of `grant`, a rule in the
  grammar given to a grant; `grant_over`, a rule given to a grant over
  the verdict of the call of `calls` that `over` numbers from 1;
  `revoke`, a source name to revoke; `revoke_scope`, `true`; or
  `replace`, a policy in the shape of a case's `policy` that replaces
  the policy in force, with `reason`, the host's reason, none when
  absent, and `build_error`, the kind the replacement MUST be refused
  with; and `calls`, decided after the step as `calls` are, each a
  batch of its own, in the turns after those before. Beside it: `source`,
  `{"name", "rank", "trusted"}`, the source a grant's rule is stamped
  with; `scope`, the grant scope of the context it is made under,
  unscoped when absent; `removed`, how many rules a revocation
  removed, `revoke` given `""` removing the set of a source with no
  name; `refused`, a grant over's refusal reason; and `records`,
  the records the step reports, none when absent.

A grant set of `grants` MAY also have `scope`, the grant scope it is
activated under, and `records`, the records its activation reports,
which are not checked when absent. A record is compared as a JSON
value, in order, with the object [the record](#the-record) gives for
the verdict, every member present.

A call has `tool` and `args`. The splitter and the confinement are the
host's, so the corpus writes out what they answer for the call:
`subjects`, an array of `{"args", "text"?, "tool"?, "constrain"?}`
the splitter returns, one subject of the call's own arguments when absent;
`subjects_error`, the splitter's error text; `confined`, present
when the tool says the call runs confined, with what confines it, `""`
for nothing named; and `facts`, present when the tool claims facts for
the call: `calls`, an array of `{"tool"?, "args", "text"?, "implied"?}`, absent for
the call itself; `rewrite`; `hint`; and `error`, the claim's error
text. A tool claims when any call of it in the case has `facts`, and
its calls without the member claim the call itself. A call MAY also
have `constraints`, an array of `{"args", "text"?, "tool"?,
"constrain"?}`, what the host's constraint source returns for it, none
when absent, each a constraint whatever its `constrain` says; or
`constraints_error`, the source's error text. The calls of one case
have distinct arguments per
tool, so a harness can find a call's answers from what the splitter
and the tool are handed. The tool a harness offers the engine for a
sibling is the one it offers for the call.

`want` is the verdict: `action`, `"allow"`, `"block"` or `"defer"`;
`held`; `rule` in string form and `source`, its source's name; the
exact `reason`; `subject`; `confined`; and `args`, the arguments the
decision says the call runs with, absent for the model's. An absent
member is empty.
The decision the loop receives carries the same action and reason and
the decider `policy`, and deciding the same call again gives the same
decision.

The reference binding's tests run all three files, and its own tables
for the grammar, the reference matchers and the precedence are those
files, so the corpus, this document and the binding are held to one
another.

## Versioning

This document is versioned with the Go module. A draft number changes
when a rule is added or changed, a reason text included, since the
model reads it; a rule's removal, or a change that makes a conforming
engine non-conforming, is a breaking change to the module and is
listed in the changelog as one.

## Changes since 0.7

- A claimed call marked *implied* is a constraint alone
  ([Claims](#claims)). The corpus gains `implied` on a claim's call.

## Changes since 0.6

- A release MUST decide a waiting call again when the rules it waited
  under are no longer in force or the engine does not remember it, and may
  only be stricter ([Release](#release)). Draft 0.6 released it by its old
  decision, so a held call ran though a rule now denied it or asked about
  it, and so did an approved call a rule now denied. This is a
  breaking change.
- A call MUST be decided again when the rules changed while its decision
  waited on a person, a reviewer or a hook ([Deciding a
  call](#deciding-a-call)). This is a breaking change.
- A host MAY reopen a run's end, to show its questions under the rules in
  force ([Release](#release)).

## Changes since 0.5

- A reviewer MAY be asked in the run, and MAY leave a call to the person
  ([A reviewer in the run](#a-reviewer-in-the-run), [Answers without a
  human](#answers-without-a-human)). Draft 0.5 asked one only about a
  run that had ended, where a refusal could not go back to an agent
  still at work, and a reviewer had no way to say a call was not its to
  settle.
- A reviewer MUST NOT be asked, at the run's end either, about a call that
  is the person's to answer: one an outranking source's ask rule, a hook
  or a constraint asks about, or one of which that is not known ([Answers
  without a human](#answers-without-a-human)). Draft 0.5 gave it every
  call that waited. This is a breaking change.
- A hook's defer that adds nothing to the policy's reason is given one,
  `approval required by a hook of the host` ([Hooks](#hooks)). Draft 0.5
  left the policy's reason, or none.
- A verdict says that a hook made the action or a part of it, `hooked`
  ([The verdict](#the-verdict)).
- A person MAY approve one exact call for one use ([Approving one
  call](#approving-one-call)).
- The denial bound is counted for each conversation. Draft 0.5 counted
  it for the engine, so one agent's refusals ended another's run.
- A context MAY inherit the grant sets of other scopes ([Grant
  sets](#grant-sets)), so one engine decides the calls of an agent and
  of those it makes. A host had to decide a made agent's calls on a
  preview under each scope in turn.
- An answering hook is kept from an ask an outranking source's rule
  makes even when another rule asks first ([Hooks](#hooks)).
- A verdict and its record carry where a reviewer's judgement can be
  read, `judged_by`, and that the denial bound was reached, `at_bound`.

## Changes since 0.4

- A default MAY carry the host's note, and the reason of a default
  deny or a default ask ends with `: N` for the note `N` (#93). An
  allow default's note is refused at build, `default_note`. A deny
  rule's note is cited by its own reason as before. Draft 0.4 gave the
  default no note, so a host could tell the model nothing about a
  refusal by default; a fixed clause such as "do not work around it"
  was considered and not taken, since a host that denies by default to
  steer the model to a tool it allows means the opposite. The corpus
  gains `default_note` on a case's policy ([Building a
  policy](#building-a-policy), [Deciding a
  subject](#deciding-a-subject)).
- A replacement of the policy is recorded (#94): a verdict of the kind
  `replace`, before any call decided under it, whose action is the new
  default's, whose reason is `replaced the policy` or `replaced the
  policy: H` for the host's reason `H`, and whose record carries
  `policy`, the default, its note and the sources by name and hash,
  and the rules no hashed source accounts for: every rule when a
  source has no hash, otherwise the host's own and any other of no
  named source. A refused replacement records nothing. A replacement
  ends the grants and grants over that joined the policy, and leaves
  the grant sets. Draft 0.4 did not record a replacement, so the
  decisions after one read as made under the rules before it. The
  host's words are only the reason's tail, since the rest of a reason
  is stable text. The corpus gains `replace`, `reason`, `build_error`
  and `calls`, decided after the step, on a step, and `hash` on a
  source ([Grants](#grants), [The verdict](#the-verdict), [The
  record](#the-record)).
- The call that changes the rules returns once its verdicts are
  reported, and a decision's verdict is reported after those of every
  change made before it read the rules, unless the call is an
  observer's, made while it handles a change's verdict ([Grant
  sets](#grant-sets)). Draft 0.4 let a binding report a change after
  its call returned, so the next decision could be recorded before
  the change it was made under.

## Changes since 0.3

- The verdict of a grant, a grant over, a grant set's activation,
  grant or refusal, and a revocation carries its kind, `grant`,
  `grant_over`, `activate`, `grant_set`, `revoke` or `revoke_scope`, its source's name, on every
  kind but `revoke_scope`, and the grant scope it was made under, and
  its record carries them as the members `grant`, `source` and `scope`
  (agentkit#80). A reader MUST take them from the members and MUST NOT
  parse the reason, falling back on the reason texts only for a record
  written before this draft ([Grant sets](#grant-sets), [The
  record](#the-record)). Draft 0.3 put a revocation's source and scope
  only in its reason, recorded no grant's scope, and gave a person's
  grant and a skill's the same members, so a reader that rebuilt the
  grants of a session parsed three reason prefixes and took the scope
  from the session the record sat in. Each member is omitted when
  empty, so every record without one is byte-identical.
- Each grant set activation is a verdict of its own, `activated the
  rules granted by N`, whose record carries the set as kept, its deny
  and ask rules included, and the rules refused, and which replaces
  the set of its source under its scope, so a reader rebuilds the sets
  from the record alone; one that keeps nothing is recorded too. Draft
  0.3 reported only the rules granted and refused, so a set of deny
  rules left no record, and a set activated again with fewer rules read
  as the union.
- A grant over's record names the ask rule it answered, `over`, on the
  rule of its expansion that names that rule's tool. Draft 0.3 put the
  ask rule only in the reason, and tagged every rule of an expansion
  alike.
- Revoking the name of a source that has none reads `revoked the rules
  granted by the product`, as the grant read; draft 0.3 left the name
  out.
- The verdicts of rule changes are reported in the order the changes
  took effect, possibly on another thread and after the call returns,
  with the caller's context detached from its cancellation; an
  observer's failure does not keep the rest from the observers. Draft 0.3 did not say, and the reference reported each
  after releasing its lock, so a revocation made at once with an
  activation could be recorded before it.
- The corpus gains `steps` on a decision case, and `scope` and
  `records` on a grant set ([The fixture corpus](#the-fixture-corpus)).

## Changes since 0.2

- An answer given in the run is decided by the decider it names,
  `human` when it names none, and an answer naming a decider
  agentsession RFC 0001 does not know is no answer, following agenttool
  RFC 0001 draft 0.9 and agentturn RFC 0001 draft 0.4 ([Asking in the
  run](#asking-in-the-run)). Draft 0.2 named `human` for every answer.
- A server glob, `mcp__S__*`, is honoured in the allow list (#85).
  Draft 0.2 refused every tool-name glob there and said the reference
  agent did too, which was wrong: Claude Code allows `mcp__<server>` and
  `mcp__<server>__*`. Every other glob in an allow list is still
  `tool_glob`. A server name neither begins nor ends with `_`, and a
  server glob in the allow list does not match a name whose rest after
  `mcp__S__` begins with `_`; in the deny and ask lists it does. A grant set's server glob is refused only by a bare deny,
  or an outranking bare ask rule, that names every tool it names
  ([Grant sets](#grant-sets)).
- A hook is called at most once per call of a batch: a sibling's
  reading is the call's decision when the loop hands the same call with
  the same tool ([Hooks](#hooks), #87). Draft 0.2 let the engine call a
  hook twice for every call of a batch the policy allows but the first.
- The hook fold keeps a hook's part (#80): a hook that makes the action
  stricter brings its subject, where draft 0.2 left the verdict with
  none, and a hook that defers a call the verdict already defers adds
  its reason after `; `, and its subject when the verdict has none,
  where draft 0.2 dropped both. This is stated as differing from
  agentturn's chain fold.
- Answering hooks (#86): a host MAY register hooks whose allow answers
  the policy's own ask, never a deny, an ordinary hook's ask, a
  constraint's ask, an outranking source's ask rule, or a hold.
- Constraint sources (#89): a host MAY supply functions from a call to
  subjects, added to every call's as constraints after its split, so a
  data-flow rule holds for a tool with no splitter
  ([Constraint sources](#constraint-sources)). Draft 0.2 took subjects
  only from the called tool's splitter.
- Claims (#81): a call whose tool claims facts, with no splitter, is
  split by the claim; a claimed call naming another tool is decided as
  an unknown tool and held to that tool's deny and ask as a constraint; hints are constraints after the call itself; a
  claim's rewrite is decided again and is what the call runs with; one
  claim per call per batch, read by the hold and the decision alike
  ([Claims](#claims)). A binding MAY turn reading off. The corpus gains
  `facts` and `constraints` on a call and `args` in `want`. Draft 0.2 did not read
  claims.
- A turn a terminating tool result ends is final, and the outputs of
  the results that end the run are its answer, which a guard over the
  answer judges as a final message (#78). The output subject carries
  the turn's tool results. Draft 0.2 called final only a turn with no
  calls, so a terminating tool's answer reached the caller unjudged.
- An input guard's verdict names its turn, where draft 0.2 left it
  empty: agentturn RFC 0001 draft 0.4 carries the turn to every hook.
- A chain MAY check an input only on a run's first turn, and MAY check
  guards that do not rewrite at the same time, giving the outcome and
  the verdicts of checking in order (#88). Conformance says so.
- An input guard MAY quarantine items of the input (#90): an allow,
  not a rewrite, kept under agentturn RFC 0001's quarantine before the
  request is sent, with the guards after it seeing the input without
  them; only items the loop built the request from, and a refused
  quarantine is the guard's block; the verdict gains `quarantined`, and
  its record names the items by reference.

## Prior art

- **Claude Code**'s permission rules are the grammar's source: `Bash`,
  `Bash(git status:*)`, allow, deny and ask lists with deny first,
  `mcp__<server>` and `mcp__<server>__*` in an allow list for every tool
  of one MCP server, which is the server glob, and no other glob over
  tool names in an allow list,
  settings files from an organisation, a project and a user that merge
  rather than override, a trust prompt before a project's rules apply,
  and a skill's `allowed-tools` as rules active while the skill runs.
  The glob matcher is its documented Bash pattern table. Its
  documentation leaves case sensitivity and carve-out scope unstated;
  this document states both.
- **Codex CLI**'s approval modes, suggest, auto-edit and full-auto,
  are the presets, and its auto-review, a model that answers an
  approval with a bounded number of refusals, is the reviewer and the
  denial bound. Codex pairs each mode with a sandbox policy; this
  document reads a tool's confinement instead of owning one.
- **Cedar** and **OPA** are general policy languages. Cedar's rule that
  a `forbid` overrides any `permit` is the same shape as deny before
  allow; neither has an ask, a batch, or a notion of a grant that lasts
  as long as its source.
- **agentturn RFC 0001** defines the decision seam, the batch decided
  before any call runs, the pending call and the resume, the guard
  stop, and the chain fold the hooks follow.
- **agenttool RFC 0001** defines a tool's confined property and its
  replay property, which the engine reads.
- **agentsession RFC 0001** defines the `decision` entry and its
  deciders, and the `custom` entry a verdict is written as.

## Open questions

- Answered in v0.0.11, in the answers without a human: a reviewer's
  refusal, timeout or failure on a call that may have run says so
  (#51); a never-started call is approved for the loop to decide
  (#52); a rejected call is answered as refused without the reviewer
  (#53); a reviewer's rewrite of a keyed call that may have run is
  refused unless its tool says the rewrite is safe (#62); and a call
  the record shows completed elsewhere is answered with its output
  (#63).
- Answered in v0.0.11, from what agentturn v0.0.16's pending call
  carries (#53, #63): the output of a call that completed off the path,
  `PendingCall.Ran` with `RanWhere`, is read from the loop's word alone,
  and the reason of the reject a rejected call is owed,
  `PendingCall.Refused`, is the answer's. The binding first offered
  `WithRan`, a host's lookup in the record for the output, for the
  release that did not carry it; it was removed before it shipped, since
  a second source for the same word would need a rule for when the two
  disagree, and the session's `Pending`, which fills both, is the one
  reader of the record. `WithNeverStarted` stays: no field of the
  pending call says a call never started under a reason the loop lists
  otherwise.
- Answered in v0.0.11: a nested call's deferral is not remembered
  (agentturn#208), since the loop settles it inline.
- Answered in v0.0.11: `redact` reads only the items that are not
  messages over a finished turn, since the messages were its to
  rewrite on the output guard (#17); the output subject says whether
  the turn is final, and the chain's doc says the two output hooks see
  the same words (#20); the placeholder is built from the message as
  the guards before the blocking one left it (#22).
- **The reason in the placeholder** (#49). The default placeholder
  puts the guard's reason, a deny pattern, in the answer a caller
  receives, which is the rule a caller could phrase around. A chain
  that stops on a block keeps it from the caller; one that goes on
  still shows it.
- **Quoting a subject.** The fold's reason quotes a subject as the
  reference's `strconv.Quote` does, which escapes a control character
  as `\x01` and a non-printable one as `\u00a0`. That is neither JSON
  nor anything a second language has built in. Quoting as a JSON
  string without HTML escaping, which agrees for every printable text,
  is the likely rule for a later draft.
- **Grants in the corpus.** The corpus covers grant sets and, since
  draft 0.4, a case's `steps`: grants, grants over a call's verdict and
  revocations made after its calls, with the records they report, and
  since draft 0.5 replacements of the policy and calls decided after a
  step. A release and the answers without a human are stateful across
  calls and are held only by the reference's tests; extending `steps`
  to them is the likely shape for a later draft.
