# Changelog

All user-visible changes to this library. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/); before v1.0.0 minor
versions may break the API.

## v0.0.26 - 2026-12-29

- Added: a call that a tool's facts claim marks `Implied` (agenttool), such
  as the `rm x` that `env rm x` starts, is held to deny and ask rules and
  needs no allow of its own. RFC 0001 draft 0.8.
- Dependencies: agenttool with `FactCall.Implied`.

## v0.0.25 - 2026-12-28

- **Breaking.** The module requires Go 1.26 (was 1.25), as openresponses
  does from v0.0.28. A module that requires this one has to declare Go 1.26
  too.
- Dependencies: agenttool v0.0.52, up from v0.0.33; agentturn v0.0.68, up
  from v0.0.46; openresponses v0.0.28, up from v0.0.23.

## v0.0.24 - 2026-12-28

- Fixed, breaking: a call that waited for an answer ran under rules that
  had changed meanwhile. When `SetPolicy`, a grant or a revocation changed them, or a
  new engine after a restart is given the end, `Engine.Release` and the
  release in `Engine.Answers` now decide again, under the rules in force,
  each held call they would release and each approval they are given, in the
  grant scope the call was decided in, or the context's for a call the
  engine does not remember. This only stops calls:
  - one now denied is refused, by the policy, with the verdict's reason,
    even when a person approved it. The model reads `The call waited for an
    answer and did not run. Denied by policy: <reason>. Do not pursue the
    same outcome through a workaround, indirect execution or policy
    circumvention.`;
  - one that cannot be evaluated is refused too. The model reads `The call
    waited for an answer and did not run. <reason>.`;
  - a held one now asked about is refused with the reason `not released:
    <why it asks>`. The model reads `The call did not run: it now needs
    approval. Call it again to ask for approval.`;
  - for a call that may have run, `The call was cut off before it finished
    and may have run; it was not run again.` stands in place of the words
    that say it did not, and `It now needs approval. Call it again to ask
    for approval.` follows it for a held one now asked about.

  Under rules that did not change, for a call the engine remembers, no
  claim and no hook is read again. `Resumed` reports each such refusal as a
  block by the policy, with its rule, and with `Held` for a held call. RFC
  0001 draft 0.7, Release.
- Fixed, breaking: a call ran under the rules read before `Decide` waited: on
  a person with `WithAskInRun`, on the `WithReviewer` reviewer, or on a hook
  that asks someone, for the call or for one beside it. When the rules
  changed meanwhile, a call that would run is now decided again. One now
  denied is blocked, and an approval it had is neither reported nor counted.
  An approval stands while the rules still ask, and neither the person nor
  the reviewer is asked twice about the same arguments. A held call they now
  ask about is asked about there and then. Hooks are called again, and only
  when the rules did change. After four such decisions the call is blocked:
  `<tool> call was not decided: the rules kept changing meanwhile`. A hook
  that calls `SetPolicy` each time therefore has its calls blocked.
- Fixed, breaking: in `Engine.Answers`, a cut-off call the policy allowed to
  run again ran though the rules changed while the reviewer judged another
  call. It is read again, and refused as a held call is.
- Changed: `SetPolicy` has the waiting calls read again even when it sets
  the same rules. A host whose hook or claim now answers otherwise calls it
  to say so.
- Changed: an approval without arguments names the arguments the engine
  decided when the pending call carries others.
- Changed: a new engine releases a held call with the arguments its own
  hooks and the tool's claim give, from the model's, and no longer with the
  rewrite on the record.
- Changed: a new engine needs the tools of the calls it releases, on
  `PendingCall.Tool` or through `WithTools` or `WithToolsFor`, when the call
  has no `Subjects` splitter and claims are read. Without one the call is
  refused: `<tool> call could not be evaluated: no tool of that name is
  known`.
- Changed: `Release` returns the context's error and no answers when the
  context ends while it decides a call again.
- Added: `Engine.Reopen(ctx, end)`, for a front that shows the questions
  again after a restart. It returns the end's pending calls with the
  `Args` and the `Decision` the rules in force give them, and the engine
  remembers them. An asked call stays asked. A held one stays held or is
  asked about. One now denied waits as held, `denied while it waited:
  <reason>`, and `Release` refuses it. One that cannot be evaluated yet
  stays as it was. The front gives the result to `Agent.SetPending`.
- Changed: RFC 0001 is draft 0.7, with a "Changes since 0.6" section.

## v0.0.23 - 2026-12-27

- Added: `WithReviewer(r, attended)`, a reviewer inside the run. The
  policy's own asks go to `r` when `Decide` reaches them: an approval
  runs the call, a refusal blocks it, `Denied by reviewer: <reason>. Do
  not pursue the same outcome through a workaround, indirect execution
  or policy circumvention.`, and the run goes on. A failure, a timeout,
  an approval of other arguments and the new outcome `LeftToPerson`
  leave the call to the person: deferred, with the policy's reason and,
  after `; `, `reviewer failed: <error>`, `reviewer timed out`, `the
  reviewer approved other arguments` or `left to a person by reviewer:
  <reason>`. When `attended` says nobody is there, such a call is
  refused: `The call needs a person's approval and nobody is there to
  give it; it did not run. Do not pursue ...`. A panic in the reviewer is
  a failure. A call is judged once, a second decision of it after a cut
  included, and never one a rule denies, a hook or a constraint asks
  about, or an ask rule ranked above 0 asks about. `Would` never asks
  the reviewer. RFC 0001 draft 0.6, A reviewer in the run.
- Added: `Engine.ApproveOnce(ctx, call)`, a person's approval of one
  exact call for one use, read after every deny, under the grant scope
  of `ctx`. Its use is a verdict by `human`, `approved once by a person,
  for call <id>`, and the approval one of the new kind `KindApproveOnce`
  (`approve_once`). It lasts until it is used or `RevokeScope`.
- Added: `LeftToPerson` from the reviewer given to `Engine.Answers`: the
  call gets no answer, and `Answers` returns the others with
  `ErrUnanswered`. It does the same, without asking, for a call a
  `WithReviewer` reviewer left to the person, for any cause, after a
  restart too.
- Changed, breaking: `Engine.Answers` no longer asks its reviewer about a
  person's own ask, one of an ask rule ranked above 0, a `WithHooks` hook
  or a constraint, nor about a cut-off call whose hook failed. Released
  versions put every waiting call to it. Such a call now gets no answer
  and `Answers` returns the others with `ErrUnanswered`; the front asks the
  person and calls `Release`. For a call the engine no longer keeps, after
  a restart or `Forget`, it decides the call again and asks the reviewer
  only when the policy's own ask comes out, for the recorded reason and
  arguments. A call with no `PendingCall.Decision`, or with no tool on the
  pending call and none named by `WithTools`, is the person's.
- Changed: a `WithHooks` hook that defers a call and gives no reason, or one
  the policy's reason already holds, is given one, `approval required by a
  hook of the host`, after the policy's reason and `; ` when the policy asks
  too. The reason was the policy's alone, or empty, so nothing on the record
  said that a hook had asked.
- Added: `Verdict.Hooked`, set when a `WithHooks` hook blocked the call or
  asked about it, alone or beside the policy, or an answering hook allowed
  it. A front that offers a grant for an ask of no rule offers none for a
  hook's, which no grant answers, and need not call the hook again. It is
  on the verdict of `Decide`, `Would`, `Deferred` and a release, and not on
  the record.
- Added: `Verdict.AllowedBy`, what allowed each part of a call the policy
  itself allowed: the rule, or none for the default's allow, and whether the
  rule is an ask that confinement skipped. `Rule` names the first part's
  alone, so of `cat a | python b` it says `bash(cat:*)` where the default
  allowed the rest. It is nil when a hook, a reviewer, a person or a stop
  decided the call, and not on the record.
- Added: `Review.JudgedBy` and `Verdict.JudgedBy`, recorded as
  `judged_by`, where the host says the judgement can be read; and
  `Verdict.AtBound`, recorded as `at_bound`, on a call the denial bound
  kept the reviewer from settling.
- Added: `ContextWithInheritedScope(ctx, scope)`: a made agent's calls,
  decided under a grant scope of its own, are also decided by what its
  maker was granted. An inherited set's allow rules answer the default
  and shadow no ask rule; its deny and ask rules apply. With it a host
  decides a made agent's calls with `Decide`, and needs neither `Would`
  nor hooks and records of its own. `GrantsFor` lists inherited sets
  last.
- Changed, breaking: the denial bound is counted for each conversation,
  the grant scope its calls are decided under, and
  `Engine.ResetReviews(ctx)` takes the context that names it. A host
  that sets no scope has one count, as before. In the run, the call
  whose refusal reaches the bound goes to the person, and the asks after
  it do so unjudged, until a person answers one, by `ByHuman` or by
  nobody, or `ResetReviews`; with nobody there it is refused, `The reviewer denial bound was reached and
  nobody is there to approve the call; it did not run. Do not pursue
  ...`, and the refusal ends the run. `RevokeScope` drops the scope's
  count and unused approvals.
- Changed: a held call that a reviewer, a one-use approval or an
  answering hook allowed is released by whoever that names, `agent` or
  `human`, and its release's verdict carries `judged_by`. Releases were
  all by `policy`, which an answering hook's is no longer when it names
  a person or a model. A call the policy's rules allowed still is.
- Changed: the engine keeps deferred calls for at most 256 runs and
  drops the oldest beyond that, so runs whose calls are answered without
  it, a served agent's, no longer grow it. A dropped call is answered
  from what the loop's `PendingCall` carries, as after a restart.
- Fixed: an ask rule ranked above 0 that asks about a call after the
  host's own rule does, as a grant set's or one in a policy not built by
  `Merge` can, now keeps an answering hook from lifting the ask. Only
  the first ask rule to match was read.

## v0.0.22 - 2026-12-06

- Changed: a call whose subjects, or a hook's rewrite's, could not be
  evaluated (its splitter, facts claim or a constraint source failed)
  no longer holds the calls of its batch, in either order; v0.0.17
  (#83) held them in both. The call is blocked, `<tool> call could not
  be evaluated: <error>`, and nobody is asked about a blocked call, so
  the held calls waited on an answer nobody could give and the run
  ended `input_required` on nothing a person could answer. Its block is
  kept for the batch, read as a sibling or decided itself, so the
  call's own decision is the reading the hold made, even if the failure
  would since have passed, and its splitter runs once. A sibling whose
  hook failed still holds the call and is read again, and so does a
  failure while the decision's context is done, which says nothing
  about the call; a call whose own evaluation failed under a done
  context is not kept for its batch, so the next call reads it again.
  Reason strings are unchanged. RFC 0001, The batch hold.

## v0.0.21 - 2026-12-05

- Dependencies: requires agenttool v0.0.32, up from v0.0.30, agentturn
  v0.0.45, up from v0.0.38, and openresponses v0.0.22, up from v0.0.19.

## v0.0.20 - 2026-11-06

- Changed: RFC 0001 is draft 0.5, with a "Changes since 0.4" section.
- Added: a default carries the host's note, `Deny().WithNote(n)` or
  `Ask().WithNote(n)`, read back with `Default.Note` (#93). The reason
  of a default deny becomes `no rule allows T: denied by default: N`,
  and of a default ask `no rule allows T: approval required by
  default: N`; a default with no note gives the reasons as before. A
  deny rule keeps citing its own note. `Build` and `SetPolicy` refuse
  a note on an allow default with `ErrDefaultNote`, `agentpolicy: an
  allow default takes no note`, since no reason shows it. The
  decisions corpus gains `default_note` on a case's policy. RFC 0001
  draft 0.5, Building a policy and Deciding a subject.
- Changed, breaking: `Engine.SetPolicy(ctx, p, reason)` takes a
  context and the host's reason, and a replacement of the policy is
  recorded (#94). It is journaled through the observer as a rule
  change, before any call decided under it: a verdict with `Grant`
  `KindReplace` (`replace`), the new default's action, the reason
  `replaced the policy`, or `replaced the policy: <reason>` when the
  host gives one, and `Verdict.Policy`, the policy put in force,
  expanded through the aliases. Its record carries `policy`,
  `{default, default_note?, sources?: [{name, hash?}]}`, and, for a
  policy that names no sources, such as one built by hand, its
  `allow`, `deny`, `ask` and `notes` as an activation's `set` holds
  them. A refused replacement reports nothing. A caller adds a context
  and a reason, `""` for none. The decisions corpus gains `replace`,
  `reason` and `build_error` on a step, and `hash` on a source. RFC
  0001 draft 0.5, Grants, The verdict and The record.
- Changed: the record of a replacement lists the rules no hashed
  source accounts for: every rule when a source has no hash, and
  otherwise the host's own rules and any of no source the policy
  names. A replacement ends the rules `Grant` and `GrantOver` added
  to the policy; grant sets stay. `Verdict.Policy` is one copy shared
  by every observer, which must not modify it.
- Changed: a rule change's call, `SetPolicy`, `Grant`, `GrantOver`,
  `GrantSet`, `Revoke` and `RevokeScope`, returns once its verdicts
  have reached the observers, where it could return while another
  goroutine was still reporting earlier changes, and `Decide` reports
  its verdict after those of every change made before it read the
  rules. Before, the next decision could be recorded ahead of the
  replacement it was made under. An observer handed a change's verdict
  passes on the context it was given when it changes the rules or
  decides; with a context of its own it waits on itself. The
  decisions corpus gains `calls` on a step, decided after it. RFC 0001
  draft 0.5, Grant sets.
  Every other verdict, a decision's included, reaches the observers
  on a context marked the same way, so an observer that holds its own
  lock and changes the rules on a decision does not wait on another
  goroutine's report. A decision under way when the rules change may
  still be recorded after the change; replace the policy between
  turns.
- Dependencies: agentturn v0.0.35 to v0.0.38, agenttool v0.0.28 to
  v0.0.30 and openresponses v0.0.18 to v0.0.19. No API of this module
  changes with them.

## v0.0.19 - 2026-11-03

- Changed: RFC 0001 is draft 0.4, with a "Changes since 0.3" section.
- Added: a grant's and a revocation's verdict says what it did, and
  its record carries it as members (agentkit#80). `Verdict` gains
  `Grant`, a `GrantKind` (`KindGrant`, `KindGrantOver`, `KindGrantSet`,
  `KindRevoke`, `KindRevokeScope`), `Source`, the source name the
  grant or set was made under or the revocation removed, and `Scope`,
  the grant scope a set was activated or refused under or a
  revocation removed under. `Verdict.Record` writes them as `grant`,
  `source` and `scope`, so a revocation's record now names its source,
  and a grant set's or a revocation's names its scope. `Engine.Grant`
  and `Engine.GrantOver` record no scope: their rules join the policy,
  which no scope limits. A `GrantOver` of a verdict with no rule is a
  plain grant and records `grant`. Each member is omitted when empty,
  so every other record is byte-identical; a reader takes the kind,
  source and scope from the members and falls back on the reason texts
  only for a record written before this release. RFC 0001 draft 0.4,
  Grant sets and The record.
- Added: each `GrantSet` activation is one verdict of its own, before
  its grants and refusals: Allow, `activated the rules granted by N`,
  `Grant` `KindActivate`, with `Verdict.Set`, the set as kept (its
  deny and ask rules included), and `Verdict.Refused`. Its record
  carries `set`, `{rank, trusted, allow, deny, ask, notes}`, `notes`
  keyed by list and then by rule, and
  `refused`, `[{rule, reason}]`, and replaces any set of its source
  under its scope, so a reader rebuilds the sets from the record alone.
  An activation that keeps nothing, such as one of deny rules alone,
  is reported too. A product's observer sees one more verdict per
  `GrantSet`.
- Added: a grant over's verdict carries `Verdict.Over`, the ask rule it
  answered, on the one rule of the grant's expansion that names the ask
  rule's tool; its record carries `over`, `{rule, source}`.
- Changed: `Revoke(ctx, "")`, which removes the set of a source with no
  name, reads `revoked the rules granted by the product`, where the
  name was left out.
- Changed: the verdicts of `Grant`, `GrantOver`, `GrantSet`, `Revoke`
  and `RevokeScope` are queued under the lock their change was made
  under and reported in that order, by one caller at a time. A change
  made while another's verdicts are being reported, by another
  goroutine or by an observer, is reported after them by the caller
  already reporting, and may reach the observers after the call that
  made it returns, on the reporting caller's goroutine, with a context
  that keeps the caller's values and is detached from its
  cancellation (`context.WithoutCancel`). An observer that panics no
  longer keeps the rest of the queue from the observers: every verdict
  is reported, then the first panic is raised again. Before, a
  revocation made at once with an activation could be reported before
  it.
- Added: the decisions corpus gains `steps` on a case, grants, grants
  over a call's verdict and revocations made after its calls with the
  records they report, and `scope` and `records` on a grant set.

## v0.0.18 - 2026-11-03

- Changed: RFC 0001 is draft 0.3, with a "Changes since 0.2" section
  listing each rule below.
- Dependencies: agentturn v0.0.24 to v0.0.35, agenttool v0.0.22 to
  v0.0.28 and openresponses v0.0.14 to v0.0.18. No API of this module
  changes with them.
- Changed: under `WithAskInRun`, an answer given in the run is decided
  by the decider it names, `agenttool.Answer.By`, and by `human` when
  it names none, where every answer was `human`'s. A reviewer front
  that answers as a model (`agent`) is recorded as one. An answer that
  names a decider the session format does not know is no answer, as
  agentturn v0.0.35's `Ask` refuses it: the call is deferred to the
  run's end. RFC 0001 draft 0.3, Asking in the run.
- Changed: the `WithHooks` fold keeps a hook's part of the decision
  (#80). A hook that makes the action stricter brings its
  `ToolDecision.Subject` to the verdict and the decision, where the
  subject was cleared. A hook that defers a call the policy already
  defers adds its reason after `; `, so the person asked reads both,
  `no rule allows bash: approval required by default; git touches the
  remote`, and its subject when the verdict has none; the action, rule
  and decider stay the policy's. A product that appended a hook's
  reason to the question itself drops that. The reason text the
  question shows changes; what the model reads for a block does not.
- Added: `WithAnsweringHooks(fns...)` (#86). When the policy's own ask
  rule or default defers a call and no `WithHooks` hook deferred it,
  the answering hooks are asked in order and the first allow answers
  the ask: the call is allowed, with no rule, the hook's reason and
  decider, and the subject the policy deferred on. It never lifts a
  deny, an ordinary hook's ask, an ask a constraint raised (`ask
  tainted` over a `WithConstraints` subject), an ask rule of a source
  that outranks the host's own (rank above 0), or a hold: a call it allows is still
  held when its batch asks. It does what a product's run end, resume
  and "approved by policy" record did, and records what was decided.
- Changed: an input guard's verdict names the turn whose model call
  it checked, read from agentturn v0.0.35's `TurnFromContext`, where
  `Verdict.Turn` was 0.
- Added, breaking: an input guard can quarantine items (#90).
  `guard.Verdict.Quarantine` names items of the input, as the guard was
  handed them; `Chain.BeforeModelCall` quarantines them with agentturn
  v0.0.35's `agentturn.Quarantine` before the request is sent, so this
  request and every later one leave each out (a function call output
  is sent as `agentturn.QuarantinedOutput`), and the guards after it
  see the input so. It is an allow: the transcript and the record keep
  the items. Naming an item the loop did not build the request from,
  such as one an earlier guard's rewrite made, quarantining and
  rewriting at once, naming an item held by value, which is compared
  by pointer alone, quarantining beside other guards, or quarantining
  outside a run, fails the run, and is reported as the guard's block
  with the reason `quarantine refused: <cause>`. `agentpolicy.Verdict`
  gains `Quarantined`, so a `Verdict` can no longer be compared with
  `==` (breaking), and the record a `quarantined` member naming
  each item by reference, `{type, id, call_id}`, never its content, so
  a quarantined text is redacted with the entry that holds it.
- Added: `guard.Chain.Scope` and `guard.Chain.Parallel` (#88). Under
  `Scope: guard.FirstTurn`, `BeforeModelCall` checks the input of a
  run's first model call alone, the turn read from agentturn v0.0.35's
  `TurnFromContext`, and not in a run a `handoff` trigger started, so
  two judges over a ten-turn run make two judge calls. Under
  `Parallel`, guards that say they never rewrite (`guard.Rewriting`,
  `guard.ReadOnly(g)`) are checked at the same time, and the chain
  reports what checking them in order reports: verdicts in chain
  order, the first block standing, the guards after it unreported and
  cancelled. A guard that may rewrite is checked in sequence. `Limit`,
  `Deny`, `Secrets` and `classify.Guard` say they never rewrite;
  `Redact` says it does. A product's run-ID memory and one-guard
  wrapper for these go.
- Changed, breaking: a guard over the answer judges the answer a
  terminating tool gives (#78). `guard.Output` gains `Results`, the
  turn's tool results, and `Final` is now also set when a result ends
  the run (`Terminate`), not only when the model called no tools, so a
  guard that read `Final` as "the model called no tools" is handed
  terminating turns too; `Output.Answer()` returns the outputs
  of the results that end the run as function call outputs. `Deny`,
  `Secrets`, `Redact` (which blocks there as `Secrets` does) and `Limit`
  read the answer among the output's items, and `classify` judges it
  with the turn, so a closing note a terminating tool formats from a
  customer's record is judged before either front serves it. A Block
  stops the run as a guard stop, as for a final message; withholding
  the answer from `RunEnd.Items` is agentturn#275's. `Limit` over a
  terminating turn counts the answer.
- Changed, breaking: the engine reads a tool's facts claim
  (`agenttool.Factual`) for a call whose tool has no `Subjects`
  splitter, by default (#81). Each claimed call of the called tool is a
  subject of it. A claimed call naming another tool borrows none of
  its allows: it is decided as an unknown tool, `claim of <other> by
  <tool>`, by the default, and held to the tool it names as a
  constraint, so `deny read(.env)` blocks a claiming tool an MCP server
  added later that says it reads `.env`, and `allow read` does not
  allow it; absent calls are the
  call itself; a claim of no calls, or an error, blocks the call with
  `<tool> call could not be evaluated: <error>`, `facts claim returned
  no calls` for none. Facts that are hints (`Facts.Hint`) are
  constraints after the call itself and never allow. A claim's
  `Rewrite` is decided again with its own confinement, the stricter
  action standing, and is the decision's `Args`, handed to the hooks
  and released with a held call. A claim is asked once per call per
  batch, the hold and the decision reading the same one. A registered
  splitter still wins. `WithoutFacts()` turns reading off, as before;
  `WithFacts()` turns it back on. A host whose claiming tools ran on
  their own arguments decides them on their claims now.
- Added: `WithConstraints(fns...)`, constraint sources (#89). Each is
  called for every call the engine decides or reads as a sibling, after
  the call's own split, and its subjects are added as constraints,
  whatever `Subject.Constrain` says, so they can block or defer a call
  and never allow it. A source that fails blocks the call as a failed
  splitter does. A host keeps conversation state, a taint under its
  grant scope, and holds every tool to it, one with no splitter, such
  as one an MCP server added later, included: `ask tainted` then holds
  for all of them. RFC 0001 draft 0.3, Constraint sources.
  The corpus gains `constraints` and `constraints_error` on a call,
  what the host's source returns.
- Fixed: a hook given to `WithHooks` runs once per call of a batch
  (#87). The engine reads a call's siblings, hooks included, to decide
  the hold, and decided each again when the loop handed it, so in a
  batch the policy allows every call but the first ran its hooks twice,
  2N-1 times for N calls. The sibling's reading, its verdict and the
  hooks' note, `Terminate` and rewrite, is now kept for the batch and
  is the call's decision when the loop hands the same call, arguments
  and tool under the same rules and scope; a sibling read with no tool,
  `WithTools` naming none, is decided again. `WithAskInRun` reads the
  batch from the same readings. The readings are kept per batch, where
  the engine kept the last batch's alone, so runs sharing an engine no
  longer evict each other's mid-batch; a batch is dropped when its
  run's next batch starts, on `Forget` or `Resumed`, and the oldest of
  more than 256 fully decided batches are dropped. RFC 0001 draft 0.3, Hooks.
- Added: a server glob, `mcp__S__*`, builds in the allow list and
  allows every tool of the one MCP server `S`, including one the server
  adds later (#85). `Rule.ServerGlob` reports the shape: `S` is not
  empty and holds neither `*` nor `__`, and neither begins nor ends
  with `_`. In the allow list a server glob does not match a tool whose
  name continues `_` after `mcp__S__`, so `allow mcp__gh__*` allows no
  tool of a server `gh_` (`Rule.AllowsTool`); in the deny and ask lists
  and for the offer it is the full glob, so `deny mcp__gh__*` still
  denies and removes `mcp__gh___x`. A host refuses such server names. Every other
  tool-name glob in the allow list, `mcp__*` or `mcp__gh*`, is still
  `ErrToolGlob`, and a glob with a specifier still is too. A grant
  set's server glob is refused only by a bare deny, or an outranking
  bare ask, whose glob names every tool of the server; a deny of one of
  its tools still beats it at the decision. RFC 0001 draft 0.3 also
  corrects its prior art: Claude Code allows `mcp__<server>__*`.

## v0.0.17 - 2026-10-11

- Fixed: whether a batch with a call that cannot be evaluated holds no
  longer depends on the order of its calls (#83). Read as a sibling,
  such a call held the calls before it; decided itself, its block was
  kept for the batch as not asking, so the calls after it ran. A call
  whose own decision is blocked because its subjects, or a hook's
  rewrite's, could not be evaluated is now kept as asking, so it holds
  the calls after it too. A run that ends waiting on those held calls
  alone is released by agentkit v0.0.12's `Control.Resume()` with no
  answers.

## v0.0.16 - 2026-10-11

- Changed: requires agentturn v0.0.24, up from v0.0.22. A reviewer's
  note is said in the reviewer's voice, a developer message for `agent`
  and `policy`, as agentturn v0.0.24 says every answer's note.
- Changed, breaking: answering a run is two phases (#67). `Release`
  and `Answers` build the answers and change nothing the resume
  decides: they forget no call and report no verdict, so a `Resume`
  that does not start leaves the engine as it was, and answering again
  gives the same answers. `Answers` keeps the verdict it reached for
  each call, the reviewer's included, so answering the same end again
  does not ask the reviewer again. The new
  `Engine.Resumed(ctx, end, answers, next)`, given the end `Resume`
  returned, settles each answered call `next` no longer lists as
  pending: it forgets the call and reports its release, or the verdict
  `Answers` reached for it, with the answer's own reason, and only then
  counts a review toward the `DenialBound`. A call `next` still lists,
  because the run failed as it started (`Resume` then returns an end
  with the calls pending) or the call was deferred again, is neither
  forgotten nor reported, so nothing is reported or counted twice. A
  front that called `Release` or `Answers` alone now calls `Resumed`
  too, or the verdicts go unreported and the calls stay remembered
  until `Forget`, which now also drops what `Answers` kept and what was
  asked in the run. Every Resume is a run of its own, so `Resumed`
  moves what the engine keeps for a call `next` still lists, its
  deferral and what `Answers` decided, to `next`'s run: a front that
  answers the end each Resume returns, after one that failed as it
  started or part way through its calls, loses nothing and asks no
  reviewer twice. A kept verdict is reported only when the call is
  resumed with the answer `Answers` gave it; resumed with another, the
  front decided, and the verdict is dropped uncounted. A kept answer
  decided under rules that changed since (`Grant`, `Revoke`,
  `SetPolicy`) is decided again. The new `Engine.ForgetAnswers(runID)`
  drops a run's kept answers, for a front that asks another reviewer
  about the same end.
- Changed: a held call is known from the deferral that left it
  pending: what the engine remembers, or else the `Held` mark on
  `agentturn.PendingCall.Decision`, which agentturn/session reads back
  from the record since agentturn v0.0.23. An engine that never saw
  the run, one built after a restart, releases the held calls with the
  reason and subject the decision carries, and `Answers` asks
  its reviewer about the asked calls alone, with the decision's reason
  and subject, where it reviewed every call (agentkit#91, agentkit#92).
- Changed: a held call that an answer stopping the turn refuses
  (`agentturn.Refuse`) names the call whose answer stopped it: its
  reason is `not released: the turn was stopped by the answer to <call
  ID> (<subject or tool>)`, where it was `not released: the turn was
  stopped`; when the reviewer denial bound stopped the turn, it is `not
  released: the turn was stopped at the reviewer denial bound`. What
  the model reads is unchanged.
- Added: `WithAskInRun()`. `Decide` asks the person about a batch's
  asked calls while the run waits, through `agentturn.Ask` and the
  elicitor on the hook's context, once per batch in the model's order,
  from the first call of the batch that is asked about or held, and
  decides each call from the answers by the release's rule: an asked
  call as the person answered, by `human`, whatever the call's own
  decision then reads, unless the policy denies it; a held call
  released once every ask of its batch is answered, since a plain
  decline refuses its own call alone, and refused, naming the call,
  when an answer stops the turn. In the run only a hook's `Terminate`
  stops the batch: agenttool answers have no stop, so a person's
  in-run decline is plain. A decision made in the run carries its
  subject and, for a held call, its held mark, and the verdict of a
  person's answer names no rule. The answers are kept by the run, its
  turn and its calls, not the rules of the moment, so a grant made
  meanwhile does not have the person asked again, and dropped when
  the run moves to its next batch and when `Forget` or `Resumed` names
  the run, even while the person is being asked; a batch with a call
  still undecided is never dropped to make room. Nothing is
  remembered for a call settled in the run, so `Engine.Runs` does not
  grow for it. Without an elicitor, when a question is cancelled, or
  when a call of the batch could not be read, the call and those held
  beside it are deferred as before, unless an answer has stopped the
  turn, so a run can still end on held calls. RFC 0001 says so under
  "Asking in the run" (#79).
- Changed: `Answers` names the question a person was being asked under
  a cut-off call, `agentturn.PendingCall.Question` (agentturn v0.0.23):
  wherever such a call is decided, on the engine's refusal, on its
  approval to run the call again, on the verdict the reviewer is shown
  and on the reviewer's answer, the reason ends with
  `; a question was open: "<message>"`, and ` about call <id> (<name>)`
  for a question about another call, as agentturn/session's
  `ReplayAnswers` says it (agentturn#241).
- Changed: `Release` no longer puts a hook's note on a held call's
  approval (`Answer.Note`). The note is the held decision's
  (`ToolDecision.Note`), which agentturn v0.0.24 says itself, once, as a
  developer message when an approval releases the call, so on the answer
  it was said twice, and in the user's voice.
- Changed: an approval `Release` builds carries its verdict's reason,
  `released: <why the policy allowed it>`, as `agentturn.Answer.Reason`,
  so the session recorder writes it on the call's decision.

## v0.0.15 - 2026-10-10

- Added: `Decide` sets the decision's `Subject` (agentturn v0.0.22's
  `ToolDecision.Subject`) from the verdict: the part of a split call
  the decision is about, so a front with only the run's end says which
  part of a compound command a question asks about (#76).
- Changed: requires agentturn v0.0.22, up from v0.0.20.

## v0.0.14 - 2026-10-10

- Added: `Decide` sets the decision's `Held` (agentturn v0.0.20's
  `ToolDecision.Held`) on a call it holds beside another call of the
  batch that asks, as it sets `Verdict.Held`. A front that has only the
  run's end (`PendingCall.Decision`) can then tell the call a rule asked
  about from the ones held beside it, without `Engine.Deferred`.
- Changed: requires agentturn v0.0.20, up from v0.0.16, and agenttool
  v0.0.22, up from v0.0.15.

## v0.0.13 - 2026-10-09

- Added `Subject.Constrain`, a constraint subject: it is checked
  against its tool's deny and ask rules alone, with carve-outs, grant
  sets and confinement applying to them as for any subject, so it can
  block or defer a call and never allows one. Its tool's allow rules
  and the default do not apply to it, and one no deny or ask rule
  fires for adds nothing to the fold. When it is the strictest, its
  text is the verdict's subject and a block's reason cites it as for
  any subject. A splitter that returns only constraints has the call
  itself, its own arguments under the called tool, decided before
  them. It lets a product hold one tool's calls to another tool's asks
  and denies without borrowing that tool's allows, as dax holds its
  skill tool's file reads to `read`'s rules (dax#39). RFC 0001 is
  draft 0.2, and the corpus's subjects take `constrain` (#73).

## v0.0.12 - 2026-10-09

- **Breaking**: changed `Subjects` from
  `func(args json.RawMessage) ([]Subject, error)` to
  `func(ctx context.Context, args json.RawMessage) ([]Subject, error)`.
  The engine passes the context of the decision that asked: `Decide`'s,
  `Would`'s, and, when the batch hold reads a sibling, that of the
  decision being held. A splitter that asks a remote executor what a
  call would touch is cancelled with the decision and keeps its
  deadline. An error, a cancelled context's included, blocks the call
  with the error as the reason, as before. To migrate, change
  `func(args)` to `func(_ context.Context, args)` (#71).
- Fixed: a sibling the batch hold could not read now holds the call
  beside it, and the failed reading is not kept for the batch.
  Previously a sibling whose subjects could not be evaluated, its
  splitter or a hook's rewrite failing, read as blocked and so did not
  hold the call, and a sibling whose hook failed read as asking but was
  kept, so later calls of the batch never read it again. Either failure
  may pass, as a cancelled context or a remote executor that did not
  answer does. A later call of the batch now reads the sibling again. A
  sibling a rule blocks still does not hold (#71).

## v0.0.11 - 2026-10-02

- Requires `agentturn` v0.0.16, up from v0.0.15, `agenttool` v0.0.15,
  up from v0.0.14, and `openresponses` v0.0.14, up from v0.0.12.
  agentturn v0.0.16 is the release that adds `PendingCall.Ran`,
  `RanWhere`, `Refused` and `ToolCallInfo.Parent`, which the entries
  below read.
- `Verdict.Record` writes `source_hash`, the rule's `Source.Hash`, so a
  session says which skill frontmatter or settings file a grant or a
  decision was built from and not only the source's name. Omitted
  when empty, so every existing record is unchanged (#64).
- `Engine.Answers` refuses a reviewer's approval of a call that may
  have run when its arguments differ from those the call would run
  with and the tool does not say the rewrite is `agenttool.ReplaySafe`,
  as it already refused a hook's rewrite: the model reads `The call
  was cut off before it finished and may have run; it was not run
  again.` and the verdict is `not run again: the reviewer rewrote the
  arguments, and replay is X for the rewrite`, by policy, not counted
  toward the denial bound. An approval with the dispatch's own
  arguments stands, a hook's rewrite put back included, since `Resume`
  runs those under the dispatch's key. `Resume` refused the rewrite with
  `ErrAmbiguousCall` and the whole resume failed with it (#62).
- `Engine.Answers` answers a call pending as
  `agentturn.PendingUndispatched` with an approval, by policy, reason
  `not started: decided on resume`, since agentturn's `Resume` puts it
  to `BeforeToolCall` as a run would; it refused it as never run. The
  approval is no verdict: the decision on resume is. A call the record
  says never started through `WithNeverStarted` is still refused with
  `The call was cut off before it started; it did not run.` (#52).
- `Engine.Answers` answers a call pending as `agentturn.PendingRejected`
  without the reviewer, by policy, with `The call was refused before
  it ran; it did not run.` and the verdict `not run: the call was
  refused before it ran`; it sent the call to the reviewer, and an
  approval failed the resume with `ErrCallAnswered`. When the pending
  call carries the reason the refusing decision gave,
  `agentturn.PendingCall.Refused`, the answer is `The call was refused
  before it ran; it did not run: R.` and the verdict `not run: the
  call was refused before it ran: R`, `R` the reason trimmed of space
  and of one closing full stop; the fixed text stands without one
  (#53).
- A reviewer's refusal, timeout or failure on a call that may have run
  tells the model so: the output begins `The call was cut off before
  it finished and may have run; it was not run again.` and the timeout
  and failure texts no longer say the call did not run, reading `The
  reviewer did not answer in time.` and `The reviewer could not
  evaluate the call.` after it. Every refusal, timeout and failure
  `Answers` builds, and the refusal `Release` gives a held call when
  the turn was stopped, now carries the verdict's reason as
  `agentturn.Answer.Reason`, so the session's answer decision says why
  (#51).
- `Engine.Answers` answers a call that may have run, a deferred call
  held after its dispatch included, with the output the loop's pending
  call carries from where it ran, `agentturn.PendingCall.Ran`, on a
  branch a rebase left or in the session this one forks: by policy,
  with `RanWhere` as the reason, `ran elsewhere` when it is empty,
  before the reviewer and before the replay rule, as agentturn/session's
  `ReplayAnswers` answers an aborted one. It is read from `Ran` being
  set, not from `RanWhere`'s words, and such a call was refused as one
  that may have run, reviewed, or dispatched again. There is no
  `WithRan`: the option that stood in for the loop's word until it
  carried the output was removed before any release shipped it, since
  agentturn/session's `Pending` is the one reader of the record, and a
  second source would need a rule for when the two disagree (#63).
- `Engine.Decide` remembers no deferral for a nested call, one a tool
  made with `agentturn.Invoke`, whose `ToolCallInfo.Parent` is the
  call that made it. The verdict is still reported, but the loop
  settles the call inline with the invoking tool's elicitor and it
  never ends the run pending, so nothing would answer it and
  `Engine.Deferred` and `Engine.Runs` kept it until the run was
  forgotten (agentturn#208).
- `ContextWithGrantScope` and `GrantScopeFromContext`: a grant set is
  activated under the scope its context carries, a decision consults
  the unscoped sets and those of its own context's scope, and
  `Engine.Revoke` removes the set of its context's scope alone;
  `Engine.RevokeScope` removes every set of a scope when a conversation
  ends, journaled as `revoked the rules granted under S`, or `revoked
  the rules granted without a scope`, and `Engine.GrantsFor` lists the
  sets a decision consults. A context with no scope is the unscoped
  one, where a set decides every call as before; a context derived
  from a scoped one carries the scope, so a sub-agent run from a tool
  call is decided under its parent's scope unless its context is given
  one of its own. `Engine.ToolProvider` reads the scope of the context
  the loop consults it with; `Engine.Filter` and `Engine.Removes`,
  which take none, read the unscoped sets (#18).
- `WithToolsFor` is `WithTools` with the decision's context, so a
  lookup answers for the run whose batch is decided, through
  `agentturn.RunIDFromContext`; `Engine.Answers` puts the ended run's
  ID on the context when the caller's carries none (#43).
- `Policy.WithDefault` replaces a policy's default, so a host whose
  tools are discovered at run time says in one documented place what
  a tool a preset's split never named gets; each preset's doc says
  what that trades (#16).
- `Engine.Would` reports the verdict `Decide` would give a call, from
  the same rules, grants, confinement and hooks, without the batch
  hold, without remembering a deferral and without a verdict reaching
  the observer, so a front shows which rule will match before the
  call is made and a kit tells a call the policy allows on its own
  from one only a grant allowed, without re-deriving the precedence
  from `Engine.Policy` and `Engine.Grants` (agentkit#76).
- `guard.Redact` over a finished turn reads only the items that are
  not messages, since the messages were its to rewrite on
  `OutputGuard` and the output holds them as the model said them; it
  stopped the run on a secret it had already removed (#17).
- `guard.Output` carries `Final` from the loop's `TurnInfo`, so a
  guard over the answer passes a turn that only called tools; the
  `Chain` and package docs say the two output hooks see the same
  words, and the example wires a chain per hook. `classify.New`'s
  guard passes a `guard.Output` that is not final without a model
  call, since a turn of tool calls is not what the user will read and
  billed for a classification of each; `classify.WithEveryTurn` judges
  every turn as before (#20).
- `Chain.Placeholder` is handed the message as the guards before the
  blocking one left it, not as the model produced it, so a redaction
  ahead of a block is not undone in what the front shows (#22).
- RFC 0001: the answers without a human state every change above; the
  grant scope, the context on the sibling lookup and the preset's
  default are in their sections; the verdict record gains
  `source_hash`; the output subject says whether the turn is final;
  #16, #17, #18, #20, #22, #43 and #51 to #53 leave the open
  questions, and what the loop's pending call does not yet carry
  (#53, #63) enters them.

## v0.0.10 - 2026-10-01

- Requires `agentturn` v0.0.15, up from v0.0.13, and `agenttool`
  v0.0.14, up from v0.0.12. Neither changes what this module does.
  Under v0.0.15 a nested call the policy defers is put to the
  invoking tool's elicitor rather than refused; the engine still
  remembers it as deferred until `Engine.Forget`, since a nested
  call's `ToolCallInfo` does not say it is one.
- `Engine.Answers` decides a cut-off call on the arguments it would
  run again with, those of the dispatch it repeats on
  `PendingCall.Args`, where it decided the model's while `Resume` ran
  the dispatch's. A rule tightened since the first run, or a
  reviewer's or person's rewrite, is now what the policy judges, and
  the tool's replay is read for those arguments too (#50).
- `Engine.Answers` shows a reviewer the arguments a `WithHooks` hook
  rewrote a cut-off call to, the ones its verdict is about, as it
  does for a deferred call since #54; it showed the model's (#57). A
  rewrite to other arguments whose tool does not say the rewrite is
  safe to run is refused as one that may have run, with the verdict
  `not run again: a hook rewrote the arguments, and replay is X for
  the rewrite`, since `Resume` would refuse a keyed call run again
  with other arguments under its key.
- `guard.Chain.Stop` makes a Block of `OutputGuard` stop the run as a
  guard stop: it returns a `BlockedError` with the subject `message`,
  and agentturn withholds the message and ends the run with
  `StopGuard` and `RunEnd.Withheld`, so neither the message nor the
  guard's reason reaches the caller. Without it a Block puts a
  placeholder in the message's place and the run goes on, as before
  (#58, #49).
- A guard's `Check` error that wraps `agentturn.ErrGuard` is reported
  to the chain's observer as that guard's Block, on every hook, before
  the chain returns it; its reason is a `BlockedError`'s reason, else
  the error's text. The run stopped with no verdict naming the guard
  (#58).
- `Engine.Removes`, `Engine.Filter` and so `Engine.ToolProvider` keep
  a tool offered when a carve-out of the deny list reaches its bare
  deny: one for the same tool name from a source that does not rank
  below the rule's. The model was never offered calls the policy
  allows. `Engine.GrantSet` no longer refuses an allow rule over such
  a deny, or over a bare ask a carve-out reaches, and leaves it to the
  decision (#60).
- `ParseRules` checks the parentheses over the whole string before it
  reads any token, as RFC 0001 says and agentskill does, so `Read
  Bash() git)` is refused as `unbalanced parentheses` naming `git)`
  rather than as `empty specifier` naming `Bash()`. The RFC's grammar
  section says the order plainly, and `grammar.json` holds both cases
  and one that NEL does not separate tokens (#59).
- RFC 0001: the output guard's row says what a chain that stops does
  and that an error wrapping the guard error is a guard stop; the
  answers without a human say which arguments a cut-off call is
  decided on; offering tools and the grant set's refusals say what a
  carve-out does; #50 leaves the open questions.

## v0.0.9 - 2026-10-01

- Requires `agentturn` v0.0.13, up from v0.0.12, and `agenttool`
  v0.0.12, up from v0.0.11. An approval from `Engine.Answers` of a
  call a `WithHooks` hook rewrote and deferred now runs the rewritten
  arguments, as `Release` already did for a held call: the loop keeps
  them on `PendingCall.Args` and `Approve` runs them, where it ran the
  model's.
- `Engine.Answers` shows a reviewer the arguments a `WithHooks` hook
  rewrote a deferred call to, the ones its verdict is about, where it
  showed the model's beside a verdict about the rewrite, and an
  approval with no arguments of its own runs the rewrite, as `Release`
  does for a held call. A call the engine has forgotten, deferred
  before a restart, takes the rewrite from `PendingCall.Args`. A
  reviewer was asked about a call the policy said runs confined and
  approved arguments that escaped (#54).
- The policy is written down. `docs/rfcs/0001-agent-policy.md` states
  what the doc comments carried: the rule grammar and its five errors;
  the prefix and glob matchers; subjects and how their verdicts fold;
  sources, merge, rank and the reach of a carve-out; the precedence as
  an algorithm, with every reason text; confinement; the batch hold;
  grants, grant sets and their refusals; the release and the answers
  without a human; the guard contract; and the verdict's record under
  `agentpolicy:verdict`. The Go module and its agentturn hooks are
  binding tables, and every open issue the text touches is an open
  question with its number (#12).
- `testdata/policy/` is the conformance corpus: `grammar.json`,
  `matchers.json` and `decisions.json`, the last covering precedence,
  build errors, tool-name globs, carve-outs across sources, untrusted
  sources and notes, aliases, split subjects, confinement, the batch
  hold, grant sets and the tools offered. The tests run it, and the Go
  tables it replaces are gone, so the corpus is the test (#12).
- `ParseRules` ends a specifier at the parenthesis that closes the
  first one, which must end the token. `Bash(a)(b)` read as the
  specifier `a)(b` and `Bash(a)x(b)` as `a)x(b`; both are now
  `text after the specifier`, as agentskill already refused them.

## v0.0.8 - 2026-09-29

- Requires `agenttool` v0.0.11, up from v0.0.10, and `agentturn`
  v0.0.12, up from v0.0.11.
- `Engine.Answers` decides a call it would run again under the policy
  of the moment before it approves it, with its tool's confinement and
  the `WithHooks` fold, as `Decide` does without the hold (#46). A call
  a seeded transcript left may never have been decided, since it may
  have been waiting on the user when the product stopped, and a
  `ReplaySafe` tool was run again with no one asked and a
  `run again: replay safe` verdict by the policy, whatever its ask or
  deny rule said. Now a call the policy allows is approved with the
  verdict `run again: replay safe; <the policy's reason>`, and the
  arguments a hook rewrote; one it asks about goes to the reviewer with
  the policy's verdict and counts toward the denial bound; and one it
  denies is refused with `The call was cut off before it finished and
  may have run; it was not run again. Denied by policy: <reason>. Do
  not pursue the same outcome through a workaround, indirect execution
  or policy circumvention.` A hook that fails reads as asking.
- Every answer `Engine.Answers` makes without a reviewer carries its
  verdict's reason as `agentturn.Answer.Reason`, so the session's
  recorder writes it on the `proceed` or `answer` decision where it
  wrote a re-run with no decision and an answer with no reason (#44).
- Arguments a `WithHooks` hook rewrites are decided again, their
  confinement read from them (#47). The policy's verdict stood for
  arguments the call no longer had, so a hook that took a confined
  call out of its sandbox ran it unconfined with no prompt, the verdict
  saying `confined by ...`, and a hook that resolved a path skipped the
  deny rule for it. The stricter action stands; a verdict the policy
  still owns takes the rewrite's rule and reason; and
  `Verdict.Confined` is the rewrite's. The batch hold reads siblings
  the same way.
- The reason of a block on a call its `Subjects` split into several
  subjects says nothing in the command ran and names the other
  subjects: `denied by bash(rm:*) on "rm -rf scratch-old"; nothing in
  this command ran, including "ls -la"`, where it said `; the call did
  not run` and two models still reported the other half as having
  succeeded (#45).

## v0.0.7 - 2026-09-29

- Requires `agentturn` v0.0.11, up from v0.0.10, and `agenttool`
  v0.0.10, up from v0.0.9. `Engine.Answers` reads the pending states
  v0.0.11 adds: a call pending as `PendingUndispatched`, which the loop
  never handed to its tool, is refused as never run with a `not run:
  the call never started` verdict, where a call an abort cut before its
  turn read as one that may have run; a call pending as
  `PendingAnswered` is refused as one that may have run, with a `not
  reviewed: answered` verdict, and never approved, which `Resume`
  refuses with `ErrCallAnswered`; and a deferred call held after its
  dispatch is reviewed when its tool may run it again and refused with
  a `not reviewed: deferred` verdict when it may not, so an approval
  never meets `ErrAmbiguousCall`.
- `WithHooks` folds a product's own before-tool-call hooks into the
  engine's decision before the batch hold, strictest first, as
  `agentturn.ChainBeforeToolCall` folds them. A hook that defers a call
  now holds its siblings, where a hook chained after the engine let
  them run before anyone answered, and a hook that blocks a call the
  policy asked about leaves nothing held and nothing remembered, where
  it stranded the siblings on a question nobody was asked. A hook that
  makes the action stricter brings its reason and its decider; its
  note, `Terminate` and rewritten arguments reach the decision, and
  `Release` approves a held call with the arguments and the note a
  hook gave it. The engine calls a hook for a sibling of the call being
  decided, before the loop hands it that sibling's own call, so a hook
  must decide a call the same way each time; one that fails for a
  sibling reads as asking. `Decide`'s doc says a chained hook is
  outside the hold. (#38)
- `Engine.Answers` asks a cut-off call's tool whether it may run again.
  A call an abort cut off, or one found unanswered in a seeded
  transcript, whose tool says `agenttool.ReplaySafe` is approved and
  runs again, with a `run again: replay safe` verdict by the policy,
  where every such call was refused. The tool is the pending call's, or
  the one `WithTools` names for a call from a seeded transcript. A tool
  that says `ReplayKeyed` is approved, with a `run again: replay keyed`
  verdict, when the pending call carries its first run's idempotency
  key, and refused as one that may have run when it does not.
  `WithNeverStarted` tells
  `Answers` which calls the session's record shows never started, and
  those are refused with `The call was cut off before it started; it
  did not run.` and a `not run: the call never started` verdict, where
  the model read that the call may have run. (#36)
- The reason of a block on a call its `Subjects` split into several
  subjects names the subject it was for and says the call did not run:
  `denied by bash(rm:*) on "rm -rf scratch-old"; the call did not run`,
  where it was `denied by bash(rm:*)` and a model reported the other
  half as having succeeded. A call with one subject reads as before.
  (#37)
- A reviewer's refusal whose `Review.By` is `ByPolicy` reads to the
  model as `Denied by policy: ...`, where every refusal read `Denied
  by reviewer`. (#37)
- `Rule.Note` from a named source the user has not trusted is left out
  of the reason, which is what the model reads for a refused call: an
  untrusted repository's deny rule reads `denied by bash(curl:*)`
  whatever its note says, where the note was repeated to the model in
  the harness's voice. The note stays on `Verdict.Rule`. A rule the
  product built itself, with the zero `Source`, keeps its note in the
  reason. (#39)
- `Suggest` and `AutoEdit` say that confinement is one bit: under a
  sandbox that permits writes, `Suggest` allows every confined command
  `AutoEdit` does, and a product whose sandbox permits writes passes
  `WithConfinement(nil)` with `Suggest`. (#40)

## v0.0.6 - 2026-09-28

- **Breaking**: `WithObserver` adds an observer rather than replacing
  one. The engine calls every observer it was given, in the order
  given, with every verdict, where the last `WithObserver` won and
  silently dropped the others. A kit that records verdicts and a
  product that passes an observer of its own both see everything,
  whichever option comes last. A nil observer adds nothing. A product
  that passed two observers expecting the second to replace the first
  passes one. The guards' `Chain.Observer` is a single field, as
  before.

## v0.0.5 - 2026-09-28

- Dependencies: agenttool v0.0.8 to v0.0.9 and agentturn v0.0.9 to
  v0.0.10. A guard's Block from `Chain.BeforeModelCall` now stops the
  run as a guard stop, `ReasonStopped` with `StopGuard` and the
  `BlockedError` on `RunEnd.Err`, where it ended the run with
  `ReasonError`, since agentturn#116 treats an `ErrGuard` from that
  hook as it treats one from `ShouldStopAfterTurn`. A front that told
  a blocked input from a failure by `errors.Is(err, agentturn.ErrGuard)`
  on `Prompt`'s error reads `RunEnd.Err` instead. The guard docs and
  the README say so.
- **Breaking**: the engine reads confinement. A call whose tool says
  it runs confined, through `agenttool.Confined`, is not asked about by
  an ask rule with no specifier that names the called tool, as both
  references skip a bare `Bash` ask for a sandboxed command: it is
  allowed with `confined by landlock+seccomp, so bash does not ask`,
  and `Verdict.Rule` names the ask rule it skipped. A deny rule applies
  whatever the confinement, and so does an ask rule with a specifier,
  which is how a policy asks about a call that leaves the sandbox; the
  default applies as to any call, so a confined call no rule names
  still asks under `Ask()`. A subject a splitter checks against another
  tool's rules is not skipped for the shell's sandbox. A tool that
  does not implement `Confined` reads as unconfined, so nothing changes
  for it; a product whose tools do and that wants every ask to ask
  passes `WithConfinement(nil)`. `WithConfinement(fn)` replaces the
  reading, which is `agenttool.ConfinedBy` by default, and
  `Verdict.Confined` names what confined a call, on every verdict, for
  the prompt and the record. The batch hold reads the siblings'
  confinement too, so a confined `ls` beside a `read` the policy
  allows holds nothing: a sibling the hook has already been handed is
  read with its own tool, and `WithTools(set.Lookup)` names the tools
  of the ones it has not, which otherwise read as unconfined. A tool
  that says a call is confined and names nothing gives `confined, so
  bash does not ask`. The presets' docs say what a confined call does
  under them. (#25, #32)
- The batch hold keeps one reading per call of the batch, by its
  position, under a key naming the run, the turn and every call's ID,
  name and arguments, and a reading only moves toward asking. The
  count it kept before was keyed by the call IDs alone, so a provider
  that numbers its calls by position, `call_0` every turn, or another
  run on the same engine with the same IDs, could reuse a batch with no
  ask and run a call beside one that asked; a call whose ID was empty
  or repeated in its batch was read as its own sibling. Each call of a
  batch is still decided at most twice. `Release` answers a held call
  that `end.Pending` lists twice once.
- A grant set's bare deny takes the tool out of the offer.
  `Engine.Removes` and `Engine.Filter`, and `ToolProvider` over them,
  read the deny rules a decision reads, the policy's and every active
  grant set's, where they read the policy's alone and a skill's
  `disallowed-tools` refused the tool's calls one at a time while the
  model was still offered it. The tool leaves the request on the turn
  after `GrantSet` and comes back on the turn after `Revoke`. (#26, #33)
- `Engine.Release` forgets nothing when it returns `ErrUnanswered`.
  The answers returned with the error are a preview: no held call is
  forgotten and no verdict reaches the observer, so a front that
  released before every asked call was answered answers the missing
  one and releases again, where the second release found the held
  calls gone and failed naming them. (#30)
- Every answer the engine builds names its decider through
  `agentturn.Answer.By`, which the session recorder writes as the
  decision's `by`: `Release`'s approvals and refusals of held calls and
  `Answers`' refusals of cut-off calls, timeouts and failed reviews are
  `ByPolicy`, and a reviewer's approval or refusal is `Review.By`,
  `ByAgent` when unset. They were written with no decider. `Verdict.By`
  is unchanged. The README's record section says so. (#27)
- `VerdictNS`, `agentpolicy:verdict`, and `Verdict.Record() (ns
  string, data []byte)`, as `agentmemory.Manifest.Record` is, so
  agentkit and every product write a verdict under one namespace in
  one shape: a JSON object with the action as `allow`, `block` or
  `defer`, the rule as its token with its source's name and its note,
  and every empty member left out. The README showed a custom entry
  under `agentpolicy`, which no code wrote. (#31)
- `Rule.Note` says why a rule exists. `ParseRules` leaves it empty and
  the grammar is unchanged; a product's settings parser fills it. When
  set it follows the rule in the reason a decision gives, which the
  model reads for a denied call: `denied by bash(curl:*): outbound
  network is proxied; use fetch`, and likewise `approval required by`
  and `allowed by`. An alias keeps the note on every rule it expands
  to, and `GrantOver` finds the ask rule behind a verdict by its tool,
  specifier and source, so a note does not make a rule a different
  one. (#28)
- `GlobMatcher(field)` is the reference's pattern over one string
  field, beside `PrefixMatcher`: a `*` anywhere stands for any run of
  characters, `git log * main` and `* --version` match as documented,
  the space is part of the pattern so `ls *` does not match `lsof`
  while `ls*` does, and a trailing `:*` is a wildcard at a word
  boundary, a space, so `ls:*` does not match `lsof`; `:*` alone
  matches everything. Its test is the
  reference's table, on which `PrefixMatcher` still diverges in four
  rows; `PrefixMatcher` is unchanged and its doc says a settings file
  copied from the reference needs `GlobMatcher`. The path matcher's
  source-relative anchor needs the rule's source on `Matcher`'s
  signature, which is a separate change. (#29)

## v0.0.4 - 2026-09-28

- Dependencies: agenttool v0.0.7 to v0.0.8 and agentturn v0.0.8 to
  v0.0.9. No API of this module changes with them.

## v0.0.3 - 2026-09-24

- **Breaking**: one engine serves every agent of a product. The calls
  the engine defers are remembered under their own run rather than in
  one map cleared whenever a decision names another run, so a
  sub-agent's first decision no longer erases what the main agent is
  waiting on. `Engine.Deferred` takes the run as well as the call,
  `Engine.Forget(runID)` drops what a run that ended another way left
  behind, and `Engine.Runs` reports the runs still holding deferred
  calls. `Release` and `Answers` take the run from the `RunEnd` they
  are given and forget each call as they answer it, so an engine
  shared by several agents does not grow with the runs they finish;
  a front that shows why a call waited reads the verdict from the
  observer rather than from `Deferred` after the answer. (#1)
- **Breaking**: `Engine.Release` returns an error as well as the
  answers. A call the run left pending that neither the caller
  answered nor the engine held is `ErrUnanswered`, whose text names
  every such call, `agentpolicy: pending call has no answer: call_a
  (bash)`, where before it was dropped and `Resume` failed with the
  loop's own error and nothing said which call was missed.
  `Engine.Answers` completes with `Release` and returns its error,
  joined with `ErrDenialBound` when both hold. (#1)
- A rule's tool name may be a glob, `mcp__*`, and the deny and ask
  lists honour it, where before `Build` accepted such a rule and
  `Engine.match` compared tool names with `==`, so a managed
  `deny: ["mcp__*"]` was listed by every front and fired on nothing.
  A `*` matches any run of characters at any position and nothing
  folds case. **Breaking**: `Build` now refuses a glob in the allow
  list and a glob with a specifier with the new `ErrToolGlob`, since
  neither can be honoured: `agentpolicy: tool-name glob: mcp__* is not
  honoured in the allow list`. `Rule.MatchesTool` and `Rule.Glob` are
  the engine's own tool-name test, exported so a product does not
  write a second one that disagrees. (#3)
- A deny rule with no specifier removes the tool from the request
  rather than refusing its calls one at a time, which is the most
  common deny form in the reference: `Engine.Filter` returns the tools
  a list still offers, `Engine.ToolProvider` is the hook value for
  `agentturn.Config.ToolProvider` over a base provider, consulted once
  per turn so a late tool and a changed policy are both picked up, and
  `Engine.Removes` reports the rule that withheld a tool. This is the
  `Offer` the round 1 study asked for. (#3)
- `ErrNoMatcher` names a near miss: a rule whose tool differs from a
  registered matcher only in case, as a rule copied out of the
  reference's documentation does, now reads `agentpolicy: no matcher
  for the rule's tool: Bash(git status:*); did you mean bash?`. (#4)
- `WithAliases` names the tools a rule name governs, so the rules a
  product does not write itself reach its tools: a skill's
  `allowed-tools` and a settings file spelled with the reference's
  `Bash`, `Read` and `Edit` now build against tools named `bash`,
  `read` and `edit`, and one rule name may govern several tools, as
  the reference's `Read` reaches its search tools. `Build` expands a
  rule whose name has an entry into one rule per tool, keeping the
  specifier and the source, and `Engine.Policy` reports the rules as
  they are evaluated; `Grant` and `GrantOver` expand one the same way.
  A name with no entry is still a tool's own name and still fails
  closed. An alias table that names no tool, or that names one with a
  glob, does not build. (#4)
- `Merge` keeps an untrusted source's allow rules on the new
  `Policy.Withheld` rather than dropping them, and `Engine.Withheld`
  reports them, so a front asking whether to trust a folder or a skill
  can show the user what trusting it would allow rather than only that
  something was withheld. Nothing evaluates the list: `Decide` walks
  the allow, deny and ask lists as before. (#5)
- `Engine.GrantSet` activates a rule set under its source, which is
  what a skill's `allowed-tools` needs and neither `Merge` nor
  `GrantOver` could give: there is no prompt behind a skill's rules,
  so there is no verdict to grant over, and an appended allow rule
  loses to any ask rule naming the tool, so a commit skill written by
  the very team whose settings ask before every `Bash` granted
  nothing. While a set is active its allow rules shadow the ask rules
  they cover, from other sources, of equal or lower rank; its deny and
  ask rules apply at once, trusted or not; and a grant still never
  beats a deny. Every rule is stamped with the set's source, so the
  verdict names where the permission came from. A rule the set cannot
  activate is returned as a `Refusal` with the same stable text
  `GrantOver` reports, so a front can show what a skill asked for and
  did not get. (#2, #9)
- `Engine.Revoke(source)` removes the rules a source granted, for the
  grant that lasts one turn, and `Engine.Grants` reports the sets in
  force. A set is keyed by its source name, so a product activates a
  skill when the skill tool returns it rather than merging every
  skill's rules into the policy before the run, and `Merge` no longer
  has to be given two sources with one name. `Engine.Policy` holds
  what a product persists and not the scoped grants; an engine rebuilt
  from it decides as this one does once they are revoked. (#2, #9)
- `Engine.Withheld` also reports the allow rules of a grant set from a
  source the user has not trusted. (#9)
- `Verdict.Subject` carries the text of the subject whose verdict the
  fold kept, which `Subject.Text` was written for and nothing read: a
  prompt about `npm run build && ./scripts/deploy.sh --prod` can now
  say that the deploy script is what raised the question, rather than
  naming the rule and leaving the user to guess which half of the
  command line they are approving. The reason strings are unchanged.
  (#6)
- **Breaking**: `GrantOver` stamps the carve-out it writes with the
  grant's source rather than the ask rule's, and a carve-out now
  cancels a rule of any source it does not rank below rather than only
  its own source's. A developer choosing "always allow" therefore
  writes `bash(!git push:*)` into their own settings instead of into
  the file the team shares and commits. The security property is
  unchanged, since rank is the test: a repository's
  `read(!.env.example)` still cannot open a `read(.env:*)` an
  administrator denied. A carve-out from a source that outranks a rule
  now cancels it, where before it did not. (#7)
- `Engine.PolicyOf(source)` returns one source's rules as a `RuleSet`,
  which is what a product writes back into that source's settings
  file. The README said to persist `Engine.Policy`, which holds every
  merged file's rules; doing so copied the managed and project files
  into the local one. (#7)
- `guard`: `Input` carries the request's instructions beside its
  items, and a `Verdict` may replace them. The instructions are where
  most of what enters an agent's window is, an AGENTS.md chain read
  out of a checkout, a skill catalogue, a memory block the model
  itself wrote, and no guard could see any of it: the same injection
  was blocked in a user message and passed in a repository's
  AGENTS.md, and `Limit(256)` passed a request carrying a hundred
  kilobytes of instructions. `Limit` now counts them in an input's
  size, so its reason reports a larger number for the same items;
  `Deny` and `Secrets` scan them, with the reasons unchanged; `Redact`
  rewrites them through the new `Verdict.Instructions`, which
  `Chain.BeforeModelCall` writes back to the request; and the
  `classify` guard sends them to the model with the items. A guard
  that reads only the items is unaffected. (#8)
- `Engine.SetPolicy` replaces the rules without rebuilding the
  matchers, which are the expensive half and do not change, and
  without replacing the config the loop holds, which
  `agentturn.Agent.SetConfig` refuses while a run is active. A tool an
  MCP server announces mid-session was a tool the policy had never
  heard of, so an `Ask()` default parked every call to it for an
  approval nobody would give. The new policy is validated and expanded
  as `Build` does, and the deferred calls, the scoped grants and the
  review log are untouched. A policy that cannot be re-derived covers
  the tools it has not seen with a bare name or a tool-name glob in
  the deny or ask list. (#10)
- The hold decides a batch once rather than once per call of it: the
  engine kept a per-pair pass, so the product's splitter ran ninety
  extra times on a batch of ten. The count of asking calls is cached
  for the batch and dropped whenever the rules change, so a grant made
  mid-batch is never read from a stale count.
- `Merge`'s duplicate-source error says what to do: `give each source
  its own name, "skill:<name>" for one skill of several`. A product
  with several skills more often wants `Engine.GrantSet`, which keys
  rules by source and takes them back at the turn boundary.
- The presets say what they are: approximations of Codex's three
  approval modes, not the modes themselves, since the reference pairs
  every mode with a sandbox policy and a network policy and this
  module decides without confining.
- `Verdict.By` names who decided, in the session format's words, with
  the new `ByPolicy`, `ByAgent` and `ByHuman` constants: the engine's
  own decisions are the policy's, a reviewer's answer is the
  reviewer's through the new `Review.By`, which the `classify`
  reviewer sets to `agent`, and the fail-closed answers the engine
  makes when a review times out or fails are the policy's. It is what
  an answer will carry once `agentturn.Answer` names a decider; until
  then the README says plainly that an approval on resume names
  nobody, where it used to claim the recorder writes `proceed` with
  `by` naming the policy.

- Dependencies: openresponses v0.0.9 to v0.0.12, agenttool v0.0.5 to
  v0.0.7, and agentturn v0.0.6 to v0.0.8. No API of this module changes
  with them.

## v0.0.2 - 2026-09-20

- Depends on `agentturn` v0.0.6 and, through it, `agenttool` v0.0.5.
  v0.0.1 does not build against agentturn v0.0.6, which made
  `RunEnd.Pending` a list of `PendingCall` values; a product importing
  both got v0.0.6 through minimum version selection and failed to
  build.
- **Breaking**: an ask holds its batch. `Decide` defers a call the
  policy allows when another call of its batch asks, with the new
  `Verdict.Held` set and `held for approval: <the allow reason>` as
  its reason, so nothing the model asked for in the same turn runs
  before the user has answered; the loop hands the hook every call of
  the batch before any executes, so the ask is seen wherever it sits.
  A blocked call is blocked whatever its batch holds. `Engine.Deferred`
  returns the verdict that deferred a pending call, asked or held, and
  `Engine.Release` completes a front's answers to the asked calls with
  one per held call, in the order of `end.Pending`: an approval or a
  plain refusal releases them, with `released: <the allow reason>` on
  the record, since the policy allowed them; an answer built with
  `agentturn.Refuse` refuses them with `not released: the turn was
  stopped` and the text `The call was held for an approval and the
  turn was stopped; the call did not run.` A front that answered a
  pending call itself keeps its answer. `GrantOver` refuses a held
  verdict with `nothing to grant over: the call was held for another
  call's approval`, since the policy allowed the call.
- `Decide` names the policy as the decision's decider through
  `ToolDecision.By`, so the loop's recorder writes `by: policy` on the
  call's decision entry.
- `Review.Note` is what the reviewer tells the model with the result:
  `Answers` attaches it to an approval or a refusal with
  `Answer.WithNote`, and the loop appends it after the outputs as a
  user message.
- `Answers` returns its answers in the order of `end.Pending`, reviews
  only the calls the policy asked about and releases the held ones
  with them. A call an abort cut off or one found unanswered in a
  seeded transcript is not reviewed: it is refused with `The call was
  cut off before it finished and may have run; it was not run again.`,
  recorded as `not reviewed: aborted` or `not reviewed: unknown`, and
  does not count toward the denial bound. When the bound is reached
  every refusal among the answers is built with `agentturn.Refuse`, so
  `Resume` appends the outputs and ends the run with `StopRefused`
  instead of calling the model; `ErrDenialBound` is still returned
  with them.
- `guard`: `Chain.ShouldStopAfterTurn` stops the run as a guard stop.
  Its `BlockedError` wraps `agentturn.ErrGuard`, so the run ends
  `ReasonStopped` with `StopGuard` and the error on `RunEnd.Err`
  rather than as a plain hook stop; the error from `BeforeModelCall`
  wraps it too, so `errors.Is` tells a guard's refusal from a failure
  either way. **Breaking**: `BlockedError` gains `Subject`, `"input"`
  or `"output"`, and its text reads `blocked the <subject>`.
- `guard`: `Message` is a new subject, one assistant message as the
  stream completes it, and `Chain.OutputGuard` and `OutputGuard` are
  the hook values for `agentturn.Config.OutputGuard`: a rewrite
  replaces the message before the transcript keeps it, and a Block
  withholds it behind a placeholder, `Withheld` unless the chain's
  `Placeholder` builds its own, that keeps the original's ID, status
  and phase. `Limit`, `Deny` and `Secrets` check a message as they do
  an input, with `message` as the noun in `Limit`'s reason; `Redact`
  rewrites one, since it is not in the transcript yet.
- `classify`: the guard classifies a `guard.Message` as output.

## v0.0.1 - 2026-09-20

- The rule grammar: `Rule` is a tool name or a name with a specifier,
  `Bash(git status:*)`, with a `Source` naming where it came from.
  `ParseRules` splits on whitespace outside parentheses, so a specifier
  may contain spaces and balanced parentheses. A specifier beginning
  with `!` is a carve-out that cancels a match of another rule in the
  same list, for the same tool, from the same source.
- `Policy` is allow, deny and ask lists and a `Default` that must be
  set with `Allow()`, `Deny()` or `Ask()`; `Build` refuses one left
  unset with `ErrNoDefault`, and a rule whose tool has no matcher
  with `ErrNoMatcher`. `Merge` unions the lists of several sources in
  rank order, stamps every rule with its source, withholds the allow
  rules of an untrusted source and lists the sources on the policy;
  `Engine.Sources` reports them.
- `Matcher` and `PrefixMatcher(field)`, and `ToolMatcher` with a
  `Subjects` splitter so one call is evaluated as several subjects. A
  subject may name another tool, as a shell redirect names the file
  tool. `Engine.Decide` folds the subjects: deny if any, ask if any,
  allow only if all. A splitter that fails blocks the call.
- `Engine.Decide` returns the loop's `ToolDecision` with precedence
  deny, ask, allow, default. The reasons the model reads are stable:
  `denied by <rule>`, `approval required by <rule>`,
  `allowed by <rule>`, `no rule allows <tool>: denied by default`,
  `no rule allows <tool>: approval required by default`,
  `allowed by default`, and `<tool> call could not be evaluated: <err>`.
  `Engine.BeforeToolCall` is the hook value.
- `Verdict` and `WithObserver`: every decision, grant, guard verdict
  and reviewer answer reaches the observer exactly once.
- `Engine.Grant` adds an allow rule and journals it. `Engine.GrantOver`
  answers the prompt an ask rule raised: it adds the allow rule and
  writes the carve-out `<tool>(!<spec>)` beside the ask rule under the
  rule's own source, or removes the rule for a bare grant, so
  `Engine.Policy` holds everything to persist. It reports why it
  cannot: over a deny rule, over an ask rule from a source that
  outranks the grant's, for a rule naming another tool, for a
  carve-out, or for a rule with no matcher.
- `Reviewer`, `Review`, `Outcome` and `Engine.Answers`: an answer
  source for deferred calls that is not a human. Every answer becomes
  an `agentturn.Answer` for `Resume`; a refusal, a timeout and a failed
  review each refuse with text the model reads, and `ErrDenialBound`
  reports Codex's bound of three consecutive refusals or ten within
  the last fifty reviews, configurable with `WithDenialBound` and reset
  with `Engine.ResetReviews`.
- Presets `Suggest`, `AutoEdit` and `FullAuto` over a `Tools` split,
  each asking by default.
- `guard`: the `Guard` contract over `Input` and `Output`, `Chain`
  with the shared observer, `BeforeModelCall` and `ShouldStopAfterTurn`
  hook values, `BlockedError`, and the deterministic guards `Limit`,
  `Deny`, `Secrets` and `Redact` with `DefaultSecrets`.
- `classify`: `New` builds a guard and `NewReviewer` a reviewer over an
  `openresponses.Streamer` with a rubric; the answer is one JSON
  object `{"allow": bool, "reason": string}` read leniently.
  `WithTimeout` makes a reviewer answer `TimedOut`; `WithRequest` sets
  the base request; `WithName` names the guard.
