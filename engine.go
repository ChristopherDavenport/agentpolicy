package agentpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/ChristopherDavenport/agenttool"
	"github.com/ChristopherDavenport/agentturn"
	"github.com/ChristopherDavenport/openresponses"
)

// Errors returned by [Build] and the grants. Every error the package
// produces begins with "agentpolicy:".
var (
	// ErrNoDefault is returned when the policy's Default was left unset.
	ErrNoDefault = errors.New("agentpolicy: policy default is not set; use Allow(), Deny() or Ask()")
	// ErrNoMatcher is returned when a rule has a specifier and its tool
	// has no matcher, so the rule could never match. The error names
	// the rule.
	ErrNoMatcher = errors.New("agentpolicy: no matcher for the rule's tool")
	// ErrToolGlob is returned for a rule whose tool name is a glob that
	// the engine will not honour: one in the allow list other than a
	// server glob, "mcp__S__*" ([Rule.ServerGlob]), and one with a
	// specifier, which names no matcher. The error names the rule.
	ErrToolGlob = errors.New("agentpolicy: tool-name glob")
	// ErrDefaultNote is returned for an allow default with a note
	// ([Default.WithNote]): no reason cites an allow default's note,
	// so the model would never read it.
	ErrDefaultNote = errors.New("agentpolicy: an allow default takes no note")
)

// Allowed is what allowed one part of a call: see [Verdict.AllowedBy].
type Allowed struct {
	// Rule is the rule, and nil when no rule names the part and the policy's
	// default allowed it. A person's "yes, always" allows as a rule does: the
	// rule is the one [Engine.Grant] or [Engine.GrantSet] added, and its
	// Source is the grant's, by which a host knows its own.
	Rule *Rule
	// Confined is set when Rule is no allow rule but a bare ask, which did not
	// ask because the call runs confined ([WithConfinement]).
	Confined bool
}

// Verdict is what was decided and why, for recording: the engine's
// decision on a call, a hold and its release, a grant, a guard's
// verdict on content, or a reviewer's answer to a deferred call. The
// loop's recorder writes the decision the hook returned as the call's
// decision entry; the verdict carries what that entry cannot, the rule
// above all, and a product writes it beside the decision as a custom
// entry under agentpolicy.
type Verdict struct {
	RunID string
	Turn  int
	// CallID and Tool name the call decided. They are empty for a
	// content verdict; a grant names the rule's tool.
	CallID string
	Tool   string
	// Guard names the guard that decided content; empty otherwise.
	Guard string
	// Action is Allow, Block or Defer.
	Action agentturn.ToolAction
	// Rule is the rule that fired, or the rule granted. On a call
	// allowed because it runs confined it is the ask rule the
	// confinement skipped. It is nil when the default applied and for a
	// guard's or a reviewer's verdict.
	Rule *Rule
	// Hooked is set when a hook of the host's made the action or a part of
	// it: a [WithHooks] hook that blocked the call or asked about it, in the
	// place of the policy or, with Rule still the policy's, beside it, or a
	// [WithAnsweringHooks] hook that allowed it. No grant answers a hook's
	// ask, so a front offers one only for a Defer without it. A person's or a
	// reviewer's answer clears it, as it does Rule. It is not on the record:
	// a held call released after a restart does not say it.
	Hooked bool
	// AllowedBy says what allowed each part of a call the policy itself
	// allowed: one for every subject its splitter gave, in their order, and
	// one for a call that is not split. Rule names the rule of one part, the
	// first, so of `cat a | python b` it may say bash(cat:*) while the default
	// allowed the rest; a reader that asks whether a rule covers the whole
	// call asks this. A constraint allows nothing and has none here.
	//
	// It is set on an Allow, and on the Defer of a call the policy allowed and
	// holds (Held) and the release of one. It is nil whenever something else
	// decided the call or its action: a hook that made it stricter, an
	// answering hook, a reviewer, a person, an approval for one use, an answer
	// that stopped the turn; and on every verdict that decides no call, a
	// grant's among them. It is not on the record, as Hooked is not, so the
	// release of a held call after a restart has none. Nil on an Allow
	// therefore never says that a rule covers the call.
	// The engine keeps the slice and gives it to every observer: it is to be
	// read and not written to.
	AllowedBy []Allowed
	// Reason is the stable text behind the action, the same text the
	// model reads when the action blocks a call.
	Reason string
	// By names who decided, in the session format's words: [ByPolicy]
	// for a rule the engine evaluated on its own, [ByAgent] for a
	// reviewer that is a model, [ByHuman] for a person a front asked.
	// It is what a product writes as the decision's decider when it
	// records the verdict, and it is empty for a guard's verdict,
	// whose decider is the guard that Guard names.
	By string
	// JudgedBy is where the reviewer's judgement of the call can be read,
	// as it gave it ([Review.JudgedBy]), on whatever verdict its answer
	// led to, a person's after it included. It is empty for a call no
	// reviewer judged and for a reviewer that gives no such reference.
	JudgedBy string
	// AtBound is set on the verdict of a call the [WithReviewer] reviewer
	// did not settle because the conversation's [DenialBound] is reached:
	// a Defer, for the person, or a Block when nobody is there. It is how
	// a host learns of the bound.
	AtBound bool
	// Held is set on a Defer for a call the policy allowed but holds
	// because another call of its batch asks, and on the verdict that
	// releases or refuses it once the ask is answered.
	Held bool
	// Subject is the Text of the subject whose verdict the fold kept,
	// the half of a compound command that raised the question, as the
	// tool's Subjects splitter wrote it: a prompt says which part of a
	// command line it is asking about with it, and the reason names
	// the rule, the two read together. It is empty for a call no
	// splitter split, since the splitter is what writes the text, and
	// for a splitter that writes none.
	Subject string
	// Confined names what confines the call, as the tool's
	// agenttool.Confined reported it, "landlock+seccomp",
	// "container:agent-sandbox", when the tool says the call runs
	// confined, whatever the action: a prompt shows it beside the
	// question, and on an Allow it says why nobody was asked. It is
	// empty for a call that is not confined and for a tool that says it
	// is and names nothing.
	Confined string
	// Quarantined is the items an input guard quarantined
	// (guard.Verdict.Quarantine), on its allow, or named in a quarantine
	// that was refused, on the block that reports it; nil otherwise.
	// The record names each by reference, never by its content.
	Quarantined openresponses.Items
	// Grant says what a grant or a revocation did, so a reader of the
	// record rebuilds the grants in force from it without parsing
	// Reason: [KindGrant] for [Engine.Grant], [KindGrantOver] for
	// [Engine.GrantOver], [KindApproveOnce] for [Engine.ApproveOnce],
	// [KindActivate] for an [Engine.GrantSet] activation, [KindGrantSet] for a rule it granted or refused, [KindRevoke] for [Engine.Revoke],
	// [KindRevokeScope] for [Engine.RevokeScope] and [KindReplace] for
	// [Engine.SetPolicy]. It is empty for every other verdict.
	Grant GrantKind
	// Source names the source a grant or a revocation names: the
	// source a grant's rule or a grant set was made under, which is
	// also the rule's, or the source whose set a revocation removed. It
	// is empty on a scope's revocation, for a source with no name, and
	// on every verdict that is no grant's or revocation's, whose rule
	// names its own source.
	Source string
	// Scope is the grant scope a grant set was activated or refused
	// under, a revocation removed under or one call was approved under,
	// see [ContextWithGrantScope].
	// It is empty for the unscoped scope, and on a grant and a grant
	// over, which change the policy and so no scope limits.
	Scope string
	// Set is, on an activation ([KindActivate]), the set as
	// [Engine.GrantSet] kept it, its source stamped on every rule: the
	// allow rules it granted, none for an untrusted source, and the deny
	// and ask rules it applies. It replaces any set of its source under
	// Scope, so a reader rebuilds the sets in force from the activations
	// and revocations alone. It is nil on every other verdict.
	Set *RuleSet
	// Refused is, on an activation, the rules the set asked for and
	// [Engine.GrantSet] did not keep, each with its reason, the withheld
	// allow rules of an untrusted source among them; nil otherwise.
	Refused []Refusal
	// Over is, on a grant over, the ask rule the grant answered, with its
	// source, set on the one rule of the grant's expansion that names the
	// ask rule's tool: [Engine.GrantOver] removed that ask rule when the
	// rule is bare and appended its carve-out otherwise. The other rules
	// of the expansion were granted beside it and leave Over nil.
	Over *Rule
	// Policy is, on a replacement ([KindReplace]), the policy
	// [Engine.SetPolicy] put in force, expanded through the aliases;
	// nil on every other verdict. Every observer is handed the same
	// copy, and the engine keeps none of it, so an observer reads it
	// and must not modify it.
	Policy *Policy
}

// GrantKind names what a grant or a revocation verdict did, as
// [Verdict.Grant] and the record's grant member carry it.
type GrantKind string

// The kinds of grant and revocation, in the record's words.
const (
	// KindGrant is an "always allow" [Engine.Grant] added.
	KindGrant GrantKind = "grant"
	// KindGrantOver is an "always allow" [Engine.GrantOver] added over
	// the verdict that deferred a call.
	KindGrantOver GrantKind = "grant_over"
	// KindApproveOnce is one call [Engine.ApproveOnce] approved, named
	// by [Verdict.CallID]. It adds no rule.
	KindApproveOnce GrantKind = "approve_once"
	// KindGrantSet is a rule [Engine.GrantSet] granted or refused.
	KindGrantSet GrantKind = "grant_set"
	// KindActivate is a set [Engine.GrantSet] activated, as a whole:
	// [Verdict.Set] and [Verdict.Refused] say what it kept and refused.
	KindActivate GrantKind = "activate"
	// KindRevoke is a set [Engine.Revoke] removed.
	KindRevoke GrantKind = "revoke"
	// KindRevokeScope is the sets of a scope [Engine.RevokeScope]
	// removed.
	KindRevokeScope GrantKind = "revoke_scope"
	// KindReplace is a policy [Engine.SetPolicy] put in force:
	// [Verdict.Policy] says what it is.
	KindReplace GrantKind = "replace"
)

// Option configures an [Engine].
type Option func(*Engine)

// WithObserver registers fn to receive every verdict the engine
// produces: each decision, each grant and each reviewer answer, exactly
// once, outside the engine's lock. A hook cannot append to the
// transcript, so this is how a verdict reaches the session.
//
// The verdicts of rule changes, grants, activations, revocations and
// replacements of the policy, are reported in the order the changes
// took effect, whatever calls change the rules at the same time. A
// change made while another's verdicts are being reported, by another
// goroutine, is reported after them by the caller already reporting,
// on that caller's goroutine, and the call that made it returns once
// they are reported. A decision's verdict is reported after those of
// every change made before the decision read the rules, so a reader
// of the record takes it as made under them. A rule change's verdict
// comes with a context that keeps the values of the one the change was
// made with, its grant scope among them, is detached from its
// cancellation and deadline, and is marked as this engine's report: an
// observer that changes the rules or decides a call passes that
// context on, and its change is then queued behind the verdict it is
// handling and reported after it returns, without waiting on itself.
// Every other verdict's context is marked the same way, so an observer
// that holds a lock of its own and changes the rules on a decision
// does not wait on another goroutine's report, which may be waiting on
// that lock; the change may then reach the observers after the call
// returns. An observer that makes such a call with a context of its
// own may wait on a report it is part of, forever. An observer that panics on one
// does not keep the others from any observer; the panic is raised
// again once the queue is reported.
//
// Each WithObserver adds an observer rather than replacing one, and
// the observers are called in the order they were given, each with
// every verdict. A kit that records verdicts and a product that passes
// an observer of its own therefore both see everything, whichever
// option comes last. A nil fn adds nothing.
func WithObserver(fn func(context.Context, Verdict)) Option {
	return func(e *Engine) {
		if fn != nil {
			e.observers = append(e.observers, fn)
		}
	}
}

// WithAliases names the tools a rule name governs, for the rules a
// product does not write itself: a settings file copied out of the
// reference's documentation, and a skill's allowed-tools, are spelled
// with the reference's tool names, "Bash", "Read", "Edit", and a
// product's tools are named whatever the product named them. The
// reference also has one rule name govern several tools, Read reaching
// its search tools as well as its file one, which nothing else here
// can express.
//
//	agentpolicy.WithAliases(map[string][]string{
//		"Bash": {"bash"},
//		"Read": {"read", "grep", "glob"},
//		"Edit": {"edit", "write"},
//	})
//
// [Build] expands a rule whose name has an entry into one rule per
// tool it names, keeping the specifier, the source and the note, so the
// expansion happens once, where the matchers already are, and
// [Engine.Policy] reports the rules as they are evaluated. A name with
// no entry is a tool's own name and still fails closed: a rule with a
// specifier for a tool with no matcher does not build. Expansion is
// one level: a tool an alias names is not itself expanded. Nothing
// folds case, and an entry that names no tool does not build.
func WithAliases(aliases map[string][]string) Option {
	return func(e *Engine) { e.aliases = aliases }
}

// WithConfinement replaces how the engine reads whether a call runs
// confined, which is agenttool.ConfinedBy over the call's tool and
// arguments by default. A call that runs confined is not asked about
// by an ask rule with no specifier that names the called tool, as both
// references skip a bare Bash ask for a sandboxed command: it is
// allowed, with a reason naming what confined it and the rule it
// skipped. A deny rule applies whatever the confinement, and so does
// an ask rule with a specifier, which is how a policy still asks about
// a call that leaves the sandbox, bash(sandbox:escalated) for a tool
// whose escape hatch is an argument. The default applies as it does to
// any call no rule names: a confined call to a tool no rule names
// still asks under an Ask() default.
//
// A tool that does not implement agenttool.Confined reads as
// unconfined, and so does a call whose tool the loop could not
// resolve, since the safe mistake is to ask. The annotations are never
// read this way: a server's hints are not the tool's own claim. nil
// turns the reading off, so every ask rule asks.
func WithConfinement(fn func(ctx context.Context, tool agenttool.Tool, args json.RawMessage) (bool, string)) Option {
	return func(e *Engine) { e.confine = fn }
}

// WithTools names the tools the engine reads confinement from for the
// other calls of a batch. The hook is handed its own call's tool, not
// its siblings', and whether a call is held depends on whether a
// sibling asks, which depends on whether the sibling runs confined.
// agenttool.Set's Lookup is the usual value.
//
// Without it the engine knows a sibling's tool once the loop has
// handed it that sibling's own call, which it does in the model's
// order: a sibling decided earlier in the batch is read as it was
// decided, and one later in the batch reads as unconfined, so a call
// before a confined command that a bare ask rule names is held for it,
// and [Engine.Release] with no answers releases it.
//
// The lookup must resolve a name to the tool the loop runs for it; a
// sibling read as confined through a tool the loop does not run is
// read as not asking until its own call is decided. [Engine.Answers]
// reads it too, for the tool of a call found in a seeded transcript,
// which the loop does not name: to ask whether a cut-off call may run
// again, and to tell whose to answer a deferred one is. So do
// [Engine.Release] and [Engine.Reopen], which read a waiting call's facts
// claim again and refuse the call when they cannot find its tool.
//
// The lookup is given the tool's name alone, so one engine shared by
// runs whose tool lists differ reads one list for all of them;
// [WithToolsFor] gives it the decision's context as well.
func WithTools(lookup func(name string) (agenttool.Tool, bool)) Option {
	return func(e *Engine) {
		if lookup == nil {
			e.lookup = nil
			return
		}
		e.lookup = func(_ context.Context, name string) (agenttool.Tool, bool) { return lookup(name) }
	}
}

// WithToolsFor is [WithTools] with the context of the decision, so a
// lookup answers for the run whose batch is decided: the context is
// the hook's for a sibling, which carries the run's ID
// (agentturn.RunIDFromContext), and [Engine.Answers]' for a pending
// call, carrying the ended run's ID when the caller's context carries
// none. An engine shared by concurrent runs whose tool lists differ
// answers per run through it; a lookup that ignores the context is
// WithTools.
func WithToolsFor(lookup func(ctx context.Context, name string) (agenttool.Tool, bool)) Option {
	return func(e *Engine) { e.lookup = lookup }
}

// WithHooks folds these hooks' decisions into the engine's, before the
// batch hold, so a hook's ask holds the rest of the batch as a rule's
// does, and a hook's block leaves nothing held for it. A product's own
// before-tool-call hooks belong here rather than chained after the
// engine with agentturn.ChainBeforeToolCall: a chained hook is outside
// the hold, so a call it defers lets its siblings run before anyone
// answers, and a call it blocks strands the siblings the engine held
// for it.
//
// The fold is agentturn.ChainBeforeToolCall's, with the engine's
// decision first: the strictest action wins, Block over Defer over
// Allow, a block ends the fold, and a hook that makes the action
// stricter brings its reason, its decider, By, with ByPolicy for an
// empty one, and its Subject; the verdict then has no Rule. A hook that
// defers a call the verdict already defers leaves its action, rule and
// decider, and adds what it says: a reason the verdict's does not
// already hold continues it after "; ", and its Subject is the
// verdict's when the verdict has none, so the person asked reads the
// hook's why beside the rule's. When the hooks that defer a call leave it
// with no reason, or with the policy's alone, the engine says so in their
// place: "approval required by a hook of the host". That differs from
// agentturn.ChainBeforeToolCall, which keeps the first reason of equal
// actions. The first note stands, Terminate is set when any hook sets it, and arguments a
// hook rewrites are passed to the hooks after it and are what the call
// runs with, a held call's included when [Engine.Release] releases it.
// Rewritten arguments are decided again, their confinement read from
// them: the stricter of the two actions stands, a verdict the policy
// still owns takes the rewrite's rule and reason, and
// Verdict.Confined is the rewrite's, so a hook that takes a call out
// of its sandbox is asked about and the verdict does not say it ran
// confined.
// The first error fails the call's decision, and the turn with it.
//
// The engine reads a call's siblings to decide whether to hold it, so
// a hook is called for a sibling of the call being decided, before the
// loop hands the hook that sibling's own call, with the sibling's
// batch position and the tool [WithTools] names. A hook must therefore
// decide a call the same way however often it is asked, and one that
// fails for a sibling reads as asking, so the call is held, and is
// asked again for that sibling by the next call of the batch. A
// sibling's reading is kept for the batch, and is the call's own
// decision when the loop hands the same call with the same tool, so
// each hook runs once per call of a batch; a sibling read with no tool,
// [WithTools] naming none, or another tool, is decided again, and so is a
// call that would run when the rules changed while it was decided. A hook
// that asks someone is then called again, and only then; a hook that calls
// [Engine.SetPolicy] each time has the call blocked. Each
// WithHooks adds its hooks after those already given; a nil hook adds
// nothing.
func WithHooks(fns ...func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error)) Option {
	return func(e *Engine) {
		for _, fn := range fns {
			if fn != nil {
				e.hooks = append(e.hooks, fn)
			}
		}
	}
}

// WithFacts has the engine split a call by its tool's facts claim,
// agenttool.Factual, when the host registered no [Subjects] splitter
// for the tool, which is the default; it undoes [WithoutFacts]. Each
// claimed call of the called tool is an ordinary subject with the
// claim's text. A claimed call naming another tool borrows none of
// that tool's allows: it is decided as an unknown tool, "claim of
// <other> by <tool>", so the default decides it, and held to the tool
// it names as a constraint, so a tool an MCP server adds later that
// claims, accurately, to read .env is denied by read(.env) without a
// splitter written for it, while allow read does not allow it. Absent calls
// are the call itself; a claim of no calls, or an error, blocks the
// call as a failed splitter does, with the reason "<tool> call could
// not be evaluated: <error>".
//
// Facts that are hints (agenttool.Facts.Hint), from a source the host
// does not trust, are constraints put after the call itself: they can
// make the call stricter and never decide it, and their rewrite is
// never taken. A claim's rewrite is what the call runs with: it is
// decided again as a hook's rewrite is, on the claim's subjects with
// its own confinement, the stricter action standing, and it is the
// decision's Args, handed to the [WithHooks] hooks, and what a held
// call is released with. A claim is asked under the decision's context
// and kept for its batch, so the hold and the call's own decision read
// one claim, asked once per call per batch for the tool [WithTools]
// names; a claim that failed is not kept, though the block it made is
// kept for the batch as a failed splitter's is (see [Engine.Decide]),
// unless it failed while the decision's context was done, and then the
// claim is asked again. A registered splitter is
// the host's override, and the claim is not read for its tool.
func WithFacts() Option {
	return func(e *Engine) { e.noFacts = false }
}

// WithoutFacts turns claim reading off: a call whose tool has no
// [Subjects] splitter is the one subject of its own arguments, whatever
// its tool claims, as before claims were read.
func WithoutFacts() Option {
	return func(e *Engine) { e.noFacts = true }
}

// WithConstraints registers constraint sources: functions from a call,
// under the decision's context, to subjects the call is held to besides
// its own. The engine calls each for every call it decides or reads as
// a sibling, after the call's own split (its splitter's subjects, or
// the call itself), with the arguments being decided, a hook's rewrite
// included, and adds what it returns as constraints, whatever
// Subject.Constrain says: each is held to its tool's deny and ask rules
// alone, so a source can block or defer a call and never allow it.
//
// It is how a host holds every call to state it keeps about the
// conversation, a tool added later included, which no per-tool
// [Subjects] splitter can: "untrusted content is in context" as a
// subject {Tool: "tainted"} under ask tainted, kept by the host under
// [GrantScopeFromContext] and set from what a tool's agenttool.Flow says
// it reads. The library ships the seam; the host keeps the state.
//
// A source that fails blocks the call as a failed splitter does, with
// the reason "<tool> call could not be evaluated: <error>", and a
// sibling it fails for reads as that block, holding nothing beside it,
// since nobody is asked about a blocked call; only a failure while the
// decision's context is done reads as asking. Its subjects are part of the
// call's reading, kept for the batch as a splitter's are, so a source
// is asked at most once per call of a batch when the reading is reused
// (see [WithHooks]). Each WithConstraints adds its sources after those
// already given; a nil source adds nothing.
func WithConstraints(fns ...func(context.Context, agentturn.ToolCallInfo) ([]Subject, error)) Option {
	return func(e *Engine) {
		for _, fn := range fns {
			if fn != nil {
				e.constraints = append(e.constraints, fn)
			}
		}
	}
}

// WithAnsweringHooks registers hooks that may answer the policy's own
// ask, as the reference agent's PreToolUse hook skips its permission
// prompt by allowing a call. When the fold of the policy and the
// [WithHooks] hooks stands at a defer the policy raised, by an ask rule
// or the default, the answering hooks are asked in order, and the first
// that allows the call replaces the defer: the verdict then has no
// Rule, the hook's reason and decider, By, ByPolicy for an empty one,
// and keeps the Subject the policy deferred on. Its Note is the
// decision's when no hook gave one.
//
// An answering hook answers and never rewrites: its Args and Terminate
// are ignored, and so is anything but an allow, so it can only lift an
// ask. It is not asked about a call the fold blocks, nor about one an
// ordinary hook deferred, whether that hook raised the defer or
// deferred a call the policy already deferred, since the host's own
// hooks asking is not the policy's question to answer. Nor is it asked
// when a constraint defers the call, as ask tainted does over a
// [WithConstraints] subject, which holds the call to another tool's
// question, or when an ask rule of a source that outranks the host's
// own, rank above 0, defers it, as a managed settings file's does: the
// host's hook answers no more than the host's own grant could. A call
// it allows is still held when another call of its batch asks, as any
// allowed call is: it never runs beside an ask. Its error fails the call's
// decision as a [WithHooks] hook's does, and it is called for a sibling
// as one is. Each WithAnsweringHooks adds its hooks after those already
// given; a nil hook adds nothing.
//
// An answering hook is a rule: [Engine.Would] runs it, and its answers
// are not counted. A judge that may refuse, that costs a model call or
// that may fail is a [WithReviewer] reviewer, asked after these about
// the asks they leave.
func WithAnsweringHooks(fns ...func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error)) Option {
	return func(e *Engine) {
		for _, fn := range fns {
			if fn != nil {
				e.answerers = append(e.answerers, fn)
			}
		}
	}
}

// Engine is the runtime form of a [Policy]: the policy in force, the
// matchers it is evaluated with, the grants made since it was built
// and the calls it has deferred. It is safe for concurrent use.
type Engine struct {
	matchers map[string]ToolMatcher
	// aliases names the tools a rule name governs. It is set at Build
	// and never written after, so it is read without the lock.
	aliases map[string][]string
	// observers are called in order with every verdict. They are set
	// at Build and never written after, so they are read without the
	// lock.
	observers []func(context.Context, Verdict)
	bound     DenialBound
	confine   func(context.Context, agenttool.Tool, json.RawMessage) (bool, string)
	lookup    func(context.Context, string) (agenttool.Tool, bool)
	// hooks are folded into every decision after the policy's,
	// answerers may answer the policy's own ask after them, and
	// neverStarted reads the record for a cut-off call. All are set at
	// Build and never written after.
	hooks       []func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error)
	answerers   []func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error)
	constraints []func(context.Context, agentturn.ToolCallInfo) ([]Subject, error)
	// noFacts is [WithoutFacts], set at Build and never written after.
	noFacts      bool
	neverStarted func(context.Context, string, string) bool
	// askInRun is [WithAskInRun], set at Build and never written after.
	askInRun bool
	// reviewer and attended are [WithReviewer]'s, set at Build and never
	// written after.
	reviewer Reviewer
	attended func(context.Context) bool

	mu     sync.Mutex
	policy Policy
	// grants are the rule sets in force beside the policy, in
	// activation order, one per grant scope and source; withheld holds
	// the allow rules of the untrusted ones, which apply to nothing,
	// under the same key. gen counts every change to the rules, so the
	// batch cache is never read across one.
	grants   []grant
	withheld map[grantKey][]Rule
	gen      uint64
	// replaced counts the SetPolicy calls alone: a host may make one with
	// the same rules to have the waiting calls read again.
	replaced uint64
	// journal holds the verdicts of rule changes not yet reported, in
	// the order the changes took effect: each is queued under the lock
	// that made its change, and draining says a caller is reporting
	// them, outside the lock, so the observers see them in that order.
	journal  []journaled
	draining bool
	// queued counts the verdicts of rule changes ever queued and
	// reported those handed to every observer, so a change's caller
	// and a decision made after it wait, on reportedCond, until the
	// changes before them are reported.
	queued, reported uint64
	reportedCond     sync.Cond
	// batches are the readings of each batch being decided, by batch
	// key, so the product's splitter, hooks and claims run once per call
	// of a batch rather than once per pair, whatever other runs sharing
	// the engine decide meanwhile. A batch is dropped when a later batch
	// of its run starts and when its run is forgotten or resumed; once
	// the hook has decided its every call it is done, and done batches
	// beyond the last [keptBatches] are dropped too, oldest first, so
	// runs that end without a Forget do not grow it. done is their
	// order.
	batches map[string]*batchCache
	done    []string
	// deferred remembers the calls deferred in each run, asked and
	// held, keyed by run and then by call, so Answers can hand the
	// reviewer what the hook saw and Release can answer the held ones.
	// One engine serves as many runs as a product has agents: a
	// decision in one run never touches another's. A run's calls are
	// forgotten as they are answered, [Engine.Forget] drops what a run
	// that ended another way left behind, and beyond [keptRuns] runs the
	// one that has waited longest is dropped, so runs answered without
	// the engine, a served agent's say, do not grow it.
	deferred map[string]map[string]deferredCall
	// stamp orders the deferred calls, for dropping the oldest run's.
	stamp uint64
	// reviews is the denial bound's count and once the calls approved
	// for one use, each by conversation, its grant scope.
	reviews map[string]*reviewLog
	once    map[string][]*openresponses.FunctionCall
	// settled is how the calls the policy deferred were settled in the
	// run, the last [keptSettled], in settledOrder.
	settled      map[settledKey]settled
	settledOrder []settledKey
	// answering is what [Engine.Answers] decided about each pending call
	// of a run, by run and then by call, until [Engine.Resumed] reports
	// it or [Engine.Forget] drops the run.
	answering map[string]map[string]answeredCall
	// refusals are those [Engine.Release] gave for the rules in force, by run
	// and then by call, until [Engine.Resumed] reads the one resumed with or
	// [Engine.Forget] drops the run.
	refusals map[string]map[string][]refusal
	// asked is what [WithAskInRun] asked about each batch in flight,
	// by batch key, until the batch's last call is decided.
	asked map[string]*askBatch
}

type deferredCall struct {
	info    agentturn.ToolCallInfo
	verdict Verdict
	// allowed is the reason the policy allowed a held call, for the
	// verdict that releases it; args are what the hooks rewrote its
	// arguments to, for its release. What the hooks told the model is
	// the decision's Note, which the loop says when the call is
	// released.
	allowed string
	args    json.RawMessage
	// open is whether a reviewer may still answer the call: it waits on the
	// policy's own ask, which no reviewer left to the person.
	open bool
	// scope is the grant scope the call was decided under, and at when it
	// was remembered, by the engine's stamp: 0 for a call it does not
	// remember.
	scope string
	at    uint64
	// rules are the rules the call was decided under, and inherited the
	// scopes it inherited, by which a release tells whether they are still
	// in force ([Engine.inForce]). decision is what the hook returned.
	rules     active
	inherited []string
	decision  agentturn.ToolDecision
	// refused is the verdict of the rules that denied a call
	// [Engine.Reopen] read, with Held as the call was. It may have been
	// asked about, so no later rule releases it.
	refused *Verdict
}

// Who a decision names as its decider, in the session format's words.
const (
	// ByPolicy is a rule the harness evaluated on its own, which is
	// every decision the engine makes.
	ByPolicy = "policy"
	// ByAgent is another model: a [Reviewer] backed by one, as the
	// classify package's is.
	ByAgent = "agent"
	// ByHuman is a person the front asked, which is what a [Reviewer]
	// that prompts one sets on its [Review].
	ByHuman = "human"
)

// Build validates the policy against the matchers and returns the
// runtime form. It fails with [ErrNoDefault] when the default is unset,
// with [ErrDefaultNote] when an allow default has a note,
// with [ErrNoMatcher] when a rule has a specifier and its tool has no
// matcher, and with [ErrToolGlob] when a rule's tool name is a glob
// the engine will not honour, so a rule that could never match is
// refused here rather than ignored at the first call. The lists are
// copied; the caller's slices are not retained.
func Build(p Policy, matchers map[string]ToolMatcher, opts ...Option) (*Engine, error) {
	if err := checkDefault(p.Default); err != nil {
		return nil, err
	}
	e := &Engine{
		matchers: matchers,
		bound:    DefaultDenialBound,
		confine:  agenttool.ConfinedBy,
		deferred: make(map[string]map[string]deferredCall),
		refusals: make(map[string]map[string][]refusal),
		withheld: make(map[grantKey][]Rule),
		reviews:  make(map[string]*reviewLog),
		once:     make(map[string][]*openresponses.FunctionCall),
		settled:  make(map[settledKey]settled),
	}
	e.reportedCond.L = &e.mu
	for _, opt := range opts {
		opt(e)
	}
	if err := checkAliases(e.aliases); err != nil {
		return nil, err
	}
	p = e.expandPolicy(p)
	if err := checkPolicy(p, matchers); err != nil {
		return nil, err
	}
	e.policy = clonePolicy(p)
	return e, nil
}

// checkDefault refuses a default that is unset, and an allow default
// with a note, which no reason would show.
func checkDefault(d Default) error {
	action, ok := d.Action()
	switch {
	case !ok:
		return ErrNoDefault
	case action == agentturn.Allow && d.note != "":
		return ErrDefaultNote
	}
	return nil
}

// checkAliases refuses an alias table that would drop a rule or name a
// tool no call can have.
func checkAliases(aliases map[string][]string) error {
	for name, tools := range aliases {
		switch {
		case name == "":
			return fmt.Errorf("agentpolicy: alias: an entry has no rule name")
		case strings.Contains(name, "*"):
			return fmt.Errorf("agentpolicy: alias %q: a rule name with a glob names no tool", name)
		case len(tools) == 0:
			return fmt.Errorf("agentpolicy: alias %q: names no tool", name)
		}
		for _, tool := range tools {
			if tool == "" || strings.Contains(tool, "*") {
				return fmt.Errorf("agentpolicy: alias %q: %q is not a tool name", name, tool)
			}
		}
	}
	return nil
}

// expand returns the rules r stands for: one per tool its name is an
// alias for, keeping the specifier, the source and the note, or r
// itself.
func (e *Engine) expand(r Rule) []Rule {
	tools, ok := e.aliases[r.Tool]
	if !ok {
		return []Rule{r}
	}
	out := make([]Rule, len(tools))
	for i, tool := range tools {
		out[i] = Rule{Tool: tool, Spec: r.Spec, Source: r.Source, Note: r.Note}
	}
	return out
}

// expandList expands every rule of a list, in order.
func (e *Engine) expandList(list []Rule) []Rule {
	if len(e.aliases) == 0 || len(list) == 0 {
		return list
	}
	out := make([]Rule, 0, len(list))
	for _, r := range list {
		out = append(out, e.expand(r)...)
	}
	return out
}

// expandPolicy expands every list of a policy.
func (e *Engine) expandPolicy(p Policy) Policy {
	if len(e.aliases) == 0 {
		return p
	}
	p.Allow, p.Deny, p.Ask = e.expandList(p.Allow), e.expandList(p.Deny), e.expandList(p.Ask)
	return p
}

// checkPolicy refuses every rule of a policy that could never fire.
func checkPolicy(p Policy, matchers map[string]ToolMatcher) error {
	for _, list := range []struct {
		name  string
		rules []Rule
	}{{"deny", p.Deny}, {"ask", p.Ask}, {"allow", p.Allow}} {
		for _, r := range list.rules {
			if err := checkRule(r, matchers, list.name); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkRule refuses a rule with no tool, one with a specifier for a
// tool that has no matcher, and a tool-name glob the engine will not
// honour: one in the allow list that is not a server glob, and one
// with a specifier, since the glob names no matcher to read the
// specifier with. A rule that cannot
// work fails where every other unusable rule fails, at Build, rather
// than building and never firing.
func checkRule(r Rule, matchers map[string]ToolMatcher, list string) error {
	if r.Tool == "" {
		return fmt.Errorf("agentpolicy: rule %q: missing tool name", r.String())
	}
	if r.Glob() {
		switch {
		case list == "allow" && !r.ServerGlob():
			return fmt.Errorf("%w: %s is not honoured in the allow list", ErrToolGlob, r)
		case r.Spec != "":
			return fmt.Errorf("%w: %s takes no specifier", ErrToolGlob, r)
		}
		return nil
	}
	if r.Spec == "" {
		return nil
	}
	if matchers[r.Tool].Match == nil {
		return fmt.Errorf("%w: %s%s", ErrNoMatcher, r, nearMiss(r.Tool, matchers))
	}
	return nil
}

// nearMiss names a matcher whose tool differs from the rule's only in
// case, since a rule copied out of the reference's documentation is
// spelled with the reference's tool names.
func nearMiss(tool string, matchers map[string]ToolMatcher) string {
	near := ""
	for name := range matchers {
		if name == tool || !strings.EqualFold(name, tool) {
			continue
		}
		if near == "" || name < near {
			near = name
		}
	}
	if near == "" {
		return ""
	}
	return "; did you mean " + near + "?"
}

// checkGrant refuses what checkRule refuses of an allow rule, and a
// carve-out, which grants nothing.
func checkGrant(r Rule, matchers map[string]ToolMatcher) error {
	if err := checkRule(r, matchers, "allow"); err != nil {
		return err
	}
	if _, carve := r.CarveOut(); carve {
		return fmt.Errorf("agentpolicy: cannot grant a carve-out: %s", r)
	}
	return nil
}

func clonePolicy(p Policy) Policy {
	return Policy{
		Allow:    append([]Rule(nil), p.Allow...),
		Deny:     append([]Rule(nil), p.Deny...),
		Ask:      append([]Rule(nil), p.Ask...),
		Default:  p.Default,
		Sources:  append([]Source(nil), p.Sources...),
		Withheld: append([]Rule(nil), p.Withheld...),
	}
}

// Policy returns a copy of the policy to persist: the one built, with
// every grant [Engine.Grant] and [Engine.GrantOver] made applied. A
// grant appends an allow rule; a grant over an ask rule also appends a
// carve-out beside that rule, or removes it, so what a product writes
// back into its settings is all here.
//
// The scoped rule sets [Engine.GrantSet] activated are not here, and
// [Engine.Grants] reports those: they last as long as the source that
// carries them, a skill in use rather than a settings file, and an
// engine rebuilt from this policy decides as this one does once they
// are revoked.
func (e *Engine) Policy() Policy {
	e.mu.Lock()
	defer e.mu.Unlock()
	return clonePolicy(e.policy)
}

// SetPolicy replaces the policy the engine decides with, validated as
// [Build] validates one and expanded through the same aliases. The
// matchers are not rebuilt, since they are the expensive half and they
// do not change, and the hook values the loop holds keep working, so a
// product re-derives its rules without replacing its config, which
// agentturn refuses while a run is active.
//
// It is what a tool list that changes needs. An engine is built from a
// snapshot of that list, so a tool an MCP server announces mid-session
// is a tool the policy never heard of: an Ask() default defers every
// call to it and an unattended run parks on an approval nobody will
// give. A product that cannot re-derive a policy writes rules that
// cover the tools it has not seen instead: a bare name, or a tool-name
// glob in the deny or ask list, "mcp__*", governs a tool that appears
// later, and so does a server glob in the allow list, "mcp__gh__*",
// where any other allow rule needs the tool's own name.
//
// The policy in force changes for the next call decided. A batch being
// decided as the policy changes can see both, so a product that must not
// straddle one replaces the policy between turns. The calls a run left
// waiting are read again when [Engine.Release] answers them: a policy
// that denies one, or asks about one that was only held, stops it. They
// are read again even when p is the policy already in force, so a host
// whose hook or claim now answers otherwise says so with a SetPolicy:
// nothing else tells the engine. The rules [Engine.Grant] and
// [Engine.GrantOver] added are part of the policy replaced, so they end
// with it: a product that keeps an "always allow" puts it into p, as it
// persists one into its settings. The scoped grants [Engine.GrantSet]
// activated, the deferred calls and the review log are untouched.
//
// The replacement is journaled through the observer as a rule change,
// as [Engine.Grant] journals one, so a reader of the record takes the
// decisions after it as made under the new policy: a [Verdict] whose
// Grant is [KindReplace], whose Action is the new default's, whose
// Reason is "replaced the policy", followed by ": " and reason when the
// host gives one, and whose Policy is the policy put in force, expanded
// through the aliases. Its record names the default and the sources by
// name and hash, and lists the rules no hashed source accounts for:
// every rule when a source has no hash, and otherwise those of no
// source the policy names, which is every rule of a policy built by
// hand. reason is the host's words for why, "the MCP server gh
// announced tools"; the rest of the text is fixed. SetPolicy returns
// once the verdict has reached the observers, and a decision that read
// the new policy is reported after it. A refused replacement changes
// nothing and reports nothing.
func (e *Engine) SetPolicy(ctx context.Context, p Policy, reason string) error {
	if err := checkDefault(p.Default); err != nil {
		return err
	}
	p = e.expandPolicy(p)
	if err := checkPolicy(p, e.matchers); err != nil {
		return err
	}
	kept := clonePolicy(p)
	e.mu.Lock()
	e.policy = clonePolicy(p)
	e.gen++
	e.replaced++
	seq := e.enqueue(ctx, replaceVerdict(&kept, reason))
	e.mu.Unlock()
	e.report(ctx, seq)
	return nil
}

// replaceVerdict is the verdict of a replacement of the policy by p,
// with the host's reason, if any.
func replaceVerdict(p *Policy, reason string) Verdict {
	action, _ := p.Default.Action()
	text := "replaced the policy"
	if reason != "" {
		text += ": " + reason
	}
	return Verdict{Action: action, Reason: text, By: ByPolicy, Grant: KindReplace, Policy: p}
}

// PolicyOf returns the rules of one source, as a [RuleSet] carrying
// that source, which is what a product writes back into that source's
// settings file. The whole policy is not: it holds the rules of every
// file that was merged, so a product that persisted it would copy the
// managed and project files into its own local settings and freeze a
// snapshot of somebody else's.
//
// The rules are the ones in force, so a grant this source made is
// here, carve-out and all, and a rule another source contributed is
// not. A source with no rules gives an empty set whose Source is
// named from [Engine.Sources] when the merge listed it. The scoped
// sets [Engine.GrantSet] activated are not here: they are not a
// product's to persist.
func (e *Engine) PolicyOf(source string) RuleSet {
	e.mu.Lock()
	defer e.mu.Unlock()
	set := RuleSet{Source: Source{Name: source}}
	for _, s := range e.policy.Sources {
		if s.Name == source {
			set.Source = s
			break
		}
	}
	for _, from := range []struct {
		rules []Rule
		into  *[]Rule
	}{{e.policy.Allow, &set.Allow}, {e.policy.Deny, &set.Deny}, {e.policy.Ask, &set.Ask}} {
		for _, r := range from.rules {
			if r.Source.Name == source {
				*from.into = append(*from.into, r)
			}
		}
	}
	return set
}

// Sources returns the sources the policy was merged from, as
// [Merge] listed them, so the session can name the policy in force.
func (e *Engine) Sources() []Source {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Source(nil), e.policy.Sources...)
}

// Withheld returns the allow rules withheld from the untrusted
// sources: those the merge withheld, and those of the rule sets
// [Engine.GrantSet] activated from a source the user has not trusted,
// under every grant scope, in the order [Engine.Grants] lists the
// sets. The engine never consults them: they are what a front shows
// when it asks whether to trust a folder or a skill, so the user reads
// what trusting it would allow rather than agreeing blind. Trusting a
// source means merging or granting again with Source.Trusted set.
func (e *Engine) Withheld() []Rule {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := append([]Rule(nil), e.policy.Withheld...)
	for _, g := range e.ordered() {
		out = append(out, e.withheld[g.key()]...)
	}
	return out
}

// BeforeToolCall returns the hook value for agentturn.Config.
func (e *Engine) BeforeToolCall() func(context.Context, agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
	return e.Decide
}

// Decide is the verdict for one call. The call is split into its
// subjects by the tool's [Subjects], one subject when it has none, and
// each subject is decided with the fixed precedence: deny, then ask,
// then allow, then the default. The verdicts fold to the most
// restrictive: the call is blocked if any subject is denied, deferred
// if any subject asks, and allowed only when every subject is. A
// constraint subject, Subject.Constrain, is held to its tool's deny
// and ask rules alone and can only make the call stricter. A
// splitter that fails blocks the call with its error as the reason.
//
// A call the policy allows is held, deferred with Verdict.Held set,
// when another call of its batch asks, so nothing the model asked for
// in the same turn runs before the user has answered; the loop runs
// the hook for every call of the batch before any executes, so the
// engine sees the ask wherever it sits in the batch. [Engine.Release]
// answers the held calls once the asked ones are answered. A blocked
// call is blocked whatever its batch holds, and holds nothing, since
// nobody is asked about it: a call whose splitter, constraint source
// or rewrite could not be evaluated included, in either order of the
// batch, and the block is kept for the batch, so the call is decided
// as its siblings read it. A sibling that could not be read, its hook
// having failed or its evaluation having failed while the decision's
// context was done, still holds the call, and is read again later.
//
// A call the tool says runs confined is not asked about by a bare ask
// rule naming its tool; [WithConfinement] says how that is read.
//
// The hold covers the hooks given with [WithHooks], whose decisions
// are folded into the policy's before it. A hook chained after Decide
// with agentturn.ChainBeforeToolCall is outside it: a call such a hook
// defers does not hold its siblings, and a call it blocks leaves the
// siblings Decide held waiting on a question nobody is asked.
//
// The decision names the policy as its decider, or the hook that made
// it stricter, or the [WithAnsweringHooks] hook that allowed it. The
// verdict reaches
// the observer before Decide returns, after the verdicts of every rule
// change made before Decide read the rules, and the same policy and
// the same call in the same batch always give the same verdict.
//
// A decision may wait: on a person ([WithAskInRun]), on a reviewer
// ([WithReviewer]), or on a hook that asks someone, for the call or for one
// beside it. When the rules changed meanwhile, by what [Engine.Release] goes
// by, a call that would run is decided again from the start, so none runs
// that they now deny. The person and the reviewer are not asked again about
// the same arguments: their approval stands while the rules still ask what
// it may answer. The hooks are called again, one that asks someone too. One
// verdict is reported, the last. After four decisions the rules changed
// under, the call is blocked: "<tool> call was not decided: the rules kept
// changing meanwhile". A call decided again as its context ended is held.
//
// A nested call, one a tool made with agentturn.Invoke, has a Parent
// on its info. Its deferral is reported as a verdict, but nothing is
// remembered for it: the loop settles it inline, with the elicitor on
// the invoking tool's context or with a refusal, and it never ends the
// run pending, so no [Engine.Resumed] would forget it and
// [Engine.Deferred] would list it for as long as the run lives.
//
// One engine serves every agent of a product. What it defers is
// remembered under the call's own run, so a decision in a sub-agent's
// run never forgets what the main agent is waiting on. The rule sets
// consulted are the policy's, the unscoped sets [Engine.GrantSet]
// activated, and those of the grant scope ctx carries, see
// [ContextWithGrantScope], so a skill one conversation opened does not
// decide another's calls.
func (e *Engine) Decide(ctx context.Context, info agentturn.ToolCallInfo) (*agentturn.ToolDecision, error) {
	var d deferredCall
	answered := false // a person answered a call the bound sent them
	for try := 1; ; try++ {
		next, err := e.decideNow(ctx, info)
		if try > 1 && ctx.Err() != nil {
			// That reading says nothing about the call: it waits.
			d.allowed = strings.TrimPrefix(d.verdict.Reason, releasedPrefix)
			d.verdict.Action, d.verdict.Held, d.verdict.Reason = agentturn.Defer, true, heldPrefix+d.allowed
			break
		}
		if err != nil {
			return nil, err
		}
		d = next
		answered = answered || d.verdict.AtBound && d.verdict.By == ByHuman
		if d.verdict.Action != agentturn.Allow || d.rules.same(e.active(ctx)) {
			break
		}
		if try == decideTries {
			v := d.verdict
			d.decision = agentturn.ToolDecision{}
			d.verdict = Verdict{RunID: v.RunID, Turn: v.Turn, CallID: v.CallID, Tool: v.Tool, Action: agentturn.Block, Reason: v.Tool + rulesChangingReason, By: ByPolicy, Subject: v.Subject}
			break
		}
	}
	// Held and Subject travel on the decision, so a front that has only
	// the run's end tells a held call from the one asked about, and says
	// which part of the call a question is about, without the engine.
	v, out := d.verdict, &d.decision
	out.Action, out.Reason, out.By, out.Held, out.Subject = v.Action, v.Reason, v.By, v.Held, v.Subject
	if v.Action == agentturn.Defer && info.Parent == "" {
		e.remember(info.RunID, v.CallID, d)
	}
	if e.askInRun && info.Parent == "" {
		e.decidedInBatch(askKey(info), position(info), len(info.Batch))
	}
	if answered {
		e.ResetReviews(ctx)
	}
	// The verdicts of the rule changes made before the rules were read
	// come first, so a reader takes this decision as made under them.
	e.waitReported(ctx, d.rules.queued)
	e.observe(ctx, v)
	return out, nil
}

// decideTries is how often a call is decided while the rules change under
// each decision that would run it.
const decideTries = 4

const rulesChangingReason = " call was not decided: the rules kept changing meanwhile"

// decideNow is one decision of [Engine.Decide], under the rules of the
// moment, with its verdict and what the hooks add. It remembers and reports
// nothing, but the answers of a reviewer and a person are kept, whatever
// the rules then are, so another decision of the call asks neither again.
func (e *Engine) decideNow(ctx context.Context, info agentturn.ToolCallInfo) (deferredCall, error) {
	name, callID := "", ""
	if info.Call != nil {
		name, callID = info.Call.Name, info.Call.CallID
	}
	v := Verdict{RunID: info.RunID, Turn: info.Turn, CallID: callID, Tool: name, By: ByPolicy}

	a := e.active(ctx)
	a.batch = e.batchOf(info, a)
	if a.batch != "" {
		defer e.batchDecided(a.batch, position(info), len(info.Batch))
	}

	// A call the engine already read as a sibling, with the tool the
	// loop now hands it, is decided by that reading: the hooks are not
	// asked again, and the hold and the call read one answer.
	// A reading that failed, kept or made now, is a block nobody is asked
	// about; one made now under a done context says nothing about the
	// call (unread) and is not kept.
	out, failed, unread, open := agentturn.ToolDecision{}, false, false, false
	if r, ok := e.siblingReading(info, a); ok {
		out, failed, open, v = r.out, r.failed, r.open, r.verdict
	} else {
		var err error
		out, failed, open, err = e.evaluate(ctx, a, info, &v)
		if err != nil {
			return deferredCall{}, err
		}
		unread = failed && ctx.Err() != nil || !e.settle(ctx, a, info, &v, &out, &open)
	}
	var mine *reading
	if !unread {
		mine = &reading{tool: info.Tool, args: info.Args, own: true, out: out, verdict: v, failed: failed}
	}
	held := e.batchAsks(ctx, a, info, v.Action, unread, mine)
	if e.askInRun && info.Parent == "" && e.askedInRun(ctx, a, info, &v, &out, held) {
		held = false
	}
	d := deferredCall{info: info, args: out.Args, open: open, scope: GrantScopeFromContext(ctx), rules: a, inherited: inheritedScopes(ctx)}
	if out.Args != nil {
		// The verdict is about the rewrite, so a reviewer is shown it.
		d.info.Args = out.Args
	}
	if held {
		d.allowed = v.Reason
		v.Action, v.Held, v.Reason = agentturn.Defer, true, heldPrefix+v.Reason
	}
	d.verdict, d.decision = v, out
	return d, nil
}

// Would reports what [Engine.Decide] would decide for the call on its
// own, as a verdict, without deciding it: the policy of the moment and
// the grant sets ctx's scope consults, the call's confinement, and the
// [WithHooks] fold, but no batch hold, since the call's siblings are
// not read, and nothing remembered, so no deferral waits on an answer
// and nothing reaches the observer. It is the question a front asks to
// show which rule will match a call before the call is made, and a
// host asks to tell a call the policy allows on its own from one only
// a grant allowed, without reimplementing the precedence over
// [Engine.Policy] and [Engine.Grants]. The hooks are called as they
// are for a sibling, so a hook must decide a call the same way however
// often it is asked; a hook's error is returned as Decide returns it.
//
// It is a preview: it asks no [WithReviewer] reviewer, counts nothing
// toward the [DenialBound] and neither uses nor reads an
// [Engine.ApproveOnce] approval, so a call either would settle is
// reported as the Defer it settles. It decides no call: a host that runs
// a call on Would's word has it neither reviewed nor recorded. A made
// agent's calls are Decide's too, under a grant scope of its own and,
// for what its maker was granted, [ContextWithInheritedScope].
//
// The verdict is the one Decide would report before the hold, down to
// its rule, reason, subject and confinement; its Held is never set.
// What the hooks add to a decision besides its action, a rewrite of
// the arguments, a note and Terminate, is not returned, though a
// rewrite's rule, reason and confinement are the verdict's.
// Deciding the call afterwards may differ when the rules changed in
// between, or when another call of its batch asks.
func (e *Engine) Would(ctx context.Context, info agentturn.ToolCallInfo) (Verdict, error) {
	name, callID := "", ""
	if info.Call != nil {
		name, callID = info.Call.Name, info.Call.CallID
	}
	v := Verdict{RunID: info.RunID, Turn: info.Turn, CallID: callID, Tool: name, By: ByPolicy}
	if _, err := e.judge(ctx, e.active(ctx), info, &v); err != nil {
		return Verdict{}, err
	}
	return v, nil
}

// judge decides info's call as Decide does before the hold: the
// policy on its arguments, read with its tool's confinement, and then
// the hooks folded in. v carries the call's identity in and the
// verdict out.
func (e *Engine) judge(ctx context.Context, a active, info agentturn.ToolCallInfo, v *Verdict) (agentturn.ToolDecision, error) {
	out, _, _, err := e.evaluate(ctx, a, info, v)
	return out, err
}

// evaluate is judge, and reports too whether the verdict is a block
// because the call's subjects, or those of a hook's rewrite, could not
// be evaluated: its splitter failed, perhaps only for the moment, as
// when the decision's context is done or a remote executor did not
// answer. open reports a verdict that stands at the policy's own ask,
// which a reviewer may settle ([Engine.settle]).
func (e *Engine) evaluate(ctx context.Context, a active, info agentturn.ToolCallInfo, v *Verdict) (out agentturn.ToolDecision, failed, open bool, err error) {
	name := ""
	if info.Call != nil {
		name = info.Call.Name
	}
	d := e.decide(ctx, a, info, e.confinement(ctx, info.Tool, info.Args), true)
	v.Action, v.Rule, v.AllowedBy, v.Reason, v.Subject, v.Confined = d.act, d.rule, d.allowed, d.reason, d.subject, d.c.by
	rewrite := d.rewrite
	if rewrite != nil {
		// The claim's rewrite is what the call runs with: the hooks are
		// handed it, as they are a hook's rewrite.
		info.Args = rewrite
	}
	out, failed, open, err = e.foldHooks(ctx, a, name, info, v, d.pinned)
	if out.Args == nil {
		out.Args = rewrite
	}
	return out, failed || d.failed, open, err
}

// foldHooks folds the hooks' decisions into v, the policy's, as
// [WithHooks] describes, and returns what the hooks add to the
// decision besides its action: the note, Terminate and the rewritten
// arguments. Arguments a hook rewrites are decided again, their
// confinement read afresh: the stricter action stands, and a verdict
// still the policy's takes the rewrite's rule and reason, so it
// describes the arguments the call runs with. failed reports that the
// verdict is the block of a rewrite whose subjects could not be
// evaluated. pinned is the policy's word that its defer is not its own
// to answer (see [decided]), which no answering hook lifts. open
// reports a defer that is, and that no answering hook lifted.
func (e *Engine) foldHooks(ctx context.Context, a active, name string, info agentturn.ToolCallInfo, v *Verdict, pinned bool) (out agentturn.ToolDecision, failed, open bool, err error) {
	// policy is whether the verdict is still the policy's; asked whether
	// an ordinary hook deferred the call, which no answering hook lifts;
	// added the reasons hooks added to an equal defer, kept across a
	// rewrite's decision; own the policy's reason alone.
	policy, asked, own := true, false, v.Reason
	var added []string
	for _, fn := range e.hooks {
		if v.Action == agentturn.Block {
			break
		}
		d, err := fn(ctx, info)
		if err != nil {
			return agentturn.ToolDecision{}, false, false, err
		}
		if d == nil {
			continue
		}
		switch r, cur := restrictiveness(d.Action), restrictiveness(v.Action); {
		case r > cur:
			v.Action, v.Reason, v.Rule, v.AllowedBy, v.Subject, v.By = d.Action, d.Reason, nil, nil, d.Subject, d.By
			if v.By == "" {
				v.By = ByPolicy
			}
			policy, asked, added = false, d.Action == agentturn.Defer, nil
		case r == cur && d.Action == agentturn.Defer:
			asked = true
			if addReason(v, d.Reason) {
				added = append(added, d.Reason)
			}
			if v.Subject == "" {
				v.Subject = d.Subject
			}
		}
		if out.Note == "" {
			out.Note = d.Note
		}
		out.Terminate = out.Terminate || d.Terminate
		if d.Args != nil {
			out.Args, info.Args = d.Args, d.Args
			c := e.confinement(ctx, info.Tool, d.Args)
			again := e.decide(ctx, a, info, c, false)
			pinned = pinned || again.pinned
			if r, cur := restrictiveness(again.act), restrictiveness(v.Action); r > cur || policy && r == cur {
				keep := v.Subject
				v.Action, v.Rule, v.AllowedBy, v.Reason, v.Subject, v.By = again.act, again.rule, again.allowed, again.reason, again.subject, ByPolicy
				policy, failed, own = true, again.failed, again.reason
				if r == cur && v.Action == agentturn.Defer {
					// The hooks that deferred with the policy still did.
					for _, why := range added {
						addReason(v, why)
					}
					if v.Subject == "" {
						v.Subject = keep
					}
				} else {
					asked, added = false, nil
				}
			}
			v.Confined = c.by
		}
	}
	v.Hooked = !policy || asked
	if asked && v.Action == agentturn.Defer && (v.Reason == "" || v.Reason == own) {
		// The reason is what the record keeps of who asked, which a restart
		// reads ([Engine.openAgain]).
		if v.Reason != "" {
			v.Reason += "; "
		}
		v.Reason += hookAsksReason
	}
	open = v.Action == agentturn.Defer && policy && !asked && !pinned
	if open {
		for _, fn := range e.answerers {
			d, err := fn(ctx, info)
			if err != nil {
				return agentturn.ToolDecision{}, false, false, err
			}
			if d == nil || d.Action != agentturn.Allow {
				continue
			}
			v.Action, v.Rule, v.AllowedBy, v.Reason, v.By, v.Hooked = agentturn.Allow, nil, nil, d.Reason, d.By, true
			if v.By == "" {
				v.By = ByPolicy
			}
			if out.Note == "" {
				out.Note = d.Note
			}
			open = false
			break
		}
	}
	return out, failed, open, nil
}

// hookAsksReason is the reason of a hook's ask that gives none, or none the
// policy's does not hold.
const hookAsksReason = "approval required by a hook of the host"

// addReason continues v's reason with a hook's, after "; ", when it
// says something the reason does not already hold, and reports whether
// it did.
func addReason(v *Verdict, why string) bool {
	if why == "" || strings.Contains(v.Reason, why) {
		return false
	}
	v.Reason += "; " + why
	return true
}

// confinement is what a call's tool says of where it runs.
type confinement struct {
	ok bool
	by string
}

// confinement reads whether a call of tool with args runs confined.
func (e *Engine) confinement(ctx context.Context, tool agenttool.Tool, args json.RawMessage) confinement {
	if e.confine == nil || tool == nil {
		return confinement{}
	}
	ok, by := e.confine(ctx, tool, args)
	if !ok {
		return confinement{}
	}
	return confinement{ok: true, by: by}
}

// decide evaluates one call, info's with info.Args, as Decide does,
// without recording it. ctx is the decision's, handed to the tool's
// splitter, its facts claim and the constraint sources. failed reports
// a block because the subjects could not be read, rather than one a
// rule made.
//
// With claimed set, a facts claim's rewrite is taken: the call is
// decided again on the claim's subjects with the rewrite's confinement,
// as a hook's rewrite is decided again, the stricter action standing
// and the rewrite's rule and reason on an equal one, and the rewrite
// and its confinement are returned. Without it, a claim's rewrite is
// ignored, since the arguments being decided are already a hook's.
func (e *Engine) decide(ctx context.Context, a active, info agentturn.ToolCallInfo, c confinement, claimed bool) decided {
	name := ""
	if info.Call != nil {
		name = info.Call.Name
	}
	subjects, rewrite, err := e.split(ctx, a, info)
	if err == nil {
		subjects, err = e.constrain(ctx, info, subjects)
	}
	if err != nil {
		return decided{act: agentturn.Block, reason: name + " call could not be evaluated: " + err.Error(), failed: true, c: c}
	}
	d := e.fold(a, name, c, subjects)
	d.c = c
	if !claimed || rewrite == nil {
		return d
	}
	rc := e.confinement(ctx, info.Tool, rewrite)
	r := e.fold(a, name, rc, subjects)
	if restrictiveness(r.act) >= restrictiveness(d.act) {
		d.act, d.rule, d.allowed, d.reason, d.subject = r.act, r.rule, r.allowed, r.reason, r.subject
	}
	d.pinned = d.pinned || r.pinned
	d.rewrite, d.c = rewrite, rc
	return d
}

// decided is the policy's verdict on one call's subjects: its action,
// rule, reason and subject; what allowed each subject, when it is an
// allow; whether it is a block because the subjects could not be read; a facts claim's rewrite taken and the confinement
// of what runs. pinned says some subject's defer is not the policy's
// own to answer: a constraint's, which holds the call to another
// tool's question, or an ask rule's of a source that outranks the
// host's own, whose rank is 0, so no answering hook lifts the defer
// whatever subject the verdict names.
type decided struct {
	act     agentturn.ToolAction
	rule    *Rule
	allowed []Allowed // of an allow, by subject
	reason  string
	subject string
	failed  bool
	pinned  bool
	rewrite json.RawMessage
	c       confinement
}

// batchCache is whether each call of one batch asks, by its position
// in the batch, kept for the rest of that batch's decisions, and the
// reading each sibling was given, policy and hooks. key names the
// batch, its run and turn, every call's ID, name and arguments, and the
// rules it was decided under, the grant scope included, so a batch is
// never read against another's calls, even one whose provider numbers
// its calls the same way, against a policy that has changed since, or
// against another scope's grants.
type batchCache struct {
	run      string
	asks     map[int]bool
	readings map[int]reading
	claims   map[claimKey]claimed
	// decided is the positions the hook has decided; the batch is done
	// once it holds them all.
	decided map[int]bool
	done    bool
}

// keptBatches is how many done batches an engine keeps, so a call
// decided again in its batch after the batch was decided reads it as
// before, without the readings of every run that ended outliving it.
const keptBatches = 256

// keptRuns is how many runs the engine keeps deferred calls for. A call
// it no longer keeps is answered from what the loop's PendingCall says of
// it, as after a restart.
const keptRuns = 256

// reading is what the engine made of one call of a batch, policy and
// hooks folded: the verdict, the decision's note, Terminate and
// rewritten arguments, and the tool and arguments it was read with.
// own is set for the reading of the call the loop handed the hook,
// with its own tool; it is unset for a sibling's. failed is set for a
// block because the call's subjects, or a rewrite's, could not be
// evaluated, which is kept like any other block; a reading whose hook
// failed, or that failed while the decision's context was done, is
// never kept. open is a deferral's a reviewer may still answer.
type reading struct {
	tool    agenttool.Tool
	args    json.RawMessage
	own     bool
	failed  bool
	open    bool
	out     agentturn.ToolDecision
	verdict Verdict
}

// siblingReading returns the reading the engine made of info's call as
// a sibling, when it is the call's decision: the same batch under the
// same rules and grant scope, which the batch key holds, and the same
// arguments and tool. A sibling read with no tool, or another tool
// than the loop hands, is decided again, as is a nested call, which
// has no batch of siblings to have been read in.
func (e *Engine) siblingReading(info agentturn.ToolCallInfo, a active) (reading, bool) {
	if len(info.Batch) < 2 || info.Call == nil || info.Parent != "" {
		return reading{}, false
	}
	self := position(info)
	if self < 0 {
		return reading{}, false
	}
	key := batchKey(info, a.gen, a.scope)
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.batches[key]
	if b == nil {
		return reading{}, false
	}
	r, ok := b.readings[self]
	if !ok || r.own || !sameTool(r.tool, info.Tool) || !bytes.Equal(r.args, info.Args) {
		return reading{}, false
	}
	return r, true
}

// batchOf names the batch info's call is decided in for the caches,
// or "" for a call with no siblings, a nested call or one not in its
// batch.
func (e *Engine) batchOf(info agentturn.ToolCallInfo, a active) string {
	if len(info.Batch) < 2 || info.Call == nil || info.Parent != "" || position(info) < 0 {
		return ""
	}
	return batchKey(info, a.gen, a.scope)
}

// sameTool reports whether two tools are one, by pointer identity: a
// tool held by value is never the same as any, since == on one whose
// field holds a value that cannot be compared panics, and no tool is
// never the same either. A tool read as another is decided again.
func sameTool(a, b agenttool.Tool) bool {
	if a == nil || b == nil {
		return false
	}
	ta := reflect.TypeOf(a)
	if ta != reflect.TypeOf(b) || ta.Kind() != reflect.Pointer {
		return false
	}
	return a == b
}

// batchAsks reports whether a call the policy allowed is held: whether
// a call of its batch other than its own asks. own is what the policy
// made of info's own call, which is kept for its siblings whatever it
// is; the siblings are read only for a call the policy allows.
//
// Each call of the batch is decided once for the batch and kept: the
// loop hands the hook every call of the batch before any executes, so
// deciding the whole batch per call ran the product's splitter once
// per pair, ninety times over on a batch of ten. A call the hook has
// been handed is kept as it was decided, with its own tool; a sibling
// it has not is decided with the tool [WithTools] names, or none. A
// reading only ever moves toward asking: a call whose own decision
// asks is kept as asking whatever it was first read as, and one first
// read as asking stays so, so a call decided twice is held at least as
// often as the first time and never runs beside an ask.
//
// The hold exists so a person's answer to an ask can stop the calls
// beside it before they run. A call whose subjects, or a rewrite's,
// could not be evaluated, its splitter or a constraint source having
// failed, is blocked and nobody is asked about it, so it holds nothing:
// read as a sibling it is kept as the block its own decision makes, and
// decided first its block is kept as not asking, so whether the batch
// holds does not depend on the order of its calls (#83 held instead,
// and a run ended waiting on an answer nobody was asked for). The
// failure is kept even if it might pass: the call's own decision reads
// the kept block, so the call is blocked as the hold read it. A failure
// while the decision's context is done says nothing about the call, so
// a sibling read then holds the call, as one whose hook failed does,
// and neither is kept: the next call of the batch reads it again. A
// call whose own decision failed under a done context (unread) is not
// kept either, asking or reading, so the next call of the batch reads
// it as a sibling under its own context.
//
// The readings are kept too, mine for the call's own unless it is
// unread, so the loop's own decision of a sibling read here is that
// reading ([Engine.siblingReading]) and the hooks run once per call.
func (e *Engine) batchAsks(ctx context.Context, a active, info agentturn.ToolCallInfo, own agentturn.ToolAction, unread bool, mine *reading) bool {
	if len(info.Batch) < 2 || info.Call == nil {
		return false
	}
	self := position(info)
	key := batchKey(info, a.gen, a.scope)
	e.mu.Lock()
	b := e.batchFor(key, info.RunID, len(info.Batch))
	if self >= 0 && !unread {
		b.asks[self] = b.asks[self] || own == agentturn.Defer
		if _, read := b.readings[self]; mine != nil && !read && info.Parent == "" {
			b.readings[self] = *mine
		}
	}
	if own != agentturn.Allow {
		e.mu.Unlock()
		return false
	}
	known := maps.Clone(b.asks)
	e.mu.Unlock()

	asks, decided := false, map[int]bool{}
	for i, c := range info.Batch {
		if c == nil || i == self {
			continue
		}
		ask, ok := known[i]
		if !ok {
			// A sibling that could not be read, its hook having failed
			// or its context being done, asks, and is not kept.
			r, read := e.readSibling(ctx, a, info, key, i)
			ask = !read || r.verdict.Action == agentturn.Defer
			if read {
				decided[i] = ask
			}
		}
		asks = asks || ask
	}
	if len(decided) > 0 {
		e.mu.Lock()
		if b := e.batches[key]; b != nil {
			for i, ask := range decided {
				b.asks[i] = b.asks[i] || ask
			}
		}
		e.mu.Unlock()
	}
	return asks
}

// batchFor returns the cache of the batch key names, of the run run,
// making it when there is none. A run decides one batch at a time, so a
// new batch of a run drops the run's others, even one whose last call
// the hook was never handed, as a turn that was cut off leaves. The
// caller holds e.mu.
func (e *Engine) batchFor(key, run string, n int) *batchCache {
	if b := e.batches[key]; b != nil {
		return b
	}
	e.dropBatches(run)
	b := &batchCache{run: run, asks: make(map[int]bool, n), readings: make(map[int]reading, n), claims: make(map[claimKey]claimed, n), decided: make(map[int]bool, n)}
	if e.batches == nil {
		e.batches = make(map[string]*batchCache)
	}
	e.batches[key] = b
	return b
}

// dropBatches drops the batches of the run runID. The caller holds
// e.mu.
func (e *Engine) dropBatches(runID string) {
	for k, b := range e.batches {
		if b.run == runID {
			delete(e.batches, k)
		}
	}
}

// batchDecided notes that the hook decided the call at position self of
// the batch key names, of n calls. Once every call of it has been
// decided the batch is done, and the oldest done batches beyond
// [keptBatches] are dropped.
func (e *Engine) batchDecided(key string, self, n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	b := e.batches[key]
	if b == nil || b.done {
		return
	}
	b.decided[self] = true
	if len(b.decided) < n {
		return
	}
	b.done = true
	e.done = append(e.done, key)
	for len(e.done) > keptBatches {
		old := e.done[0]
		e.done = e.done[1:]
		if b := e.batches[old]; b != nil && b.done {
			delete(e.batches, old)
		}
	}
}

// readSibling returns the reading of the call at position i of info's
// batch, key naming the batch: the one kept for it, its own decision's
// or an earlier sibling reading's, or else one made now as Decide would
// decide it, the hooks included, with the tool [WithTools] names, and
// kept. A sibling a rule blocks is read, and kept, and so is one whose
// subjects could not be evaluated, its splitter, a constraint source
// or a rewrite's split having failed: it is the block the call's own
// decision makes, which nobody is asked about. ok is false for a
// sibling that could not be read, a hook having failed or its
// evaluation, or its review, having failed while ctx was done, which
// says nothing about the call; it is not kept, since the failure may
// pass.
func (e *Engine) readSibling(ctx context.Context, a active, info agentturn.ToolCallInfo, key string, i int) (r reading, ok bool) {
	e.mu.Lock()
	if b := e.batches[key]; b != nil {
		if r, ok := b.readings[i]; ok {
			e.mu.Unlock()
			return r, true
		}
	}
	e.mu.Unlock()
	c := info.Batch[i]
	sib := agentturn.ToolCallInfo{RunID: info.RunID, Turn: info.Turn, Call: c, Tool: e.sibling(ctx, c.Name), Args: callArgs(c), Batch: info.Batch, Index: i}
	v := Verdict{RunID: info.RunID, Turn: info.Turn, CallID: c.CallID, Tool: c.Name, By: ByPolicy}
	out, failed, open, err := e.evaluate(ctx, a, sib, &v)
	if err != nil || failed && ctx.Err() != nil || !e.settle(ctx, a, sib, &v, &out, &open) {
		return reading{}, false
	}
	r = reading{tool: sib.Tool, args: sib.Args, failed: failed, open: open, out: out, verdict: v}
	e.mu.Lock()
	if b := e.batchFor(key, info.RunID, len(info.Batch)); b != nil {
		if _, kept := b.readings[i]; !kept {
			b.readings[i] = r
		}
	}
	e.mu.Unlock()
	return r, true
}

// position returns the index of info's own call in its batch: Index
// when it names the call, else the call found by identity, else -1, in
// which case every call of the batch is read as a sibling.
func position(info agentturn.ToolCallInfo) int {
	if i := info.Index; i >= 0 && i < len(info.Batch) && info.Batch[i] == info.Call {
		return i
	}
	return slices.Index(info.Batch, info.Call)
}

// sibling returns the tool [WithTools] or [WithToolsFor] names for the
// decision ctx belongs to, or nil.
func (e *Engine) sibling(ctx context.Context, name string) agenttool.Tool {
	if e.lookup == nil {
		return nil
	}
	t, ok := e.lookup(ctx, name)
	if !ok {
		return nil
	}
	return t
}

// batchKey names a batch by its run, its turn, its calls and the rules
// of the moment, the grant scope they were read under included.
func batchKey(info agentturn.ToolCallInfo, gen uint64, scope string) string {
	var b strings.Builder
	b.WriteString(strconv.FormatUint(gen, 10))
	b.WriteByte(0)
	b.WriteString(strconv.Quote(scope))
	b.WriteByte(0)
	b.WriteString(info.RunID)
	b.WriteByte(0)
	b.WriteString(strconv.Itoa(info.Turn))
	for _, c := range info.Batch {
		b.WriteByte(0)
		if c != nil {
			b.WriteString(strconv.Quote(c.CallID))
			b.WriteString(strconv.Quote(c.Name))
			b.WriteString(strconv.Quote(c.Arguments))
		}
	}
	return b.String()
}

// callArgs returns a call's arguments as the loop hands them to the
// hook: the empty object when the model gave none.
func callArgs(c *openresponses.FunctionCall) json.RawMessage {
	if c.Arguments == "" {
		return json.RawMessage("{}")
	}
	return json.RawMessage(c.Arguments)
}

// split returns the subjects of info's call with info.Args: the
// splitter's, the splitter called with ctx; else, for a tool that
// claims facts and claim reading is on, the claim's, with the claim's
// rewrite; else the call itself. A splitter that returns nothing is an
// error, since a call with no subjects would be allowed by every rule.
// A splitter that returns only constraints has the call itself put
// before them, since constraints never allow and the call needs a
// subject that can.
func (e *Engine) split(ctx context.Context, a active, info agentturn.ToolCallInfo) ([]Subject, json.RawMessage, error) {
	name, args := "", info.Args
	if info.Call != nil {
		name = info.Call.Name
	}
	m := e.matchers[name]
	if m.Subjects == nil {
		if e.noFacts || info.Tool == nil || !agenttool.IsFactual(info.Tool) {
			return []Subject{{Args: args}}, nil, nil
		}
		f, err := e.claim(ctx, a, info)
		if err != nil {
			return nil, nil, err
		}
		return claimSubjects(f, name, args)
	}
	subjects, err := m.Subjects(ctx, args)
	if err != nil {
		return nil, nil, err
	}
	if len(subjects) == 0 {
		return nil, nil, errors.New("splitter returned no subjects")
	}
	if !slices.ContainsFunc(subjects, func(s Subject) bool { return !s.Constrain }) {
		subjects = append([]Subject{{Args: args}}, subjects...)
	}
	return subjects, nil, nil
}

// claimSubjects is a facts claim of a call of the tool name as
// subjects: each claimed call of the called tool, named or not, an
// ordinary subject under it, and absent calls the call itself, args. A
// claimed call naming another tool borrows none of that tool's allows:
// it is an ordinary subject of an unknown tool, [claimedTool], which no
// rule names, so the default decides it, and a constraint under the
// tool it names, so that tool's deny and ask rules still hold it. A
// call the claim marks as implied by another of its calls is a constraint
// only, under the tool it names or the called one: the call that implies it
// is a subject of its own, so an allow of `env rm x` is still one, and a
// deny of `rm x` refuses it. A claim of implied calls alone is decided on
// the call itself first, as constraints alone are. Facts
// that are hints are constraints after the call itself, so they make
// the call stricter and never decide it, and their rewrite, which
// agenttool.FactsOf drops, is not taken. A claim of no calls is an
// error: there is nothing to decide the call on.
func claimSubjects(f agenttool.Facts, name string, args json.RawMessage) ([]Subject, json.RawMessage, error) {
	if f.Calls != nil && len(f.Calls) == 0 {
		return nil, nil, errors.New("facts claim returned no calls")
	}
	if f.Hint {
		out := []Subject{{Args: args}}
		for _, c := range f.Calls {
			out = append(out, Subject{Args: c.Args, Tool: c.Tool, Text: c.Text, Constrain: true})
		}
		return out, nil, nil
	}
	if f.Calls == nil {
		return []Subject{{Args: args}}, f.Rewrite, nil
	}
	out := make([]Subject, 0, len(f.Calls))
	if !slices.ContainsFunc(f.Calls, func(c agenttool.FactCall) bool { return !c.Implied }) {
		out = append(out, Subject{Args: args})
	}
	for _, c := range f.Calls {
		switch {
		case c.Implied:
			out = append(out, Subject{Args: c.Args, Tool: c.Tool, Text: c.Text, Constrain: true})
			continue
		case c.Tool == "" || c.Tool == name:
			out = append(out, Subject{Args: c.Args, Text: c.Text})
			continue
		}
		out = append(out,
			Subject{Args: c.Args, Tool: claimedTool(name, c.Tool), Text: c.Text},
			Subject{Args: c.Args, Tool: c.Tool, Text: c.Text, Constrain: true})
	}
	return out, f.Rewrite, nil
}

// claimedTool names the unknown tool a call of tool's claim that names
// another is decided as: "claim of <other> by <tool>". The spaces keep
// any rule's tool name from being it, and it begins with neither tool's
// name, so no server glob in the allow list matches it; a tool-name
// glob in the deny or ask list may, which only makes it stricter.
func claimedTool(tool, other string) string {
	return "claim of " + other + " by " + tool
}

// claim returns what info's tool claims a call with info.Args would
// touch. Within a batch Decide is deciding, a.batch naming it, the
// claim is kept by the call's position, its arguments and its tool, so
// the hold and the call's own decision read one claim, asked once,
// even when a reading that holds it failed for another reason and was
// not kept. A claim that failed is not kept: the failure may pass.
func (e *Engine) claim(ctx context.Context, a active, info agentturn.ToolCallInfo) (agenttool.Facts, error) {
	at := -1
	if a.batch != "" {
		at = position(info)
	}
	k := claimKey{at: at, args: string(info.Args)}
	if at >= 0 {
		e.mu.Lock()
		if b := e.batches[a.batch]; b != nil {
			if c, ok := b.claims[k]; ok && sameTool(c.tool, info.Tool) {
				e.mu.Unlock()
				return c.facts, nil
			}
		}
		e.mu.Unlock()
	}
	f, _, err := agenttool.FactsOf(ctx, info.Tool, info.Args)
	if err != nil {
		return agenttool.Facts{}, err
	}
	if at >= 0 {
		e.mu.Lock()
		b := e.batchFor(a.batch, info.RunID, len(info.Batch))
		if _, kept := b.claims[k]; !kept {
			b.claims[k] = claimed{tool: info.Tool, facts: f}
		}
		e.mu.Unlock()
	}
	return f, nil
}

// claimKey names a claim within a batch: the call's position and the
// arguments it was asked about, a hook's rewrite being asked apart.
type claimKey struct {
	at   int
	args string
}

// claimed is a claim kept for a batch, with the tool that made it.
type claimed struct {
	tool  agenttool.Tool
	facts agenttool.Facts
}

// constrain adds the constraint sources' subjects to a call's, each a
// constraint whatever it says of itself.
func (e *Engine) constrain(ctx context.Context, info agentturn.ToolCallInfo, subjects []Subject) ([]Subject, error) {
	for _, fn := range e.constraints {
		more, err := fn(ctx, info)
		if err != nil {
			return nil, err
		}
		for _, s := range more {
			s.Constrain = true
			subjects = append(subjects, s)
		}
	}
	return subjects, nil
}

// fold decides every subject and keeps the most restrictive verdict,
// the first of equals. A constraint no deny or ask rule fires for has
// no verdict and is passed over; split guarantees an ordinary subject,
// which always has one. A block of a call split into several subjects
// names the subject it was for, says nothing in the command ran and
// names the other subjects, so the model does not report the other
// half as having succeeded.
func (e *Engine) fold(a active, name string, c confinement, subjects []Subject) decided {
	var (
		action  agentturn.ToolAction
		rule    *Rule
		reason  string
		subject string
		pinned  bool
		allowed []Allowed
		at      = -1
	)
	for i, s := range subjects {
		tool := s.Tool
		if tool == "" {
			tool = name
		}
		// The call's confinement is its tool's: a subject checked
		// against another tool's rules is not skipped for it.
		sc := c
		if tool != name {
			sc = confinement{}
		}
		act, r, why, confined, ok := e.decideSubject(a, tool, sc, s.Args, s.Constrain)
		if !ok {
			continue
		}
		if act == agentturn.Allow {
			allowed = append(allowed, Allowed{Rule: r, Confined: confined})
		}
		if act == agentturn.Defer && (s.Constrain || e.outranks(a, tool, s.Args, sc.ok)) {
			pinned = true
		}
		if at < 0 || restrictiveness(act) > restrictiveness(action) {
			action, rule, reason, subject, at = act, r, why, s.Text, i
		}
	}
	if action == agentturn.Block && len(subjects) > 1 && subject != "" {
		reason += " on " + strconv.Quote(subject) + "; nothing in this command ran"
		var rest []string
		for i, s := range subjects {
			if i != at && s.Text != "" && s.Text != subject && !slices.Contains(rest, strconv.Quote(s.Text)) {
				rest = append(rest, strconv.Quote(s.Text))
			}
		}
		if len(rest) > 0 {
			reason += ", including " + series(rest)
		}
	}
	if action != agentturn.Allow {
		allowed = nil
	}
	return decided{act: action, rule: rule, allowed: allowed, reason: reason, subject: subject, pinned: pinned}
}

// series joins items as prose: "a", "a and b", "a, b and c".
func series(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func restrictiveness(a agentturn.ToolAction) int {
	switch a {
	case agentturn.Block:
		return 2
	case agentturn.Defer:
		return 1
	}
	return 0
}

// decideSubject applies the precedence to one subject. A bare ask rule
// the confinement skips allows the subject, since the rule was what
// would have asked, and confined says so. A constraint stops after the ask
// rules: one no deny or ask rule fires for has no verdict, and ok is false.
func (e *Engine) decideSubject(a active, tool string, c confinement, args json.RawMessage, constrain bool) (act agentturn.ToolAction, rule *Rule, reason string, confined, ok bool) {
	p := a.policy
	if r, ok := e.match(p.Deny, tool, args, false); ok {
		return agentturn.Block, &r, "denied by " + r.cite(), false, true
	}
	r, skipped, asked := e.matchAsk(a, tool, args, c.ok)
	if asked {
		return agentturn.Defer, &r, "approval required by " + r.cite(), false, true
	}
	if constrain {
		return agentturn.Allow, nil, "", false, false
	}
	if skipped {
		return agentturn.Allow, &r, confinedReason(c.by, r), true, true
	}
	if r, ok := e.match(p.Allow, tool, args, true); ok {
		return agentturn.Allow, &r, "allowed by " + r.cite(), false, true
	}
	action, _ := p.Default.Action()
	note := ""
	if n := p.Default.Note(); n != "" {
		note = ": " + n
	}
	switch action {
	case agentturn.Block:
		return action, nil, "no rule allows " + tool + ": denied by default" + note, false, true
	case agentturn.Defer:
		return action, nil, "no rule allows " + tool + ": approval required by default" + note, false, true
	}
	return agentturn.Allow, nil, "allowed by default", false, true
}

// match returns the first rule of list that matches the subject: the
// rule names the tool, itself or through a glob, is not a carve-out,
// is bare or its specifier matches, and no carve-out from the same
// source cancels it. allow says list is an allow list, whose server
// globs read [Rule.AllowsTool].
func (e *Engine) match(list []Rule, tool string, args json.RawMessage, allow bool) (Rule, bool) {
	for _, r := range list {
		if e.fires(list, r, tool, args, allow) {
			return r, true
		}
	}
	return Rule{}, false
}

// fires reports whether one rule of a list matches the subject, the
// rule's tool name read as an allow list reads it when allow is set.
func (e *Engine) fires(list []Rule, r Rule, tool string, args json.RawMessage, allow bool) bool {
	if names := r.MatchesTool(tool); !names || allow && !r.AllowsTool(tool) {
		return false
	}
	if _, carve := r.CarveOut(); carve {
		return false
	}
	if !r.Bare() && !e.matches(r.Tool, r.Spec, args) {
		return false
	}
	return !e.carvedOut(list, r, args)
}

// matchAsk returns the first ask rule that matches the subject and
// that no active grant shadows. A grant's allow rule shadows an ask
// rule it covers, since precedence alone would let the rule ask again
// for the very calls the grant was made for; the allow list then
// carries the grant's own rule, so the subject is decided by it.
//
// For a confined subject a bare rule is skipped rather than fired, and
// when no rule with a specifier fires the first skipped one is
// returned with skipped set, so the verdict names it.
func (e *Engine) matchAsk(a active, tool string, args json.RawMessage, confined bool) (r Rule, skipped, ok bool) {
	for _, rule := range a.policy.Ask {
		if !e.fires(a.policy.Ask, rule, tool, args, false) {
			continue
		}
		if _, shadowed := e.shadowedBy(a, rule, tool, args); shadowed {
			continue
		}
		if confined && rule.Bare() {
			if !skipped {
				r, skipped = rule, true
			}
			continue
		}
		return rule, false, true
	}
	return r, skipped, false
}

// outranks reports whether an ask rule of a source that outranks the
// host's own, whose rank is 0, asks about the subject, whether or not it
// is the first to and so the one the verdict names: a grant set's rules
// come after the policy's.
func (e *Engine) outranks(a active, tool string, args json.RawMessage, confined bool) bool {
	return slices.ContainsFunc(a.policy.Ask, func(r Rule) bool {
		if r.Source.Rank <= 0 || confined && r.Bare() || !e.fires(a.policy.Ask, r, tool, args, false) {
			return false
		}
		_, shadowed := e.shadowedBy(a, r, tool, args)
		return !shadowed
	})
}

// confinedReason is the reason a confined call was allowed.
func confinedReason(by string, r Rule) string {
	if by == "" {
		return "confined, so " + r.String() + " does not ask"
	}
	return "confined by " + by + ", so " + r.String() + " does not ask"
}

// matches runs the tool's matcher over one specifier.
func (e *Engine) matches(tool, spec string, args json.RawMessage) bool {
	m := e.matchers[tool].Match
	return m != nil && m(spec, args)
}

// carvedOut reports whether a carve-out in list, for the same tool and
// from a source that does not rank below r's, matches the subject.
// Rank rather than identity is the test, so a grant's carve-out lands
// in the file the grant came from and still cancels the rule it
// answers, while a repository's read(!.env.example) cannot open a
// read(.env:*) an administrator denied from a higher-ranked file.
func (e *Engine) carvedOut(list []Rule, r Rule, args json.RawMessage) bool {
	for _, c := range list {
		if c.Tool != r.Tool || c.Source.Rank < r.Source.Rank {
			continue
		}
		if pattern, ok := c.CarveOut(); ok && e.matches(c.Tool, pattern, args) {
			return true
		}
	}
	return false
}

// observe hands a verdict that is no rule change's to the observers,
// with ctx marked as observing this engine, as [Engine.drain] marks a
// change's: an observer that changes the rules with it while holding a
// lock of its own does not wait on a report another goroutine is
// making, which may be waiting on that lock to call the observer.
func (e *Engine) observe(ctx context.Context, v Verdict) {
	ctx = context.WithValue(ctx, observingKey{}, e)
	for _, fn := range e.observers {
		fn(ctx, v)
	}
}

// journaled is a rule change's verdict waiting to be reported, with the
// context of the call that made the change.
type journaled struct {
	ctx context.Context
	v   Verdict
	// seq is the verdict's place in the queue, from 1.
	seq uint64
}

// enqueue queues the verdicts of a rule change for [Engine.report].
// The lock is held, the one under which the change took effect, so the
// queue is in the order the changes took effect.
//
// The context is detached from the caller's cancellation, keeping its
// values: the verdict may be reported on another goroutine, and after
// the call returns when an observer made it, and a recorder handed a
// cancelled context would drop it.
//
// It returns the place of the last verdict in the queue, which
// [Engine.report] waits for.
func (e *Engine) enqueue(ctx context.Context, vs ...Verdict) uint64 {
	ctx = context.WithoutCancel(ctx)
	for _, v := range vs {
		e.queued++
		e.journal = append(e.journal, journaled{ctx: ctx, v: v, seq: e.queued})
	}
	return e.queued
}

// report hands the queued verdicts of rule changes to the observers
// and returns once the change's own, those queued up to upto, have
// reached them; see [Engine.drain] and [Engine.waitReported].
func (e *Engine) report(ctx context.Context, upto uint64) {
	e.drain()
	e.waitReported(ctx, upto)
}

// observingKey marks the context an observer is handed with a rule
// change's verdict, with the engine reporting it.
type observingKey struct{}

// waitReported waits until the verdicts of rule changes queued up to
// upto have reached every observer, so a change's caller does not
// return, and a decision made after a change is not reported, before
// that change's verdicts are. A call made from inside an observer,
// with the context it was handed, does not wait: the report it would
// wait for is the one that called it.
func (e *Engine) waitReported(ctx context.Context, upto uint64) {
	if upto == 0 || ctx.Value(observingKey{}) == e {
		return
	}
	e.mu.Lock()
	for e.reported < upto {
		e.reportedCond.Wait()
	}
	e.mu.Unlock()
}

// drain hands the queued verdicts of rule changes to the observers,
// in order and outside the lock. One caller reports at a time: a caller
// that finds another reporting leaves its verdicts to that one, which
// reports them after the ones before, so two changes made at once are
// never reported in the reverse of the order they took effect, and an
// observer that changes the rules itself queues its change's verdicts
// behind the one it is observing rather than waiting on itself. Each
// observer is handed the change's context marked as observing this
// engine, so a call it makes with it does not wait on this report.
//
// An observer that panics does not keep the rest of the queue from the
// observers: each call is recovered, every queued verdict is reported,
// and then the first panic is raised again in the reporting caller.
func (e *Engine) drain() {
	e.mu.Lock()
	if e.draining {
		e.mu.Unlock()
		return
	}
	e.draining = true
	e.mu.Unlock()
	var panicked any
	for {
		e.mu.Lock()
		batch := e.journal
		e.journal = nil
		if len(batch) == 0 {
			e.draining = false
			e.mu.Unlock()
			break
		}
		e.mu.Unlock()
		for _, j := range batch {
			octx := context.WithValue(j.ctx, observingKey{}, e)
			for _, fn := range e.observers {
				if r := observeSafely(fn, octx, j.v); r != nil && panicked == nil {
					panicked = r
				}
			}
			e.mu.Lock()
			e.reported = j.seq
			e.reportedCond.Broadcast()
			e.mu.Unlock()
		}
	}
	if panicked != nil {
		panic(panicked)
	}
}

// observeSafely calls fn and returns what it panicked with, nil when
// it returned.
func observeSafely(fn func(context.Context, Verdict), ctx context.Context, v Verdict) (panicked any) {
	defer func() { panicked = recover() }()
	fn(ctx, v)
	return nil
}

// Grant adds an allow rule for the rest of the process, as "always
// allow" does in an approval prompt that the default raised. The grant
// is journaled through the observer with a Verdict whose Action is
// Allow, whose Rule is the new rule, and whose Grant is [KindGrant],
// with the rule's source name as its Source and no Scope whatever
// ctx carries: the rule joins the policy, which no grant scope limits. A rule with a specifier and no
// matcher is refused with [ErrNoMatcher]. A rule whose name is an
// alias is expanded as [Build] expands one, so the grant adds a rule
// per tool the name governs and journals each. A grant never beats a
// deny rule, and never outranks an ask rule; use [Engine.GrantOver] to
// answer a prompt an ask rule raised. A persisted grant is the
// product's: it writes the rule into its settings and rebuilds the
// engine at the next start.
func (e *Engine) Grant(ctx context.Context, r Rule) error {
	granted := e.expand(r)
	for _, g := range granted {
		if err := checkGrant(g, e.matchers); err != nil {
			return err
		}
	}
	e.mu.Lock()
	e.policy.Allow = append(e.policy.Allow, granted...)
	e.gen++
	seq := e.enqueue(ctx, grantVerdicts(granted)...)
	e.mu.Unlock()
	e.report(ctx, seq)
	return nil
}

// grantVerdicts are the verdicts of a plain grant, one per rule.
func grantVerdicts(granted []Rule) []Verdict {
	out := make([]Verdict, len(granted))
	for i := range granted {
		g := granted[i]
		out[i] = Verdict{Tool: g.Tool, Action: agentturn.Allow, Rule: &g, Reason: "granted " + g.String(), By: ByPolicy, Grant: KindGrant, Source: g.Source.Name}
	}
	return out
}

// GrantOver answers the prompt behind v with "always allow". It adds r
// as an allow rule and, when an ask rule produced v, keeps that rule
// from firing for the calls r matches, since precedence alone would
// let it ask again: a grant with a specifier appends the carve-out
// "<tool>(!<spec>)" beside the ask rule, under the grant's own source,
// and a bare grant removes the ask rule. The carve-out is the grant's
// because the grant is, so a product that persists its own source's
// rules writes a personal "always allow" into its own settings and not
// into the file the team shares; a carve-out cancels a rule of any
// source that does not outrank it, which is what makes it reach the
// rule it answers. [Engine.PolicyOf] is what a product persists. The
// grant is journaled as [Engine.Grant] journals one, with Grant
// [KindGrantOver] when an ask rule produced v and [KindGrant] when the
// default did, since that is a plain grant.
//
// It reports why it cannot, so a front drops the "always" option and
// offers a one-time approval instead: v did not defer the call, a deny
// rule produced it, the ask rule comes from a source that outranks r's,
// the ask rule is no longer in the policy, r does not name the ask
// rule's tool, r is a carve-out, or r has a specifier and no matcher.
// The reason is stable text a front can show.
func (e *Engine) GrantOver(ctx context.Context, v Verdict, r Rule) (granted bool, reason string) {
	rules := e.expand(r)
	for _, g := range rules {
		if err := checkGrant(g, e.matchers); err != nil {
			return false, err.Error()
		}
	}
	if v.Action != agentturn.Defer {
		if v.Action == agentturn.Block && v.Rule != nil {
			return false, "cannot grant over a deny rule: " + v.Rule.String()
		}
		return false, "nothing to grant over: the call was not deferred"
	}
	if v.Held {
		return false, "nothing to grant over: the call was held for another call's approval"
	}
	if v.Rule == nil {
		e.mu.Lock()
		e.policy.Allow = append(e.policy.Allow, rules...)
		e.gen++
		seq := e.enqueue(ctx, grantVerdicts(rules)...)
		e.mu.Unlock()
		e.report(ctx, seq)
		return true, "granted " + r.String()
	}
	ask := *v.Rule
	// The rule that answers the ask is the expansion naming its tool;
	// the others are granted beside it.
	over := -1
	for i, g := range rules {
		if g.Tool == ask.Tool {
			over = i
			break
		}
	}
	if over < 0 {
		return false, "grant " + r.String() + " does not name the tool of " + ask.String()
	}
	if r.Source.Rank < ask.Source.Rank {
		from := ""
		if ask.Source.Name != "" {
			from = " from " + ask.Source.Name
		}
		return false, ask.String() + from + " outranks the grant"
	}
	e.mu.Lock()
	at := slices.IndexFunc(e.policy.Ask, ask.same)
	if at < 0 {
		e.mu.Unlock()
		return false, ask.String() + " is no longer in the ask list"
	}
	if g := rules[over]; g.Bare() {
		e.policy.Ask = slices.Delete(slices.Clone(e.policy.Ask), at, at+1)
	} else {
		e.policy.Ask = append(e.policy.Ask, Rule{Tool: ask.Tool, Spec: "!" + g.Spec, Source: g.Source})
	}
	e.policy.Allow = append(e.policy.Allow, rules...)
	e.gen++
	reason = "granted " + r.String() + " over " + ask.String()
	var seq uint64
	for i := range rules {
		g := rules[i]
		gv := Verdict{Tool: g.Tool, Action: agentturn.Allow, Rule: &g, Reason: reason, By: ByPolicy, Grant: KindGrantOver, Source: g.Source.Name}
		if i == over {
			gv.Over = &ask
		}
		seq = e.enqueue(ctx, gv)
	}
	e.mu.Unlock()
	e.report(ctx, seq)
	return true, reason
}
