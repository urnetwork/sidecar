//go:build !ios_extension && !sidecar_http

// What a template's run delivers (DESIGN-COMPUTE §41.8's deliver row, §41.12, QD-2096): its branch and its one pull
// request, built by the Harness from the checks' results, never by the model.
//
//	one       the program has at most one open fix pull request in a repository (K-118): a run that finds it open
//	          starts from its branch, brought up to date with the default branch, and adds to it within its size
//	theirs    a branch whose head isn't the one the program last delivered holds another's commits: it is left alone,
//	          and the run says so
//	kept      with no signed policy for the host, no connection, no answer within the pause limit (K-86) or a "no",
//	          the branch stays in the member's EVS repository, and the next run takes it up
//	draft     opened as a draft after one tap, and marked ready once the repository's CI passes on that very head
//	          (K-116); a red or unfinished one stays a draft, and its row says which
//	words     the title, the findings' rules and places, the counts and the checks' states are the Harness's; a tool's
//	          message and the agent's summary are quoted as code, so they name nobody and format nothing
//
// The delivery's outcome is part of the run's result, sealed in the member's vault, and is where the next run learns
// which branch and pull request are the program's own.
package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Where a delivery stands.
const (
	// The branch is in the member's own EVS repository alone.
	ProgramTemplateDeliveryKept = "kept"
	// The pull request is open as a draft.
	ProgramTemplateDeliveryDraft = "draft"
	// CI passed on its head, and it is marked ready for review.
	ProgramTemplateDeliveryReady = "ready"
)

// Why a delivery went no further.
const (
	// No signed policy defines the repository's host, or the person has no connection to it that may push.
	ProgramTemplateDeliveryNoHost = "no_host"
	// Nobody answered within the pause limit.
	ProgramTemplateDeliveryUnanswered = "unanswered"
	// The person said no.
	ProgramTemplateDeliveryDeclined = "declined"
	// The branch on the host has commits that are not the program's.
	ProgramTemplateDeliveryTheirs = "theirs"
	// The branch and the default branch change the same lines.
	ProgramTemplateDeliveryConflict = "conflict"
	// A push or a request whose effect could not be read back, or an authority that changed meanwhile.
	ProgramTemplateDeliveryUncertain = "uncertain"
	// The pull request has all it may hold.
	ProgramTemplateDeliveryFull = "full"
	// The default branch has everything the pull request changed.
	ProgramTemplateDeliveryEmpty = "empty"
	// Its words hold a secret of the person's, so nothing was asked or sent.
	ProgramTemplateDeliverySecret = "secret"
)

// How CI stands on the delivered head.
const (
	ProgramTemplateCiPassing    = "passing"
	ProgramTemplateCiFailing    = "failing"
	ProgramTemplateCiUnfinished = "unfinished"
	// The host has no check for the commit, so nothing says it passes.
	ProgramTemplateCiNone = "none"
)

var (
	// The wait for the person ended with no answer. The schedule records it as its pause limit's.
	errTemplateUnanswered = fmt.Errorf("%w: the pull request waited for its person", ErrProgramSchedulePausedTimeout)
	// The person refused the pull request.
	errTemplateDeclined = errors.New("the person declined the template's pull request")
	// The connection or its signed rules can't carry the branch and its draft, so nobody was asked.
	errTemplateNoHost = errors.New("no connection carries the template's branch")
	errTemplateSecret = errors.New("a secret would go to the host")
)

// One finding a delivery fixes, by its rule and place.
type ProgramTemplateDeliveredFinding struct {
	Check string `json:"check"`
	Rule  string `json:"rule,omitempty"`
	Place string `json:"place,omitempty"`
	// The tool's own words, cut to a line.
	Text string `json:"text,omitempty"`
	// Its id in the program's check health (§41.13), which learns whether its pull request was merged.
	Id *Id `json:"id,omitempty"`
	// The thread whose yes suppressed it, nil for one that was fixed.
	Thread *Id `json:"thread,omitempty"`
	// What says from outside the code that a deleted name is gone (§41.18), "" for any other finding.
	Signal string `json:"signal,omitempty"`
	// What a "Changes checks:" pull request does about it, "" for a fix: ProgramTemplateChangeQuarantine and its like.
	Change string `json:"change,omitempty"`
}

// A pull request of the program's that its host shows merged or closed. The run that learns it records it once, and the
// program's next one is new.
type ProgramTemplateEndedPull struct {
	Branch string `json:"branch"`
	Pull   string `json:"pull"`
	Merged bool   `json:"merged,omitempty"`
}

// Whether a record's ended pull request is one a runner writes, none among them.
func (self *ProgramTemplateEndedPull) valid() bool {
	return self == nil || self.Pull != "" && templatePath(self.Branch) && strings.HasPrefix(self.Branch, "ur/")
}

// See the file header. Its zero value is no delivery.
type ProgramTemplateRunDelivery struct {
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	Repository string `json:"repository"`
	// The default branch it goes to, "" while no host was read.
	Target string `json:"target,omitempty"`
	Branch string `json:"branch"`
	Head   string `json:"head"`
	// The default branch's commit the branch was last brought up to.
	Base string `json:"base"`
	// The host's number of the pull request, "" before one is open, and the head it has there.
	Pull     string `json:"pull,omitempty"`
	PullHead string `json:"pull_head,omitempty"`
	// The branch's name in the member's EVS repository, "" where it is Branch: a run that ended between keeping its work
	// and recording it left Branch further on there.
	Kept string `json:"kept,omitempty"`
	// The branch's commits the host doesn't have, oldest first: a branch kept in EVS, or one ahead of its pull request.
	Unpushed []string                          `json:"unpushed,omitempty"`
	Title    string                            `json:"title"`
	Findings []ProgramTemplateDeliveredFinding `json:"findings,omitempty"`
	// Lines the whole branch adds and removes.
	Lines int `json:"lines"`
	// The person's answered request that covers this head's push, its draft and its ready mark (QD-2096).
	Request *Id `json:"request,omitempty"`
	// The independent review's verdict on the branch's work, nil where none judged it, and whether its person sent it
	// anyway: until then no run sends what failed without asking first (§49.8).
	Review     *HarnessReview `json:"review,omitempty"`
	SentAnyway bool           `json:"sent_anyway,omitempty"`
	// CI's state on Head, and how many of its checks failed.
	Ci        string `json:"ci,omitempty"`
	CiFailing int    `json:"ci_failing,omitempty"`
}

// A copy that shares no list.
func (self *ProgramTemplateRunDelivery) clone() *ProgramTemplateRunDelivery {
	if self == nil {
		return nil
	}
	copied := *self
	copied.Findings, copied.Unpushed = slices.Clone(self.Findings), slices.Clone(self.Unpushed)
	if self.Request != nil {
		request := *self.Request
		copied.Request = &request
	}
	copied.Review = self.Review.clone()
	return &copied
}

// The failed verdict its person hasn't sent it over yet, nil for none.
func (self *ProgramTemplateRunDelivery) unpassed() *HarnessReview {
	if self == nil || self.SentAnyway || !self.Review.failed() {
		return nil
	}
	return self.Review
}

// Whether a record's delivery is one a runner writes. Prefix is the program's own.
func (self *ProgramTemplateRunDelivery) valid() bool {
	return slices.Contains([]string{ProgramTemplateDeliveryKept, ProgramTemplateDeliveryDraft, ProgramTemplateDeliveryReady}, self.State) &&
		templatePath(self.Repository) && templatePath(self.Branch) && strings.HasPrefix(self.Branch, "ur/") &&
		(self.Kept == "" || templatePath(self.Kept) && strings.HasPrefix(self.Kept, "ur/")) &&
		(self.State == ProgramTemplateDeliveryKept || self.Pull != "") && (self.Pull == "") == (self.PullHead == "") &&
		(len(self.Unpushed) == 0 || self.Unpushed[len(self.Unpushed)-1] == self.Head) && self.Lines >= 0 && self.CiFailing >= 0 &&
		self.Review.valid() && (!self.SentAnyway || self.Review.failed())
}

// "CI failing: 1", the row a person reads beside the pull request, "" where CI passes or wasn't read.
func (self *ProgramTemplateRunDelivery) CiText() string {
	switch self.Ci {
	case ProgramTemplateCiFailing:
		return fmt.Sprintf("CI failing: %d", self.CiFailing)
	case ProgramTemplateCiUnfinished:
		return "CI didn't finish"
	}
	return ""
}

// The row T52 and `ur program checks` show for the open pull request, nil while there is none.
func (self *ProgramTemplateRunDelivery) status() *ProgramTemplatePullStatus {
	if self == nil || self.Pull == "" {
		return nil
	}
	ci := cmp.Or(self.Ci, ProgramTemplateCiNone)
	if self.Ci == ProgramTemplateCiFailing {
		ci = fmt.Sprintf("failing: %d", self.CiFailing)
	}
	return &ProgramTemplatePullStatus{Pull: self.Pull, Ci: ci}
}

// What the run's result says of the delivery, "" for nothing to say. No word of a tool, a host or an agent is in it.
func (self *ProgramTemplateRunDelivery) words() string {
	pull := "its pull request"
	if self.Pull != "" {
		pull = "pull request " + self.Pull
	}
	if strings.HasPrefix(self.Title, templateChangesTitle) {
		pull = strings.TrimPrefix(pull, "its ") + " to change checks"
		if self.Pull == "" {
			pull = "its " + pull
		}
	}
	text := ""
	switch self.Reason {
	case ProgramTemplateDeliveryNoHost:
		text = "its branch is kept: no connection can push it"
	case ProgramTemplateDeliveryUnanswered:
		text = pull + " waited for your tap, and its branch is kept"
	case ProgramTemplateDeliveryDeclined:
		text = "you declined " + pull
		if self.Pull != "" {
			text = "you declined the update of " + pull
		}
	case ProgramTemplateDeliveryTheirs:
		text = pull + " has commits that aren't the program's, so the program leaves it"
	case ProgramTemplateDeliveryConflict:
		text = pull + " and " + cmp.Or(self.Target, "the default branch") + " change the same lines, so it waits for you"
	case ProgramTemplateDeliveryUncertain:
		text = "the host didn't confirm " + pull + ", and its branch is kept"
	case ProgramTemplateDeliverySecret:
		text = pull + " would hold a secret, so its branch is kept and nothing was sent"
	case ProgramTemplateDeliveryFull:
		// the template's new fixes here, for as long as the person takes
		text = pull + " has all it may hold, and the rest waits for " +
			heldWaitOn(&HarnessWait{Row: "K-118", Cause: HarnessWaitPerson, Holds: HarnessWaitHoldsCall, On: "its review"}, time.Time{})
	case ProgramTemplateDeliveryEmpty:
		text = pull + " has nothing left to change, so close it"
	default:
		switch self.State {
		case ProgramTemplateDeliveryReady:
			text = pull + " is ready for review"
		case ProgramTemplateDeliveryDraft:
			text = pull + " is a draft"
		}
	}
	if self.SentAnyway && text != "" {
		text += "; you sent it over its review"
	}
	if ci := self.CiText(); ci != "" && text != "" {
		text += "; " + ci
	}
	return text
}

// A finding as a delivery names it: its check's name, its rule and place, and the tool's own message.
func templateDeliveredFinding(check ProgramTemplateCheck, finding string) ProgramTemplateDeliveredFinding {
	rule, place := templateFindingPlace(check, finding)
	return ProgramTemplateDeliveredFinding{Check: templateDeliveryLine(templateFindingName(check, finding), 80), Rule: templateDeliveryLine(rule, 80),
		Place: templateDeliveryLine(place, 256), Text: templateDeliveryLine(templateFindingText(finding), 160)}
}

// The message of a finding a tool wrote as JSON, else its whole line.
func templateFindingText(finding string) string {
	start := strings.IndexByte(finding, '{')
	if start < 0 {
		return finding
	}
	var value any
	if json.Unmarshal([]byte(finding[start:]), &value) != nil {
		return finding
	}
	for _, at := range []string{"Text", "message", "message.message", "message.rendered", "description", "body", "reason"} {
		if text, ok := templateJsonAt(value, at).(string); ok && text != "" {
			return text
		}
	}
	return ""
}

// text as one line that formats nothing where it is quoted: no backtick, no control and no line break.
func templateDeliveryLine(text string, limit int) string {
	text = strings.ReplaceAll(HarnessSanitizeLine(strings.Join(strings.Fields(strings.ToValidUTF8(text, "\uFFFD")), " ")), "`", "'")
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	if limit <= 1 {
		return ""
	}
	runes := []rune(text)
	return string(runes[:limit-1]) + "…"
}

// What a run says of itself, for the title and description of its pull request.
type templateDeliveryWords struct {
	name    string
	version string
	sha256  string
	why     string
	// "golangci-lint: passed", one line a check, the Harness's own.
	checks []string
	left   int
	// The agent's last message, quoted.
	summary string
	// Each new test that a mutant proved, with what it covers.
	tests []string
	// Whether they are a "Changes checks:" pull request's.
	changes bool
	// Whether they are the eval suite's proposals, and the reports they rest on (§41.19).
	evals   bool
	reports []string
	// Whether every one of these is a practice task, which rests on no report (§60.5).
	practices bool
	// The proposals whose reports are too long to stand here.
	unquoted int
	// Whether the whole reports stay with the runner, as a hosted repository's do.
	sealed bool
}

// What the run's result says where the proposals' branch couldn't be kept.
func (self *templateDeliveryWords) unkept() string {
	if self.evals {
		return "its proposals couldn't be kept"
	}
	return "its changes to checks couldn't be kept"
}

// "Guardrails: 12 fixes", "Changes checks: CI gate, 1 proposal".
func (self *templateDeliveryWords) title(findings int) string {
	if self.practices {
		if findings == 1 {
			return self.name + ": 1 practice task"
		}
		return fmt.Sprintf("%s: %d practice tasks", self.name, findings)
	}
	if self.evals {
		if findings == 1 {
			return self.name + ": 1 change to a rule"
		}
		return fmt.Sprintf("%s: %d changes to rules", self.name, findings)
	}
	if self.changes {
		if findings == 1 {
			return templateChangesTitle + " " + self.name + ", 1 proposal"
		}
		return fmt.Sprintf("%s %s, %d proposals", templateChangesTitle, self.name, findings)
	}
	if findings == 1 {
		return self.name + ": 1 fix"
	}
	return fmt.Sprintf("%s: %d fixes", self.name, findings)
}

// The line the person's tap shows: "Open pull request: Guardrails, 12 fixes in acme/api", "Open pull request: Changes
// checks: CI gate, 1 proposal in acme/api".
func (self *templateDeliveryWords) tapLine(repository string, findings int, update bool) string {
	verb := "Open"
	if update {
		verb = "Update"
	}
	if self.changes {
		return fmt.Sprintf("%s pull request: %s in %s", verb, self.title(findings), repository)
	}
	fixes := "1 fix"
	if findings != 1 {
		fixes = fmt.Sprintf("%d fixes", findings)
	}
	return fmt.Sprintf("%s pull request: %s, %s in %s", verb, self.name, fixes, repository)
}

// One finding as the description lists it.
func (self *ProgramTemplateDeliveredFinding) line() string {
	text := "`" + self.Check + "`"
	switch self.Change {
	case ProgramTemplateChangeQuarantine:
		text = "quarantine `" + self.Place + "`"
	case ProgramTemplateChangeIgnore:
		text = "ignore `" + self.Rule + "` at `" + self.Place + "`"
	case ProgramTemplateChangeOff:
		text = "turn off `" + self.Rule + "` in " + text
	case ProgramTemplateChangeRemove, ProgramTemplateChangeDraft, ProgramTemplateChangeAdd, ProgramTemplateChangePractice:
		text = self.evalLine()
	default:
		if self.Rule != "" && self.Rule != self.Check {
			text += " `" + self.Rule + "`"
		}
		if self.Place != "" {
			text += " at `" + self.Place + "`"
		}
	}
	if self.Text != "" {
		text += ": `" + self.Text + "`"
	}
	if self.Signal != "" {
		text += "; outside signal: `" + self.Signal + "`"
	}
	if self.Thread != nil {
		text += "; suppressed, as you answered in thread " + threadReviewId(*self.Thread)[:8]
	}
	return text
}

// The description (§41.12's body row).
func (self *templateDeliveryWords) body(findings []ProgramTemplateDeliveredFinding, files []string, settings *ProgramTemplateDeliverySettings) string {
	text := &strings.Builder{}
	fmt.Fprintf(text, "%s %s, SHA-256 %s\n", self.name, self.version, self.sha256)
	if self.changes {
		text.WriteString("\nNo fix depends on this pull request. Merge it, or close it and the program won't propose the same again.\n\n## Proposed\n\n")
	} else {
		if self.why != "" {
			fmt.Fprintf(text, "\n%s\n", self.why)
		}
		text.WriteString("\n## Fixed\n\n")
	}
	for _, finding := range findings {
		text.WriteString("- " + finding.line() + "\n")
	}
	for _, report := range self.reports {
		text.WriteString("\n## Report\n\n```json\n" + report + "\n```\n")
	}
	if self.unquoted != 0 {
		text.WriteString(fmt.Sprintf("\nToo long to be shown here: the reports of %d of these changes.\n", self.unquoted))
	}
	switch {
	case self.practices:
		text.WriteString("\nA model wrote these tasks. Each task's check failed with nothing done, failed on a wrong result and passed on the solution in its file, in rooms without a network. " +
			"A task counts once you merge it, so read its check first.\n")
	case self.evals && self.sealed:
		text.WriteString("\nThe whole reports are kept in the agents' enclave that measured them.\n")
	case self.evals:
		text.WriteString("\nThe whole reports are on the branch " + templateEvalBranch + " of the repository in UR.\n")
	}
	text.WriteString("\n## Changed\n\n")
	for _, file := range files {
		text.WriteString("- `" + templateDeliveryLine(file, 512) + "`\n")
	}
	if len(self.tests) != 0 {
		text.WriteString("\n## New tests\n\n")
		for _, test := range self.tests {
			text.WriteString("- " + templateDeliveryLine(test, 300) + "\n")
		}
	}
	if len(self.checks) != 0 {
		text.WriteString("\n## Checks\n\n")
		for _, check := range self.checks {
			text.WriteString("- " + templateDeliveryLine(check, 200) + "\n")
		}
	}
	if 0 < self.left {
		fmt.Fprintf(text, "\n%d left as they were, in the baseline.\n", self.left)
	}
	if summary := templateDeliveryLine(self.summary, settings.SummaryMaxCharCount); summary != "" {
		// quoted as code, so its words reach nobody and format nothing
		text.WriteString("\n## The agent's summary\n\n`" + summary + "`\n")
	}
	return text.String()
}

// The repository as its host answers now, read through the person's connection.
type templateHostState struct {
	// The default branch and its head.
	Target     string
	TargetHead string
	// The account the person's connection signed in as.
	Account string
}

// One pull request of the repository's own branch.
type templateHostPull struct {
	Branch string
	Head   string
	Draft  bool
	// It is open no more, and whether it was merged.
	Closed bool
	Merged bool
}

// A connected host as delivery uses it. Every effect runs outside the agents' container and only after the person's
// tap; without a signed definition that lists git's receive endpoint as a send there is none (§25.8).
type templatePublishHost interface {
	// Finds the repository through the person's connection and reads its default branch. The other methods are for it.
	State(ctx context.Context) (*templateHostState, error)
	// The pull request of that number, nil for one from no branch of the repository's own.
	Pull(ctx context.Context, number string) (*templateHostPull, error)
	// The head of a branch of the repository State read, "" where the host has none.
	Head(ctx context.Context, branch string) (string, error)
	// The number of the one pull request open from a branch of the repository's own, "" for none and for more than one.
	Open(ctx context.Context, branch string) (string, error)
	// Asks the person once for the push, the draft and its ready mark together (QD-2096), waits until the pause limit,
	// then pushes and sends the draft. errTemplateUnanswered and errTemplateDeclined say that nothing left. Any other
	// error may come with the request that the person answered, since what it covers may have left.
	Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error)
	// CI's checks on a commit: how many failed, whether any is still going, and whether there are any.
	Checks(ctx context.Context, head string) (failed int, going bool, found bool, err error)
	// Marks a draft ready under the answered request that delivered its head, where the signed policy grants it and CI
	// still passes there.
	Ready(ctx context.Context, delivery *ProgramTemplateRunDelivery) error
}

// What one tap covers.
type templateDeliverArgs struct {
	proposal programPullProposal
	// The line the tap shows.
	line string
	// What a parked install changes that its preview didn't list, which the tap shows too. "" for nothing.
	difference string
	branch     ProgramTemplateBranch
	// The branch's pack, for the push.
	pack *EvsGitPackWriter
	// The failed review the person must send it over before the tap itself (§49.8), nil for none.
	review *HarnessReview
}

// What came of it.
type templateDelivered struct {
	Pull    string
	Request Id
}

// One run's delivery. The scheduler makes it; no agent, tool or guest reaches it.
type templateDelivery struct {
	settings *ProgramTemplateDeliverySettings
	clock    Clock
	words    templateDeliveryWords
	template string
	prefix   string
	// What stands before the day in a new branch's name, "" for a fix's.
	mark       string
	repository string
	program    Id
	run        Id
	connection Id
	clientId   Id
	base       string
	// What the program last delivered here and is still its own, nil for none.
	prior   *ProgramTemplateRunDelivery
	objects *templateObjects
	host    templatePublishHost
	// Rechecks the claim, the approval and the runner before each effect.
	current func(ctx context.Context) error
	// The program's version this run's findings were recorded as, zero for none.
	observed Id
	// Set by start. ended is what the last run delivered, now merged or closed.
	ended  *ProgramTemplateRunDelivery
	merged bool
	last   string
	state  *templateHostState
	taken  bool
	files  map[string]string
	// The changes to checks the person declined or closed, by their keys.
	refused map[string]bool
	// The run's own review of its finished work, set before keep, nil where it had none.
	review *HarnessReview
	// Set by keep.
	built *templateBuilt
	// The device's secrets, which no branch and no pull request may take to the host. Nil keeps nothing at all.
	secrets func() (SafetySecretMatcher, error)
	// Hears of the pull request as soon as the host has it, before the wait for its CI. Nil for nobody.
	landed func(delivery *ProgramTemplateRunDelivery)
}

// Reads where the program's own work stands and answers the tree the run starts from, nil for the default branch's.
// A second answer ends the run before its agent: the pull request is another's now, or it can't take more.
func (self *templateDelivery) start(ctx context.Context, files map[string]string, controlled func(string) bool) (map[string]string, *ProgramTemplateRunDelivery, error) {
	self.files = files
	if self.prior != nil {
		self.last = self.prior.Branch
	}
	if self.host != nil {
		state, err := self.host.State(ctx)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		switch {
		case err == nil:
			// a host out of reach leaves the run its work: the branch is kept
			self.state = state
		case errors.Is(err, errTemplateNoHost):
			self.host = nil
		}
	}
	prior := self.prior
	uncertain := prior != nil && prior.Reason == ProgramTemplateDeliveryUncertain && len(prior.Unpushed) != 0
	if uncertain && self.state == nil && prior.Request != nil {
		// the person answered for it, so it may be there: a commit built over it now would hide which one the host holds
		return nil, prior.clone(), nil
	}
	if uncertain && self.state != nil {
		confirmed, err := self.confirmed(ctx, prior)
		if err != nil {
			// it may be there: starting over now could open a second one
			return nil, prior.clone(), ctx.Err()
		}
		prior, self.prior = confirmed, confirmed
	}
	if prior == nil || self.objects == nil || prior.Pull == "" && (prior.Reason == ProgramTemplateDeliveryDeclined || self.settings.UnpushedMaxCount <= len(prior.Unpushed)) {
		self.prior = nil
		return nil, nil, nil
	}
	if prior.Pull != "" {
		if self.state == nil {
			// the host can't be read now, so whether the pull request is still open isn't known
			held := prior.clone()
			held.Reason = ProgramTemplateDeliveryUncertain
			return nil, held, nil
		}
		pull, err := self.host.Pull(ctx, prior.Pull)
		if err != nil {
			held := prior.clone()
			held.Reason = ProgramTemplateDeliveryUncertain
			return nil, held, ctx.Err()
		}
		if pull == nil || pull.Closed {
			// merged or closed: the program starts a new one
			self.ended, self.merged, self.prior = prior, pull != nil && pull.Merged, nil
			return nil, nil, nil
		}
		if pull.Head != prior.PullHead || pull.Branch != prior.Branch {
			held := prior.clone()
			held.Reason = ProgramTemplateDeliveryTheirs
			return nil, held, nil
		}
		// an answered request pushed Head, and CI or the person may have moved on since
		if len(prior.Unpushed) == 0 {
			prior = prior.clone()
			prior.Reason, prior.State = "", ProgramTemplateDeliveryDraft
			if !pull.Draft {
				prior.State = ProgramTemplateDeliveryReady
			}
			self.checks(ctx, prior)
			if prior.Base == self.base {
				self.ready(ctx, prior)
			}
			// a draft behind the default branch stays one until CI passes on its update, since no mark is ever taken back
			self.prior = prior
		}
	} else if self.state != nil {
		if head, err := self.host.Head(ctx, prior.Branch); head != "" {
			// a branch that was never pushed is on the host all the same: it is not this program's
			self.prior = nil
			return nil, nil, ctx.Err()
		} else if err != nil && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		// a host that didn't answer is asked again before the push, which starts no branch that is there already
	}
	taken, err := self.objects.takeUp(ctx, files, prior.Base, prior.Head, controlled)
	switch {
	case errors.Is(err, errTemplateBranchConflict):
		if prior.Pull == "" {
			// nobody has seen it: the run begins again from the default branch
			self.prior = nil
			return nil, nil, nil
		}
		held := prior.clone()
		held.Reason = ProgramTemplateDeliveryConflict
		return nil, held, nil
	case err != nil && prior.Pull == "":
		// a kept branch the member removed is gone
		self.prior = nil
		return nil, nil, ctx.Err()
	case err != nil:
		return nil, nil, err
	}
	if maps.Equal(taken, files) {
		if prior.Pull == "" {
			self.prior = nil
			return nil, nil, nil
		}
		held := prior.clone()
		held.Reason = ProgramTemplateDeliveryEmpty
		return nil, held, nil
	}
	self.taken = true
	if findings, lines := self.room(); (findings == 0 || lines == 0) && !self.behind() && !self.unasked() {
		held := prior.clone()
		held.Reason = ProgramTemplateDeliveryFull
		return nil, held, nil
	}
	return taken, nil, nil
}

// Where a push or a draft stands whose answer was lost: it is the program's where the host's branch is at the very commit
// the program built, with one pull request open from it. Any other head leaves it as it was, and nothing is sent again.
func (self *templateDelivery) confirmed(ctx context.Context, prior *ProgramTemplateRunDelivery) (*ProgramTemplateRunDelivery, error) {
	number := prior.Pull
	if number == "" {
		head, err := self.host.Head(ctx, prior.Branch)
		if err != nil || head != prior.Head {
			return prior, err
		}
		if number, err = self.host.Open(ctx, prior.Branch); err != nil || number == "" {
			return prior, err
		}
	}
	pull, err := self.host.Pull(ctx, number)
	if err != nil || pull == nil || pull.Branch != prior.Branch || pull.Head != prior.Head {
		return prior, err
	}
	confirmed := prior.clone()
	confirmed.Pull, confirmed.PullHead, confirmed.Unpushed, confirmed.Reason = number, prior.Head, nil, ""
	confirmed.State = ProgramTemplateDeliveryDraft
	if !pull.Draft {
		confirmed.State = ProgramTemplateDeliveryReady
	}
	return confirmed, nil
}

// What the check health learns of the findings of a pull request that ended: merged, each was acted on, and closed, none
// (§41.13). A finding the health's window no longer has is passed over.
func (self *templateDelivery) outcomes(health *templateHealthRecord) []templateObservation {
	if self == nil || self.ended == nil || health == nil {
		return nil
	}
	var changes []templateObservation
	for _, rule := range health.Rules {
		for _, finding := range rule.Findings {
			if finding.Fixed && !finding.Closed && slices.ContainsFunc(self.ended.Findings, func(delivered ProgramTemplateDeliveredFinding) bool {
				return delivered.Id != nil && *delivered.Id == finding.Id
			}) {
				changes = append(changes, templateObservation{Rule: rule.Rule, FindingId: finding.Id, Fixed: true, Closed: true, Merged: self.merged})
			}
		}
	}
	return changes
}

// How many findings and lines a run may still add.
func (self *templateDelivery) room() (int, int) {
	findings, lines := self.settings.FindingMaxCount, self.settings.LineMaxCount
	if self.taken {
		findings -= len(self.prior.Findings)
		lines -= self.prior.Lines
	}
	return max(findings, 0), max(lines, 0)
}

// ur/guardrails/20261214, the day the run began, in UTC as its record's times are.
func (self *templateDelivery) branchName(suffix string) string {
	return self.prefix + self.mark + self.clock.Now().UTC().Format("20060102") + suffix
}

// The lines a branch adds and removes against the default branch.
func templateBranchLines(files, candidate map[string]string, limit int) int {
	paths := maps.Clone(files)
	maps.Copy(paths, candidate)
	lines := 0
	for name := range paths {
		if files[name] != candidate[name] {
			lines += templateEditedLines(files[name], candidate[name], limit)
		}
	}
	return lines
}

// Keeps the run's branch in the member's repository while its checkout is still open. Nothing leaves here, and an error
// says that not even the branch was kept.
func (self *templateDelivery) keep(ctx context.Context, candidate map[string]string, findings []ProgramTemplateDeliveredFinding) (*ProgramTemplateRunDelivery, error) {
	if self.objects == nil {
		return nil, ErrProgramTemplateUnavailable
	}
	if err := self.current(ctx); err != nil {
		return nil, err
	}
	if err := self.withoutSecrets(self.files, candidate); err != nil {
		return nil, err
	}
	result := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryKept, Repository: self.repository, Branch: self.branchName(""),
		Base: self.base, Findings: slices.Clone(findings), Lines: templateBranchLines(self.files, candidate, self.settings.LineMaxCount)}
	commit := &templateCommit{base: self.base, files: self.files, candidate: candidate, name: self.words.name, clientId: self.clientId, now: self.clock.Now()}
	if self.taken {
		result.Findings = slices.Concat(self.prior.Findings, findings)
		result.Branch, result.Target = self.prior.Branch, self.prior.Target
		result.State, result.Pull, result.PullHead = self.prior.State, self.prior.Pull, self.prior.PullHead
		commit.old, commit.unpushed, commit.contained = self.prior.Head, self.prior.Unpushed, self.prior.Base == self.base
		result.Kept = self.prior.Kept
	} else if self.named(ctx, result.Branch) {
		result.Branch = self.branchName("-" + self.run.String()[:8])
	}
	if self.review != nil {
		result.Review = self.review.clone()
	} else if self.taken && (len(findings) == 0 || self.prior.Review.failed()) {
		// nothing judged it since, so the earlier verdict stands, and a pass only while the work is the same
		result.Review, result.SentAnyway = self.prior.Review.clone(), self.prior.SentAnyway
	}
	if self.settings.FindingMaxCount < len(result.Findings) || self.settings.LineMaxCount < result.Lines {
		return nil, fmt.Errorf("%w: more than one pull request holds", ErrProgramInvalid)
	}
	result.Title = self.words.title(len(result.Findings))
	commit.branch = cmp.Or(result.Kept, result.Branch)
	commit.message = result.Title + "\n\n" + self.words.name + " " + self.words.version
	built, err := self.objects.build(ctx, commit)
	if err != nil {
		return nil, err
	}
	if err := self.objects.guest.KeepTemplateBranch(ctx, self.objects.checkout, &built.branch); err != nil {
		aside := self.branchName("-" + self.run.String()[:8])
		if ctx.Err() != nil || aside == commit.branch {
			return nil, err
		}
		// an earlier run kept its work there and ended before it could say so: this one stands beside it
		built.branch.Name, built.branch.Old = aside, ""
		if err := self.objects.guest.KeepTemplateBranch(ctx, self.objects.checkout, &built.branch); err != nil {
			return nil, err
		}
		result.Kept = aside
		if !self.taken {
			result.Branch, result.Kept = aside, ""
		}
	}
	result.Head, result.Unpushed = built.branch.Head, built.commits
	self.built = built
	return result, nil
}

// Refuses work that brings a secret into a file, which the refusal names without it, and leaves out an agent's summary
// that holds one.
func (self *templateDelivery) withoutSecrets(before, candidate map[string]string) error {
	if self.secrets == nil {
		return ErrProgramTemplateUnavailable
	}
	secrets, err := self.secrets()
	if err != nil {
		return err
	}
	changed := map[string]string{}
	for name, text := range candidate {
		if have, ok := before[name]; !ok || have != text {
			changed[name] = text
		}
	}
	if name := templateSecretFile(before, changed, secrets); name != "" {
		return fmt.Errorf("%w: %s", errTemplateSecret, name)
	}
	if SafetySecretHolds(self.words.summary, secrets) {
		self.words.summary = ""
	}
	return nil
}

// The outward action a run's finished work leads to, for its reviewer: one push, one draft and its ready mark (§41.12).
func (self *templateDelivery) preview() string {
	branch, target := self.branchName(""), "the default branch"
	if self.state != nil && self.state.Target != "" {
		target = self.state.Target
	}
	switch {
	case self.taken && self.prior.Pull != "":
		return fmt.Sprintf("Update pull request %s in %s: push %s, against %s", self.prior.Pull, self.repository, self.prior.Branch, target)
	case self.host == nil:
		return fmt.Sprintf("Keep the branch %s in %s. No connection can push it", branch, self.repository)
	}
	if self.taken {
		branch = self.prior.Branch
	}
	return fmt.Sprintf("Open one draft pull request in %s: push %s, against %s, and mark it ready once CI passes", self.repository, branch, target)
}

// Whether a new branch's name is taken: on the host, as a pull request since closed or merged left it, or by an earlier
// run's kept branch.
func (self *templateDelivery) named(ctx context.Context, branch string) bool {
	if strings.HasPrefix(self.last, branch) {
		return true
	}
	if self.state == nil {
		return false
	}
	head, err := self.host.Head(ctx, branch)
	return err != nil || head != ""
}

// The person's one tap on a kept branch, then the push, the draft and CI. It needs the checkout no more, so it may wait
// longer than the run's own work. The answer always says where the work is; an error says that the pause limit or a
// lost authority ended the run.
func (self *templateDelivery) propose(ctx context.Context, kept *ProgramTemplateRunDelivery) (*ProgramTemplateRunDelivery, error) {
	result, built := kept.clone(), self.built
	switch {
	case result == nil || built == nil || built.branch.Head != result.Head:
		return result, ErrProgramInvalid
	case self.host == nil || self.connection == (Id{}):
		result.Reason = ProgramTemplateDeliveryNoHost
		return result, nil
	case self.state == nil:
		result.Reason = ProgramTemplateDeliveryUncertain
		return result, nil
	}
	result.Target = self.state.Target
	proposal := programPullProposal{Program: self.program, Run: self.run, Connection: self.connection, Repository: self.repository,
		Target: self.state.Target, Base: self.base, Branch: result.Branch, OldHead: result.PullHead, NewHead: result.Head, Pull: result.Pull,
		Commits: slices.Clone(built.commits), Files: slices.Clone(built.files), Title: result.Title,
		Body: self.words.body(result.Findings, built.files, self.settings)}
	if err := self.current(ctx); err != nil {
		return result, err
	}
	delivered, err := self.host.Deliver(ctx, &templateDeliverArgs{proposal: proposal, branch: built.branch, pack: built.pack,
		line: self.words.tapLine(self.repository, len(result.Findings), result.Pull != ""), review: result.unpassed()})
	switch {
	case errors.Is(err, errTemplateUnanswered):
		result.Reason = ProgramTemplateDeliveryUnanswered
		return result, err
	case errors.Is(err, errTemplateDeclined):
		result.Reason = ProgramTemplateDeliveryDeclined
		return result, nil
	case errors.Is(err, errTemplateNoHost) && (delivered == nil || delivered.Request == (Id{})):
		result.Reason = ProgramTemplateDeliveryNoHost
		return result, nil
	case errors.Is(err, errTemplateSecret):
		result.Reason = ProgramTemplateDeliverySecret
		return result, nil
	case err != nil:
		result.Reason = ProgramTemplateDeliveryUncertain
		if delivered != nil && delivered.Request != (Id{}) {
			// the next run reads the host, and may mark ready what this answer covered
			result.Request = &delivered.Request
		}
		return result, ctx.Err()
	}
	if result.State != ProgramTemplateDeliveryReady {
		// a pull request already marked ready stays so: the program has no request that takes the mark back
		result.State = ProgramTemplateDeliveryDraft
	}
	result.Pull, result.PullHead, result.Unpushed = delivered.Pull, result.Head, nil
	result.Request = &delivered.Request
	result.SentAnyway = result.Review.failed()
	if self.landed != nil {
		self.landed(result)
	}
	self.watch(ctx, result)
	return result, nil
}

// CI on a commit now.
func (self *templateDelivery) checks(ctx context.Context, result *ProgramTemplateRunDelivery) bool {
	failed, going, found, err := self.host.Checks(ctx, result.Head)
	result.CiFailing = 0
	switch {
	case err != nil || going && failed == 0:
		result.Ci = ProgramTemplateCiUnfinished
		return false
	case 0 < failed:
		result.Ci, result.CiFailing = ProgramTemplateCiFailing, failed
	case !found:
		result.Ci = ProgramTemplateCiNone
		return false
	default:
		result.Ci = ProgramTemplateCiPassing
	}
	return true
}

// Waits for CI on the draft, at most the setting's time and never past the run's own end, and marks it ready where it
// passes. Whatever it can't learn or do leaves the draft for the next run (K-116).
func (self *templateDelivery) watch(ctx context.Context, result *ProgramTemplateRunDelivery) {
	if self.checks(ctx, result) {
		self.ready(ctx, result)
		return
	}
	if self.settings.CiWaitTimeout <= 0 || self.settings.CiPollInterval <= 0 {
		return
	}
	wait := &HarnessWait{Row: "K-116", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the repository's CI",
		Deadline: self.clock.Now().Add(self.settings.CiWaitTimeout)}
	if _, err := waitForWork(ctx, self.clock, wait, func(ctx context.Context) (struct{}, error) {
		for remaining := self.settings.CiWaitTimeout; 0 < remaining; remaining = wait.Deadline.Sub(self.clock.Now()) {
			select {
			case <-ctx.Done():
				return struct{}{}, ctx.Err()
			case <-self.clock.After(min(remaining, self.settings.CiPollInterval)):
			}
			if self.checks(ctx, result) {
				return struct{}{}, nil
			}
		}
		return struct{}{}, ErrHarnessWaitDeadline
	}); err == nil {
		self.ready(ctx, result)
	}
}

// Marks a draft whose CI passes ready. A host or a policy that doesn't let the program leaves it to the person.
func (self *templateDelivery) ready(ctx context.Context, result *ProgramTemplateRunDelivery) {
	if result.State != ProgramTemplateDeliveryDraft || result.Ci != ProgramTemplateCiPassing || result.Request == nil || self.current(ctx) != nil {
		return
	}
	if err := self.host.Ready(ctx, result.clone()); err == nil {
		result.State = ProgramTemplateDeliveryReady
	}
}

// Whether an open pull request is behind the default branch, so a run with nothing to add still brings it up to date.
func (self *templateDelivery) behind() bool {
	return self.taken && self.prior.Base != self.base
}

// Whether the branch taken up has commits its person hasn't answered for, so a run with nothing to add asks again.
func (self *templateDelivery) unasked() bool {
	return self.taken && len(self.prior.Unpushed) != 0
}
