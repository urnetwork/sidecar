//go:build !ios_extension && !sidecar_http

// A template's delivery against a git host in memory: one pull request at a time, the program's own alone, kept in
// EVS where nobody answers, and never ready while red.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A host that answers as its fields say and notes what reached it.
type templateTestHost struct {
	target   string
	branches map[string]string
	pulls    map[string]templateHostPull
	answer   error
	checks   []func() (int, bool, bool, error)
	asked    []*templateDeliverArgs
	readied  []string
	noReady  bool
	// What a read of the repository answers in place of its state, nil for the state.
	away error
	// The answer to a push and its draft gets lost, before the draft with undrafted.
	lost, undrafted bool
	// Reads of a branch's head fail.
	unread bool
}

var _ templatePublishHost = (*templateTestHost)(nil)

// The target and the account, unless the host is away.
func (self *templateTestHost) State(ctx context.Context) (*templateHostState, error) {
	if self.away != nil {
		return nil, self.away
	}
	return &templateHostState{Target: "main", TargetHead: self.target, Account: "dana@example.com"}, nil
}

// The pull request by its number, nil for none.
func (self *templateTestHost) Pull(ctx context.Context, number string) (*templateHostPull, error) {
	if pull, open := self.pulls[number]; open {
		return &pull, nil
	}
	return nil, nil
}

// The branch's head, "" for none.
func (self *templateTestHost) Head(ctx context.Context, branch string) (string, error) {
	if self.unread {
		return "", errors.New("no answer")
	}
	return self.branches[branch], nil
}

// The one pull request open from branch, "" for none or several.
func (self *templateTestHost) Open(ctx context.Context, branch string) (string, error) {
	open := []string{}
	for number, pull := range self.pulls {
		if pull.Branch == branch && !pull.Closed {
			open = append(open, number)
		}
	}
	if len(open) != 1 {
		return "", nil
	}
	return open[0], nil
}

// Pushes the proposal and opens its request, unless the branch moved or the test answers for it.
func (self *templateTestHost) Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error) {
	self.asked = append(self.asked, args)
	if self.answer != nil {
		return nil, self.answer
	}
	proposal := args.proposal
	if self.branches[proposal.Branch] != proposal.OldHead {
		return nil, errProgramPullParked
	}
	number := proposal.Pull
	draft := true
	if number == "" {
		number = fmt.Sprint(len(self.pulls) + 1)
	} else {
		draft = self.pulls[number].Draft
	}
	self.branches[proposal.Branch] = proposal.NewHead
	if self.undrafted {
		return &templateDelivered{Request: NewId()}, errors.New("the synthetic answer was lost")
	}
	self.pulls[number] = templateHostPull{Branch: proposal.Branch, Head: proposal.NewHead, Draft: draft}
	if self.lost {
		return &templateDelivered{Request: NewId()}, errors.New("the synthetic answer was lost")
	}
	return &templateDelivered{Pull: number, Request: NewId()}, nil
}

// The next look at CI, the last one repeated; no checks where none is set.
func (self *templateTestHost) Checks(ctx context.Context, head string) (int, bool, bool, error) {
	if len(self.checks) == 0 {
		return 0, false, true, nil
	}
	next := self.checks[0]
	if 1 < len(self.checks) {
		self.checks = self.checks[1:]
	}
	return next()
}

// Marks the request ready, on a host that knows how.
func (self *templateTestHost) Ready(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	if self.noReady {
		return errTemplateNoHost
	}
	self.readied = append(self.readied, delivery.Head)
	pull := self.pulls[delivery.Pull]
	pull.Draft = false
	self.pulls[delivery.Pull] = pull
	return nil
}

// A host's CI that always answers the same: how many checks failed, whether some still run, and whether there are any.
func templateTestChecks(failed int, going, found bool) func() (int, bool, bool, error) {
	return func() (int, bool, bool, error) { return failed, going, found, nil }
}

// A clock its waits move: a delivery waits only between two looks at CI, so After passes that time at once. The
// package's own tests cannot use sidecartest's clock, which imports this package.
type templateTestClock struct {
	RealClock
	stateLock sync.Mutex
	now       time.Time
}

// The time its waits moved it to.
func (self *templateTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// Moves the time on.
func (self *templateTestClock) Advance(by time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(by)
}

// Passes timeout at once.
func (self *templateTestClock) After(timeout time.Duration) <-chan time.Time {
	self.Advance(timeout)
	fired := make(chan time.Time, 1)
	fired <- self.Now()
	return fired
}

// One schedule's runs over one repository and one host, a week apart.
type templateTestDelivery struct {
	repository *templateTestRepository
	host       *templateTestHost
	clock      *templateTestClock
	files      map[string]string
	base       string
	last       *ProgramTemplateRunDelivery
	// what the next run's own review says of its work
	review *HarnessReview
}

// Those runs before the first one, nothing pushed.
func newTemplateTestDelivery(t *testing.T) *templateTestDelivery {
	t.Helper()
	self := &templateTestDelivery{repository: newTemplateTestRepository(), files: templateTestTree(),
		host:  &templateTestHost{branches: map[string]string{}, pulls: map[string]templateHostPull{}},
		clock: &templateTestClock{now: time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)}}
	self.base = self.repository.commit(t, self.files)
	return self
}

// The next run's delivery over the same repository and host.
func (self *templateTestDelivery) run() *templateDelivery {
	settings := DefaultProgramTemplateDeliverySettings()
	return &templateDelivery{settings: settings, clock: self.clock, words: templateDeliveryWords{name: "Guardrails", version: "1.0.0", sha256: "ab", why: "Findings shrink.",
		checks: []string{"golangci-lint: passed"}, left: 3, summary: "Handled the errors.\n# not a heading `x` @dana"},
		prefix: "ur/guardrails/", repository: "acme/api", program: NewId(), run: NewId(), connection: NewId(), clientId: NewId(), base: self.base,
		prior: self.last.clone(), objects: &templateObjects{guest: self.repository, settings: settings}, host: self.host,
		current: func(ctx context.Context) error { return ctx.Err() },
		secrets: func() (SafetySecretMatcher, error) { return templateTestSecret("synthetic-credential"), nil }}
}

// main moves on by change.
func (self *templateTestDelivery) advance(t *testing.T, change map[string]string) {
	t.Helper()
	self.files = maps.Clone(self.files)
	maps.Copy(self.files, change)
	self.base = self.repository.commit(t, self.files, self.base)
	self.clock.Advance(7 * 24 * time.Hour)
}

// One run that writes edit over the tree it starts from.
func (self *templateTestDelivery) deliver(t *testing.T, edit map[string]string, findings ...ProgramTemplateDeliveredFinding) (*ProgramTemplateRunDelivery, error) {
	t.Helper()
	ctx, delivery := context.Background(), self.run()
	start, held, err := delivery.start(ctx, self.files, func(name string) bool { return name == "run.sh" })
	if err != nil {
		t.Fatal(err)
	}
	if held != nil {
		self.last = held
		return held, nil
	}
	if start == nil {
		start = self.files
	}
	candidate := maps.Clone(start)
	maps.Copy(candidate, edit)
	delivery.review = self.review
	kept, err := delivery.keep(ctx, candidate, findings)
	if err != nil {
		t.Fatal(err)
	}
	if kept.State == ProgramTemplateDeliveryKept && kept.Pull != "" {
		t.Fatalf("a kept branch with pull request %q", kept.Pull)
	}
	result, err := delivery.propose(ctx, kept)
	if !result.valid() {
		t.Fatalf("the record would refuse %+v", result)
	}
	self.last = result
	return result, err
}

// A finding of errcheck at place, which the run fixed.
func templateTestFinding(place string) ProgramTemplateDeliveredFinding {
	return ProgramTemplateDeliveredFinding{Check: "errcheck", Rule: "errcheck", Place: place, Text: "Error return value is not checked"}
}

// A delivery asks its person for the one draft with its files and commits named, and marks it ready once its CI passed.
func TestTemplateDeliveryOpensOneDraftAndMarksItReady(t *testing.T) {
	world := newTemplateTestDelivery(t)
	result, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"), templateTestFinding("api/user.go:2"))
	if err != nil {
		t.Fatal(err)
	}
	if result.State != ProgramTemplateDeliveryReady || result.Pull != "1" || result.Branch != "ur/guardrails/20261214" || result.Ci != ProgramTemplateCiPassing ||
		result.Head != world.host.branches[result.Branch] || len(result.Unpushed) != 0 || result.Request == nil || !slices.Equal(world.host.readied, []string{result.Head}) {
		t.Fatalf("the delivery is %+v", result)
	}
	asked := world.host.asked[0]
	if asked.line != "Open pull request: Guardrails, 2 fixes in acme/api" || asked.proposal.Title != "Guardrails: 2 fixes" || asked.proposal.Target != "main" ||
		!slices.Equal(asked.proposal.Files, []string{"api/user.go"}) || !slices.Equal(asked.proposal.Commits, []string{result.Head}) {
		t.Fatalf("the person was asked %q for %+v", asked.line, asked.proposal)
	}
	body := asked.proposal.Body
	for _, want := range []string{"Guardrails 1.0.0, SHA-256 ab\n", "- `errcheck` at `api/user.go:2`: `Error return value is not checked`\n", "- golangci-lint: passed\n",
		"## The agent's summary\n\n`Handled the errors. # not a heading 'x' @dana`\n"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the description lacks %q:\n%s", want, body)
		}
	}
}

// A later run adds to the pull request that is open, over what main has by then, and opens a new one once that is
// merged.
func TestTemplateDeliveryAddsToItsOpenPullRequest(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.host.checks = []func() (int, bool, bool, error){templateTestChecks(1, false, true)}
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil || first.State != ProgramTemplateDeliveryDraft || first.CiText() != "CI failing: 1" || len(world.host.readied) != 0 {
		t.Fatalf("a red pull request is %+v, %v", first, err)
	}
	world.advance(t, map[string]string{"web/page.ts": "newer\n"})
	world.host.checks = nil
	second, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1"))
	if err != nil || second.Pull != first.Pull || second.Branch != first.Branch || len(world.host.pulls) != 1 || len(second.Findings) != 2 || second.State != ProgramTemplateDeliveryReady {
		t.Fatalf("the second run delivers %+v, %v", second, err)
	}
	if asked := world.host.asked[1]; asked.proposal.OldHead != first.Head || asked.proposal.Pull != first.Pull || asked.line != "Update pull request: Guardrails, 2 fixes in acme/api" {
		t.Fatalf("the update asks %q for %+v", asked.line, asked.proposal)
	}
	held, _ := world.repository.read(t, second.Head)
	if want := map[string]string{"run.sh": world.files["run.sh"], "api/user.go": "fixed\n", "api/item.go": "fixed\n", "web/page.ts": "newer\n"}; !maps.Equal(held, want) {
		t.Fatalf("the branch holds %v", held)
	}
	// merged: the next run opens a new one
	merged := world.host.pulls[first.Pull]
	merged.Closed, merged.Merged = true, true
	world.host.pulls[first.Pull] = merged
	world.advance(t, held)
	third, err := world.deliver(t, map[string]string{"web/page.ts": "fixed\n"}, templateTestFinding("web/page.ts:1"))
	if err != nil || third.Branch != "ur/guardrails/20261228" || third.Pull == first.Pull || len(third.Findings) != 1 || world.host.asked[2].proposal.Pull != "" {
		t.Fatalf("after a merge the run delivers %+v, %v", third, err)
	}
}

// A delivery nobody answered is kept and taken up by the next run. A no is an answer, after which the next run starts
// anew.
func TestTemplateDeliveryKeepsWhatNobodyAnswered(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.host.answer = errTemplateUnanswered
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if !errors.Is(err, ErrProgramSchedulePausedTimeout) || first.State != ProgramTemplateDeliveryKept || first.Reason != ProgramTemplateDeliveryUnanswered ||
		world.repository.refs[first.Branch] != first.Head || len(world.host.branches) != 0 {
		t.Fatalf("an unanswered delivery is %+v, %v", first, err)
	}
	world.host.answer = nil
	world.advance(t, map[string]string{"web/page.ts": "newer\n"})
	second, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1"))
	if err != nil || second.Branch != first.Branch || second.Pull == "" || len(second.Findings) != 2 {
		t.Fatalf("the run after takes up %+v, %v", second, err)
	}
	if proposal := world.host.asked[1].proposal; proposal.OldHead != "" || !slices.Equal(proposal.Commits, []string{first.Head, second.Head}) {
		t.Fatalf("the push carries %v from %q", proposal.Commits, proposal.OldHead)
	}
	// a "no" is an answer: the next run starts anew
	world = newTemplateTestDelivery(t)
	world.host.answer = errTemplateDeclined
	refused, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil || refused.Reason != ProgramTemplateDeliveryDeclined || refused.State != ProgramTemplateDeliveryKept {
		t.Fatalf("a declined delivery is %+v, %v", refused, err)
	}
	world.host.answer = nil
	again, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1"))
	if err != nil || again.Branch == refused.Branch || len(again.Findings) != 1 {
		t.Fatalf("after a no the run delivers %+v, %v", again, err)
	}
}

// A run that ended between keeping its branch and recording it leaves the branch further on than the record says.
func TestTemplateDeliveryStandsBesideAnUnrecordedBranch(t *testing.T) {
	world := newTemplateTestDelivery(t)
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil {
		t.Fatal(err)
	}
	unrecorded := world.repository.commit(t, templateTestTree(), first.Head)
	world.repository.refs[first.Branch] = unrecorded
	for week, place := range []string{"api/item.go", "web/page.ts"} {
		world.advance(t, nil)
		next, err := world.deliver(t, map[string]string{place: "fixed\n"}, templateTestFinding(place+":1"))
		if err != nil || next.Pull != first.Pull || next.Branch != first.Branch || len(world.host.pulls) != 1 || len(next.Findings) != 2+week ||
			!strings.HasPrefix(next.Kept, "ur/guardrails/20261221-") || world.repository.refs[next.Kept] != next.Head || world.repository.refs[first.Branch] != unrecorded {
			t.Fatalf("week %d delivers %+v, %v", week+2, next, err)
		}
	}
	// a branch nobody asked for yet is only the member's, so its new name is the pull request's too
	world = newTemplateTestDelivery(t)
	world.repository.refs["ur/guardrails/20261214"] = unrecorded
	fresh, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil || fresh.Kept != "" || !strings.HasPrefix(fresh.Branch, "ur/guardrails/20261214-") || world.host.branches[fresh.Branch] != fresh.Head {
		t.Fatalf("beside an unrecorded branch: %+v, %v", fresh, err)
	}
}

// A branch that holds another's commits, and one that main conflicts with, are left as they are.
func TestTemplateDeliveryLeavesAnothersWorkAlone(t *testing.T) {
	world := newTemplateTestDelivery(t)
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil {
		t.Fatal(err)
	}
	theirs := world.repository.commit(t, templateTestTree(), first.Head)
	world.host.branches[first.Branch] = theirs
	world.host.pulls[first.Pull] = templateHostPull{Branch: first.Branch, Head: theirs}
	world.advance(t, nil)
	held, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1"))
	if err != nil || held.Reason != ProgramTemplateDeliveryTheirs || len(world.host.asked) != 1 || world.host.branches[first.Branch] != theirs {
		t.Fatalf("a branch with another's commits: %+v, %v", held, err)
	}
	// main changed the same line another way
	world = newTemplateTestDelivery(t)
	if first, err = world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1")); err != nil {
		t.Fatal(err)
	}
	world.advance(t, map[string]string{"api/user.go": "other\n"})
	if held, err = world.deliver(t, nil); err != nil || held.Reason != ProgramTemplateDeliveryConflict || held.Pull != first.Pull || len(world.host.asked) != 1 {
		t.Fatalf("a conflict: %+v, %v", held, err)
	}
	// main has the fix by now: the person closes it
	world = newTemplateTestDelivery(t)
	if first, err = world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1")); err != nil {
		t.Fatal(err)
	}
	world.advance(t, map[string]string{"api/user.go": "fixed\n"})
	if held, err = world.deliver(t, nil); err != nil || held.Reason != ProgramTemplateDeliveryEmpty || !strings.Contains(held.words(), "pull request 1 has nothing left to change, so close it") {
		t.Fatalf("nothing left: %+v, %v", held, err)
	}
}

// A run waits for its pull request's CI up to its bound, and the next run finds what came of it though it adds nothing.
func TestTemplateDeliveryWaitsForCiAndNoLonger(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.host.checks = []func() (int, bool, bool, error){templateTestChecks(0, true, true)}
	result, _ := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	settings := DefaultProgramTemplateDeliverySettings()
	if result.State != ProgramTemplateDeliveryDraft || result.CiText() != "CI didn't finish" || len(world.host.readied) != 0 {
		t.Fatalf("CI that never ends leaves %+v", result)
	}
	if waited := world.clock.Now().Sub(time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)); waited < settings.CiWaitTimeout || settings.CiWaitTimeout+settings.CiPollInterval < waited {
		t.Fatalf("the run waited %s", waited)
	}
	// the next run finds it passed, though it adds nothing
	world.host.checks = nil
	next := world.run()
	if _, held, err := next.start(context.Background(), world.files, func(string) bool { return false }); err != nil || held != nil ||
		next.prior.State != ProgramTemplateDeliveryReady || next.behind() || len(world.host.readied) != 1 {
		t.Fatalf("the next look: %+v, %+v, %v", next.prior, held, err)
	}
}

// CI passed on a draft that main has left behind: the mark waits for CI on the update, which turns it red.
func TestTemplateDeliveryMarksNoDraftItMustUpdate(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.host.checks = []func() (int, bool, bool, error){templateTestChecks(0, true, true)}
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil || first.State != ProgramTemplateDeliveryDraft {
		t.Fatalf("the first run: %+v, %v", first, err)
	}
	world.advance(t, map[string]string{"README.md": "newer\n"})
	world.host.checks = []func() (int, bool, bool, error){templateTestChecks(0, false, true), templateTestChecks(1, false, true)}
	red, err := world.deliver(t, nil)
	if err != nil || red.State != ProgramTemplateDeliveryDraft || red.CiText() != "CI failing: 1" || red.Head == first.Head || len(world.host.readied) != 0 {
		t.Fatalf("a red update: %+v, marked %q, %v", red, world.host.readied, err)
	}
	world.advance(t, map[string]string{"README.md": "mended\n"})
	world.host.checks = nil
	if green, err := world.deliver(t, nil); err != nil || green.State != ProgramTemplateDeliveryReady || !slices.Equal(world.host.readied, []string{green.Head}) {
		t.Fatalf("a mended update: %+v, marked %q, %v", green, world.host.readied, err)
	}
}

// A host whose second look at CI gets no answer.
type templateTestHungHost struct {
	*templateTestHost
	looked int
}

// Pending at the first look, and no answer at the second.
func (self *templateTestHungHost) Checks(ctx context.Context, head string) (int, bool, bool, error) {
	if self.looked++; self.looked == 1 {
		return 0, true, true, nil
	}
	<-ctx.Done()
	return 0, false, false, ctx.Err()
}

// The wait for CI is its row's (K-116): at the limit it ends a look the host never answers too, and the draft stays one.
func TestTemplateDeliveryEndsALookAtCiAtTheLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	world, clock := newTemplateTestDelivery(t), newHarnessTestClock()
	delivery := world.run()
	host := &templateTestHungHost{templateTestHost: world.host}
	delivery.clock, delivery.host = clock, host
	result := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryDraft, Pull: "1", Head: "ab"}
	done := make(chan struct{})
	go func() {
		defer close(done)
		delivery.watch(ctx, result)
	}()
	// the limit's timer and the next look's
	if err := clock.AwaitTimers(ctx, 2); err != nil {
		t.Fatal(err)
	}
	clock.Advance(delivery.settings.CiPollInterval)
	clock.Advance(delivery.settings.CiWaitTimeout)
	<-done
	if ctx.Err() != nil || result.State != ProgramTemplateDeliveryDraft || result.CiText() != "CI didn't finish" || len(world.host.readied) != 0 || clock.TimerCount() != 0 {
		t.Fatalf("at the limit: %+v, %d timers, %v", result, clock.TimerCount(), ctx.Err())
	}
}

// A pull request that has all it may hold waits for its review, and the template's further fixes with it (K-118).
func TestTemplateDeliverySaysAFullPullRequestWaitsForItsReview(t *testing.T) {
	full := &ProgramTemplateRunDelivery{State: ProgramTemplateDeliveryReady, Reason: ProgramTemplateDeliveryFull, Pull: "7"}
	if text := full.words(); text != "pull request 7 has all it may hold, and the rest waits for its review" {
		t.Fatalf("the person reads %q", text)
	}
}

// More findings or lines than one pull request takes are refused, and a host out of reach leaves the work in EVS.
func TestTemplateDeliveryStaysSmall(t *testing.T) {
	world := newTemplateTestDelivery(t)
	delivery := world.run()
	if _, _, err := delivery.start(context.Background(), world.files, func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	many := slices.Repeat([]ProgramTemplateDeliveredFinding{templateTestFinding("api/user.go:1")}, 21)
	candidate := maps.Clone(world.files)
	candidate["api/user.go"] = "fixed\n"
	if _, err := delivery.keep(context.Background(), candidate, many); !errors.Is(err, ErrProgramInvalid) || world.repository.kept != 0 {
		t.Fatalf("21 findings: %v", err)
	}
	candidate["api/user.go"] = strings.Repeat("line\n", 401)
	if _, err := delivery.keep(context.Background(), candidate, many[:1]); !errors.Is(err, ErrProgramInvalid) || world.repository.kept != 0 {
		t.Fatalf("401 lines: %v", err)
	}
	// a host out of reach or no connection leaves the work in EVS
	world.host.away = errors.New("out of reach")
	if result, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, many[0]); err != nil || result.State != ProgramTemplateDeliveryKept || result.Reason != ProgramTemplateDeliveryUncertain || world.repository.kept != 1 {
		t.Fatalf("a host out of reach: %+v, %v", result, err)
	}
}

// A delivered finding reads its rule and its place from the tool's own form, and from a line of text.
func TestTemplateDeliveredFindingReadsRuleAndPlace(t *testing.T) {
	lint := ProgramTemplateCheck{Tool: "golangci-lint", Reader: "golangci"}
	got := templateDeliveredFinding(lint, `{"FromLinter":"errcheck","Text":"Error `+"`x`"+` is not\nchecked","Pos":{"Filename":"api/user.go","Line":42}}`)
	if got.Rule != "errcheck" || got.Place != "api/user.go:42" || got.Text != "Error 'x' is not checked" {
		t.Fatalf("golangci-lint's finding reads %+v", got)
	}
	if got := templateDeliveredFinding(ProgramTemplateCheck{Tool: "tsc", Reader: "tsc"}, "web/page.ts:7:3 TS2322"); got.Rule != "TS2322" || got.Place != "web/page.ts:7" {
		t.Fatalf("a line of text reads %+v", got)
	}
}

// A push and a draft whose answer was lost are the program's own once the host shows them: no second pull request, and
// no pull request of its own that it takes for another's.
func TestTemplateDeliveryFindsWhatItsAnswerDidNotSay(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.host.lost = true
	first, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil || first.State != ProgramTemplateDeliveryKept || first.Reason != ProgramTemplateDeliveryUncertain || first.Pull != "" || first.Request == nil || len(first.Unpushed) != 1 {
		t.Fatalf("without its answer the delivery is %+v, %v", first, err)
	}
	// the host can't say yet: nothing starts over
	world.host.unread = true
	if held, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1")); err != nil || held.Reason != ProgramTemplateDeliveryUncertain ||
		held.Head != first.Head || len(world.host.asked) != 1 {
		t.Fatalf("with no word of the branch the run delivers %+v, %v", held, err)
	}
	world.host.unread, world.host.lost = false, false
	delivery := world.run()
	if taken, held, err := delivery.start(t.Context(), world.files, func(string) bool { return false }); err != nil || held != nil || taken["api/user.go"] != "fixed\n" ||
		delivery.prior.Pull != "1" || delivery.prior.PullHead != first.Head || len(delivery.prior.Unpushed) != 0 || !slices.Equal(world.host.readied, []string{first.Head}) {
		t.Fatalf("the next run finds %+v and %+v, %v", delivery.prior, held, err)
	}
	// an update whose answer is lost
	world.host.lost = true
	second, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1"))
	if err != nil || second.Pull != "1" || second.Reason != ProgramTemplateDeliveryUncertain || second.PullHead != first.Head || world.host.pulls["1"].Head != second.Head {
		t.Fatalf("the update without its answer is %+v, %v", second, err)
	}
	world.host.lost = false
	third, err := world.deliver(t, map[string]string{"web/page.ts": "fixed\n"}, templateTestFinding("web/page.ts:1"))
	if err != nil || third.Pull != "1" || third.Reason != "" || third.State != ProgramTemplateDeliveryReady || len(third.Findings) != 3 || len(world.host.pulls) != 1 {
		t.Fatalf("the run after it delivers %+v beside %+v, %v", third, world.host.pulls, err)
	}
	// another's commit on the branch is still another's
	world.host.lost = true
	if _, err := world.deliver(t, map[string]string{"run.md": "fixed\n"}, templateTestFinding("run.md:1")); err != nil {
		t.Fatal(err)
	}
	pull := world.host.pulls["1"]
	pull.Head = world.repository.commit(t, world.files, pull.Head)
	world.host.pulls["1"], world.host.branches[pull.Branch], world.host.lost = pull, pull.Head, false
	if held, err := world.deliver(t, map[string]string{"x.md": "fixed\n"}, templateTestFinding("x.md:1")); err != nil || held.Reason != ProgramTemplateDeliveryTheirs {
		t.Fatalf("another's commit leaves %+v, %v", held, err)
	}

	// the host can't be read at all, or no connection reaches it, for as long as that lasts: nothing is built over what it
	// may hold, and the run that reads it again finds the one pull request
	world = newTemplateTestDelivery(t)
	world.host.lost = true
	if first, err = world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1")); err != nil {
		t.Fatal(err)
	}
	world.host.lost = false
	for _, away := range []error{errors.New("out of reach"), errTemplateNoHost} {
		world.host.away = away
		world.advance(t, map[string]string{"web/page.ts": "newer\n"})
		if held, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1")); err != nil || !reflect.DeepEqual(held, first) {
			t.Fatalf("with the host away (%v) the run delivers %+v, %v", away, held, err)
		}
	}
	world.host.away = nil
	if found, err := world.deliver(t, map[string]string{"api/item.go": "fixed\n"}, templateTestFinding("api/item.go:1")); err != nil || found.Pull != "1" || len(found.Findings) != 2 || len(world.host.pulls) != 1 {
		t.Fatalf("the run that reads the host again delivers %+v beside %+v, %v", found, world.host.pulls, err)
	}
	// a run that never reached the host sent nothing, so the next one goes on with its branch
	world = newTemplateTestDelivery(t)
	for i, away := range []error{errors.New("out of reach"), errors.New("out of reach"), errTemplateNoHost} {
		world.host.away = away
		if kept, err := world.deliver(t, map[string]string{fmt.Sprintf("api/%d.go", i): "fixed\n"}, templateTestFinding(fmt.Sprintf("api/%d.go:1", i))); err != nil || kept.Request != nil || len(kept.Unpushed) != i+1 {
			t.Fatalf("run %d without its host keeps %+v, %v", i, kept, err)
		}
	}

	// pushed, and no pull request: the next run opens its one under another name
	world = newTemplateTestDelivery(t)
	world.host.undrafted = true
	pushed, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1"))
	if err != nil || pushed.Pull != "" || world.host.branches[pushed.Branch] != pushed.Head {
		t.Fatalf("a branch without its draft is %+v, %v", pushed, err)
	}
	world.host.undrafted = false
	if next, err := world.deliver(t, map[string]string{"api/user.go": "fixed\n"}, templateTestFinding("api/user.go:1")); err != nil || next.Pull != "1" || next.Branch == pushed.Branch || len(next.Findings) != 1 {
		t.Fatalf("after it the run delivers %+v, %v", next, err)
	}
}

// The one credential a test's device holds. See SafetySecretMatcher.
type templateTestSecret string

// Whether text holds the credential.
func (self templateTestSecret) Matches(text []byte) bool {
	return strings.Contains(string(text), string(self))
}

// A secret of the device's leaves with no template's work: no branch takes a file that gained one, and no description
// the summary that says one. One the default branch has already is there already.
func TestTemplateDeliveryKeepsSecrets(t *testing.T) {
	world := newTemplateTestDelivery(t)
	world.advance(t, map[string]string{"old.md": "old synthetic-credential\n"})
	finding := templateTestFinding("api/user.go:1")
	started := func() *templateDelivery {
		t.Helper()
		delivery := world.run()
		if _, held, err := delivery.start(t.Context(), world.files, func(string) bool { return false }); err != nil || held != nil {
			t.Fatalf("the run starts with %+v, %v", held, err)
		}
		return delivery
	}
	for name, file := range map[string][2]string{
		"a changed file":     {"api/user.go", "one\ntoken = synthetic-credential\n"},
		"a new file":         {"api/new.go", "token = synthetic-credential\n"},
		"one more in a file": {"old.md", "old synthetic-credential\nnew synthetic-credential\n"},
	} {
		candidate := maps.Clone(world.files)
		candidate[file[0]] = file[1]
		if kept, err := started().keep(t.Context(), candidate, []ProgramTemplateDeliveredFinding{finding}); !errors.Is(err, errTemplateSecret) || kept != nil ||
			!strings.Contains(err.Error(), file[0]) || strings.Contains(err.Error(), "synthetic-credential") {
			t.Errorf("%s with a secret is kept as %+v, %v", name, kept, err)
		}
	}
	candidate := maps.Clone(world.files)
	candidate["old.md"] = "new line\nold synthetic-credential\n"
	delivery := started()
	delivery.words.summary = "I read synthetic-credential."
	kept, err := delivery.keep(t.Context(), candidate, []ProgramTemplateDeliveredFinding{finding})
	if err != nil {
		t.Fatalf("beside a committed secret: %v", err)
	}
	held, err := delivery.propose(t.Context(), kept)
	if err != nil || held.Pull == "" || len(world.host.asked) != 1 {
		t.Fatalf("beside a committed secret the delivery is %+v, %v", held, err)
	}
	if body := world.host.asked[0].proposal.Body; strings.Contains(body, "synthetic-credential") {
		t.Fatalf("the pull request says %q", body)
	}
	// no way to know the secrets keeps nothing
	for name, secrets := range map[string]func() (SafetySecretMatcher, error){
		"none":   nil,
		"locked": func() (SafetySecretMatcher, error) { return nil, ErrSidecarStoreLocked },
	} {
		delivery := started()
		delivery.secrets = secrets
		if kept, err := delivery.keep(t.Context(), candidate, []ProgramTemplateDeliveredFinding{finding}); err == nil {
			t.Errorf("%s: kept %+v", name, kept)
		}
	}
}
