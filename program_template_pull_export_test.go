//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A template's runs over its person's git host, for the tests outside the package.

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// A template's runs over a person's own connection to a git host, where a test gives the person's answer: everything
// between that answer and the host is the product's (DESIGN-COMPUTE §41.12).
type TemplatePullForTest struct {
	t    *testing.T
	args TemplatePullArgsForTest
	// The lines the person was asked.
	Asked []string
	// The branches kept for the member, by name, as heads, and the objects that came with them.
	Kept    map[string]string
	objects map[EvsGitOid]*templatePullTestObject
	// What the last run left.
	last *ProgramTemplateRunDelivery
}

// What NewTemplatePullForTest needs from an external test.
type TemplatePullArgsForTest struct {
	Services   *ServiceComponent
	Connection Id
	Repository string
	Start      time.Time
	// One git object of the member's own copy, by its hex id.
	Object func(oid string) (kind string, content []byte, err error)
	// What happens between the question and the person's yes. Nil is nothing.
	Answer func()
	// What happens each time a run waits for CI. Nil is nothing.
	Wait func()
	// How many rows of a list the host gives on a page, zero for the usual.
	PageCount int
}

// One git object of a kept branch.
type templatePullTestObject struct {
	kind    string
	content []byte
}

// What a run left, as its result says it.
type TemplateDeliveredForTest struct {
	State, Reason, Branch, Head, Pull, Ci string
}

// A run's pull request with nothing kept yet, for tests outside the package.
func NewTemplatePullForTest(t *testing.T, args *TemplatePullArgsForTest) *TemplatePullForTest {
	return &TemplatePullForTest{t: t, args: *args, Kept: map[string]string{}, objects: map[EvsGitOid]*templatePullTestObject{}}
}

// See ProgramTemplateRepositoryGuest.
func (self *TemplatePullForTest) TemplateObject(ctx context.Context, _ ProgramTemplateCheckout, oid string) (string, []byte, error) {
	named, err := evsGitOidDecodeHex([]byte(oid))
	if err != nil {
		return "", nil, err
	}
	if kept := self.objects[named]; kept != nil {
		return kept.kind, kept.content, ctx.Err()
	}
	kind, content, err := self.args.Object(oid)
	if err == nil {
		err = ctx.Err()
	}
	return kind, content, err
}

// See ProgramTemplateRepositoryGuest.
func (self *TemplatePullForTest) KeepTemplateBranch(ctx context.Context, _ ProgramTemplateCheckout, branch *ProgramTemplateBranch) error {
	if self.Kept[branch.Name] != branch.Old {
		return errProgramPullParked
	}
	if err := templateReadPack(branch.Pack, DefaultProgramTemplateDeliverySettings(), func(kind string, content []byte) error {
		self.objects[evsGitObjectOid(kind, content)] = &templatePullTestObject{kind: kind, content: content}
		return nil
	}); err != nil {
		return err
	}
	self.Kept[branch.Name] = branch.Head
	return ctx.Err()
}

// A clock on which every wait is over at once, once wait has run.
type templatePullTestClock struct {
	*templateTestClock
	wait func()
}

// Does what the test set, and is over.
func (self *templatePullTestClock) After(timeout time.Duration) <-chan time.Time {
	if self.wait != nil {
		self.wait()
	}
	return self.templateTestClock.After(timeout)
}

// The host of one run whose request the test's person answers.
type templatePullTestHost struct {
	*templatePullHost
	world   *TemplatePullForTest
	granted map[Id]*programPullPermit
}

// The state of the host as the run's services open it.
func (self *templatePullTestHost) State(ctx context.Context) (*templateHostState, error) {
	return self.open(ctx, self.world.args.Services)
}

// Asks for the pull request under the run's request, which the test's person answers.
func (self *templatePullTestHost) Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error) {
	if self.host == nil || self.remote == nil {
		return nil, errTemplateNoHost
	}
	pull := &templatePull{host: self.templatePullHost, args: args, proposal: args.proposal.clone(), clock: self.args.clock, expires: self.args.clock.Now().Add(time.Hour)}
	if _, err := self.readyEffect(ctx, templateReadyNode); err == nil {
		pull.proposal.Ready = true
	}
	bound := pull.proposal.clone()
	bound.Request = NewId()
	review, err := bound.review(ctx, pull, testServiceSecrets{})
	if err != nil {
		return nil, err
	}
	self.world.Asked = append(self.world.Asked, args.line)
	if self.world.args.Answer != nil {
		self.world.args.Answer()
	}
	permit := &programPullPermit{Request: review.proposal.Request, Joint: review.digest, Action: review.proposal.Action,
		EffectKey: ApprovalEffectKey(review.proposal.Request, review.proposal.Action)}
	if err := review.deliver(ctx, pull); err == nil {
		self.world.t.Error("a branch left before the person's yes")
	}
	pull.granted.Store(permit)
	if err := review.deliver(ctx, pull); err != nil {
		return nil, err
	}
	view, err := pull.Read(ctx, review.proposal.clone())
	if err != nil {
		return nil, err
	}
	self.granted[permit.Request] = permit
	return &templateDelivered{Pull: view.OpenPull, Request: permit.Request}, nil
}

// Marks the request ready under the permit it was granted.
func (self *templatePullTestHost) Ready(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	permit := self.granted[*delivery.Request]
	if permit == nil {
		return errTemplateNoHost
	}
	return self.mark(ctx, delivery, templateReadyKey(permit.EffectKey, delivery.Head))
}

// One week's run from base's files, which changes files and nothing else.
func (self *TemplatePullForTest) Run(ctx context.Context, base string, files, change map[string]string) *TemplateDeliveredForTest {
	self.t.Helper()
	settings := DefaultProgramTemplateDeliverySettings()
	clock := &templatePullTestClock{templateTestClock: &templateTestClock{now: self.args.Start}, wait: self.args.Wait}
	self.args.Start = self.args.Start.Add(7 * 24 * time.Hour)
	current := func(ctx context.Context) error { return ctx.Err() }
	program, run := NewId(), NewId()
	threads := DefaultThreadSettings()
	if 0 < self.args.PageCount {
		threads.HostPageCount = self.args.PageCount
	}
	host := &templatePullTestHost{world: self, granted: map[Id]*programPullPermit{}, templatePullHost: &templatePullHost{args: templatePullHostArgs{
		program: program, run: run, connection: self.args.Connection, repository: self.args.Repository, prefix: "ur/guardrails/", base: base,
		pauseLimit: time.Hour, clock: clock, settings: threads, current: current}}}
	delivery := &templateDelivery{settings: settings, clock: clock, words: templateDeliveryWords{name: "Guardrails", version: "1.0.0", sha256: "ab", why: "Findings shrink."},
		prefix: "ur/guardrails/", repository: self.args.Repository, program: program, run: run, connection: self.args.Connection, clientId: NewId(), base: base,
		prior: self.last.clone(), objects: &templateObjects{guest: self, settings: settings}, host: host, current: current,
		secrets: func() (SafetySecretMatcher, error) { return templateTestSecret("synthetic-credential"), nil }}
	start, held, err := delivery.start(ctx, files, func(string) bool { return false })
	if err != nil {
		self.t.Fatal(err)
	}
	if held == nil {
		if start == nil {
			start = files
		}
		candidate := maps.Clone(start)
		maps.Copy(candidate, change)
		kept, err := delivery.keep(ctx, candidate, []ProgramTemplateDeliveredFinding{templateTestFinding("rates.go:1")})
		if err != nil {
			self.t.Fatal(err)
		}
		if held, err = delivery.propose(ctx, kept); err != nil {
			self.t.Fatal(err)
		}
	}
	self.last = held
	return &TemplateDeliveredForTest{State: held.State, Reason: held.Reason, Branch: held.Branch, Head: held.Head, Pull: held.Pull, Ci: held.Ci}
}

// Whether a commit's CI counts as read where its pages answer as answers say, one a page, and how many were asked for.
func TemplateCiPagesForTest(settings *ThreadSettings, answers ...error) (bool, int, error) {
	host, asked := &templatePullHost{args: templatePullHostArgs{settings: settings}}, 0
	unread, err := host.ciPages(func(page url.Values) (int, bool, error) {
		asked++
		return 1, asked < len(answers), answers[asked-1]
	})
	return !unread, asked, err
}

// A list the connection has no right to.
func ThreadHostRefusedForTest() error {
	return &threadHostStatusError{Status: http.StatusForbidden}
}
