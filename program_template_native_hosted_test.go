//go:build sidecar_testhooks && (darwin || linux) && !ios_extension && !sidecar_http

package sidecar

// A hosted repository as a template's offer and run read it (program_template_native_hosted.go).

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// A repository on a git host, its objects in memory.
type testTemplateHosted struct {
	*serviceGitFetchTestStore
	entry Id
	head  *EvsGitOid
	// The commits its default branch holds.
	line []EvsGitOid
	// What each fetch asked for.
	asked []programTemplateHostFetch
}

// An empty one.
func newTestTemplateHosted() *testTemplateHosted {
	return &testTemplateHosted{serviceGitFetchTestStore: newServiceGitFetchTestStore(), entry: NewId()}
}

// Commits files over nothing on its default branch.
func (self *testTemplateHosted) commit(t *testing.T, files map[string]string) EvsGitOid {
	t.Helper()
	entries := []EvsGitTreeEntry{}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		oid, err := self.WriteGitObject(evsGitBlobKind, []byte(files[name]))
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, EvsGitTreeEntry{Mode: EvsGitModeFile, Name: []byte(name), Oid: oid})
	}
	content, err := (&EvsGitTree{Entries: entries}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	tree, err := self.WriteGitObject(evsGitTreeKind, content)
	if err != nil {
		t.Fatal(err)
	}
	who, err := (&EvsGitIdent{Name: []byte("dana"), Email: []byte("dana@example.com"), TimeSeconds: int64(len(self.line)), TimeZone: "+0000"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	commit := &EvsGitCommit{TreeOid: tree, Author: who, Committer: who, Message: []byte("work\n")}
	if self.head != nil {
		commit.ParentOids = []EvsGitOid{*self.head}
	}
	if content, err = commit.Encode(); err != nil {
		t.Fatal(err)
	}
	head, err := self.WriteGitObject(evsGitCommitKind, content)
	if err != nil {
		t.Fatal(err)
	}
	self.head, self.line = &head, append(self.line, head)
	return head
}

// See programTemplateGitHost.
func (self *testTemplateHosted) connection() Id { return self.entry }

// See programTemplateGitHost.
func (self *testTemplateHosted) name() string { return "acme/api" }

// See programTemplateGitHost.
func (self *testTemplateHosted) actions() bool { return true }

// See programTemplateGitHost.
func (self *testTemplateHosted) writable(ctx context.Context) error { return ctx.Err() }

// See programTemplateGitHost.
func (self *testTemplateHosted) tip(ctx context.Context) (*EvsGitOid, error) {
	return self.head, ctx.Err()
}

// See programTemplateGitHost.
func (self *testTemplateHosted) published(ctx context.Context, commit EvsGitOid) (bool, error) {
	return slices.Contains(self.line, commit), ctx.Err()
}

// Gives the objects asked for, a commit with its trees and, for one asked for without its files, no blob.
func (self *testTemplateHosted) fetch(ctx context.Context, dir string, args *programTemplateHostFetch) error {
	self.asked = append(self.asked, *args)
	var give func(oid EvsGitOid, wanted bool) error
	give = func(oid EvsGitOid, wanted bool) error {
		kind, content, err := self.ReadGitObject(ctx, oid)
		if err != nil {
			return templateRefusal(err, "The host has no such object.")
		}
		switch {
		case kind == evsGitBlobKind && !wanted:
			return nil
		case kind == evsGitCommitKind:
			commit, err := EvsGitCommitDecode(content)
			if err != nil {
				return err
			}
			if err := give(commit.TreeOid, false); err != nil {
				return err
			}
		case kind == evsGitTreeKind:
			tree, err := EvsGitTreeDecode(content)
			if err != nil {
				return err
			}
			for _, entry := range tree.Entries {
				if err := give(entry.Oid, false); err != nil {
					return err
				}
			}
		}
		_, err = args.store.WriteGitObject(kind, content)
		return err
	}
	for _, want := range args.wants {
		if err := give(want, true); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// A repository on a git host as an offer and a run read it: its default branch at one commit, only the files' bytes
// that are named, an approved commit only while that branch holds it, and the template's kept branch, which stands
// sealed on the runner across a restart and never reaches the host.
func TestProgramTemplateHostedRepository(t *testing.T) {
	ctx := t.Context()
	host := newTestTemplateHosted()
	place := programTemplatePlace{host: host}
	store := newEvsTestStore(t)
	open := func() *programTemplateRepositories {
		repositories := newProgramTemplateRepositories(func() *EvsClient { return nil }, testTemplateNativeSettings(t))
		repositories.kept = func() (SidecarStore, error) { return store, nil }
		return repositories
	}
	repositories := open()
	if _, err := repositories.tree(ctx, place, ""); err == nil {
		t.Fatal("a repository without a commit was read")
	}
	first := host.commit(t, map[string]string{"go.mod": "module example\n"})
	second := host.commit(t, map[string]string{"go.mod": "module example\n", "main.go": "package main\n"})
	tree, err := repositories.tree(ctx, place, "")
	if err != nil || tree.base != second.String() || !slices.Equal(tree.names(), []string{"go.mod", "main.go"}) {
		t.Fatalf("the default branch holds %+v %v", tree, err)
	}
	if asked := host.asked[len(host.asked)-1]; asked.files || !slices.Equal(asked.wants, []EvsGitOid{second}) || asked.depth != 1 {
		t.Fatalf("the host was asked for %+v", asked)
	}
	texts, err := repositories.texts(ctx, place, tree, []string{"main.go"})
	if err != nil || !maps.Equal(texts, map[string]string{"main.go": "package main\n"}) {
		t.Fatalf("the files hold %v %v", texts, err)
	}
	if asked := host.asked[len(host.asked)-1]; !asked.files || !slices.Equal(asked.wants, []EvsGitOid{tree.entries["main.go"].Oid}) {
		t.Fatalf("the host was asked for %+v", asked)
	}
	if approved, err := repositories.tree(ctx, place, first.String()); err != nil || approved.base != first.String() {
		t.Fatalf("the approved commit holds %+v %v", approved, err)
	}
	host.line = []EvsGitOid{second}
	if _, err := repositories.tree(ctx, place, first.String()); err == nil {
		t.Fatal("a commit the default branch lost was read as approved")
	}

	keep := func(repositories *programTemplateRepositories, branch, old, text string) (*ProgramTemplateBranch, error) {
		t.Helper()
		objects := &templateObjects{guest: &testTemplateHostedGuest{repositories: repositories, place: place}, settings: DefaultProgramTemplateDeliverySettings()}
		commit := &templateCommit{branch: branch, old: old, base: second.String(), files: map[string]string{"go.mod": "module example\n", "main.go": "package main\n"},
			candidate: map[string]string{"go.mod": "module example\n", "main.go": text}, contained: old != "", message: "Guardrails", name: "Guardrails", clientId: NewId(), now: time.Unix(1_797_206_400, 0)}
		if old != "" {
			commit.unpushed = []string{old}
		}
		built, err := objects.build(ctx, commit)
		if err != nil {
			return nil, err
		}
		return &built.branch, repositories.keep(ctx, place, &built.branch)
	}
	before := len(host.contents)
	one, err := keep(repositories, "ur/guardrails/20261214", "", "package main // one\n")
	if err != nil {
		t.Fatal(err)
	}
	if err := repositories.keep(ctx, place, one); err != nil {
		t.Fatalf("the same branch again: %v", err)
	}
	if err := repositories.Close(); err != nil {
		t.Fatal(err)
	}
	repositories = open()
	defer repositories.Close()
	if kind, content, err := repositories.object(ctx, place, one.Head); err != nil || kind != evsGitCommitKind || !strings.Contains(string(content), "Guardrails") {
		t.Fatalf("after a restart the kept commit reads %s %v", kind, err)
	}
	two, err := keep(repositories, "ur/guardrails/20261214", one.Head, "package main // two\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keep(repositories, "ur/guardrails/20261214", one.Head, "package main // three\n"); err == nil {
		t.Fatal("a branch moved from a head it no longer has")
	}
	if _, _, err := repositories.object(ctx, place, two.Head); err != nil {
		t.Fatal(err)
	}
	if len(host.contents) != before {
		t.Fatal("a kept branch reached the host")
	}
	if _, err := repositories.publish(ctx, &programTemplatePublish{Place: place, Branch: "ur/guardrails/install", Base: second.String(), Files: map[string]string{"a": "b"}, Message: "x"}); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("a branch was written past its pull request: %v", err)
	}
	for _, kept := range []string{second.String(), strings.Repeat("1", 40)} {
		if _, _, err := repositories.object(ctx, place, kept); (err == nil) != (kept == second.String()) {
			t.Errorf("object %s: %v", kept, err)
		}
	}
}

// A checkout of the hosted repository that only reads and keeps.
type testTemplateHostedGuest struct {
	repositories *programTemplateRepositories
	place        programTemplatePlace
}

// See ProgramTemplateRepositoryGuest.
func (self *testTemplateHostedGuest) TemplateObject(ctx context.Context, checkout ProgramTemplateCheckout, oid string) (string, []byte, error) {
	return self.repositories.object(ctx, self.place, oid)
}

// See ProgramTemplateRepositoryGuest.
func (self *testTemplateHostedGuest) KeepTemplateBranch(ctx context.Context, checkout ProgramTemplateCheckout, branch *ProgramTemplateBranch) error {
	return self.repositories.keep(ctx, self.place, branch)
}

// A template's repository by its name: an id is the member's own, owner/name one on a git host, and anything else is
// refused before any connection is asked.
func TestProgramTemplatePlace(t *testing.T) {
	host := newTestTemplateHosted()
	asked := []string{}
	native := &programTemplateNative{settings: DefaultProgramSettings(), hosted: func(ctx context.Context, repository string) (programTemplateGitHost, error) {
		asked = append(asked, repository)
		return host, ctx.Err()
	}}
	id := NewId()
	if place, err := native.place(t.Context(), id.String()); err != nil || place.repoId != id || place.host != nil || place.connection() != (Id{}) {
		t.Fatalf("a repository on evs reads %+v %v", place, err)
	}
	if place, err := native.place(t.Context(), "acme/api"); err != nil || place.connection() != host.entry || place.key() != (programTemplatePlaceKey{connection: host.entry, name: "acme/api"}) {
		t.Fatalf("a repository on a git host reads %+v %v", place, err)
	}
	for _, name := range []string{"", "acme", "acme/api/x", "/api", "acme/", "../api", "acme/..", "acme/api.git", "-acme/api", "acme/a pi", "acme/api?x", "https://git.example/acme/api"} {
		if _, err := native.place(t.Context(), name); !errors.Is(err, ErrProgramTemplateUnavailable) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if !slices.Equal(asked, []string{"acme/api"}) {
		t.Fatalf("the connections were asked for %q", asked)
	}
}

// An install's host: what went out and under what, and the person's answer.
type testTemplateInstallHost struct {
	covered, delivered, marked int
	refuse                     error
}

// See templatePublishHost.
func (self *testTemplateInstallHost) State(ctx context.Context) (*templateHostState, error) {
	return &templateHostState{Target: "main"}, ctx.Err()
}

// See templatePublishHost.
func (self *testTemplateInstallHost) Pull(ctx context.Context, number string) (*templateHostPull, error) {
	return nil, ctx.Err()
}

// See templatePublishHost.
func (self *testTemplateInstallHost) Head(ctx context.Context, branch string) (string, error) {
	return "", ctx.Err()
}

// See templatePublishHost.
func (self *testTemplateInstallHost) Open(ctx context.Context, branch string) (string, error) {
	return "", ctx.Err()
}

// See templatePublishHost.
func (self *testTemplateInstallHost) Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error) {
	self.delivered++
	return &templateDelivered{Pull: "8", Request: NewId()}, self.refuse
}

// See templatePublishHost.
func (self *testTemplateInstallHost) Checks(ctx context.Context, head string) (int, bool, bool, error) {
	return 0, false, true, ctx.Err()
}

// See templatePublishHost.
func (self *testTemplateInstallHost) Ready(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	self.marked++
	return ctx.Err()
}

// See templateInstallPublishHost.
func (self *testTemplateInstallHost) Covered(ctx context.Context, args *templateDeliverArgs, approval Id, until time.Time) (*templateDelivered, error) {
	self.covered++
	return &templateDelivered{Pull: "7", Request: approval}, self.refuse
}

// See templateInstallPublishHost.
func (self *testTemplateInstallHost) Standing(ctx context.Context, args *templateDeliverArgs) (string, error) {
	return "", ctx.Err()
}

// See templateInstallPublishHost.
func (self *testTemplateInstallHost) CoveredReady(ctx context.Context, delivery *ProgramTemplateRunDelivery) error {
	self.marked++
	return ctx.Err()
}

// The tap for what an install's approval doesn't cover is asked on the clock its schedule runs on, as the pause limit is
// that schedule's (K-86; DESIGN-COMPUTE §41.29). A host with no clock of its own would end the wait by the computer's.
func TestProgramTemplateHostedInstallAsksOnTheSchedulesClock(t *testing.T) {
	ctx := t.Context()
	device := newTestComputeCustodySidecar(t)
	if err := device.adoptIdentity(device.coreSecrets); err != nil {
		t.Fatal(err)
	}
	began := time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC)
	clock := &templateTestClock{now: began}
	device.settings.Program.SetScheduleClockForTest(clock)
	files := map[string]string{"go.mod": "module example\n"}
	remote, settings := newTestTemplateHosted(), testTemplateNativeSettings(t)
	place, base := programTemplatePlace{host: remote}, remote.commit(t, files)
	repositories := newProgramTemplateRepositories(func() *EvsClient { return nil }, settings)
	defer repositories.Close()
	if _, err := repositories.tree(ctx, place, base.String()); err != nil {
		t.Fatal(err)
	}
	asked := []templatePullHostArgs{}
	native := &programTemplateNative{device: device, settings: settings, repositories: repositories,
		publisher: func(args templatePullHostArgs) templatePublishHost {
			asked = append(asked, args)
			return &testTemplateInstallHost{}
		}}
	claim := &programTemplateInstallClaim{entry: NewId(), approval: NewId(), program: NewId(), run: NewId(), due: began, pauseLimit: 48 * time.Hour,
		current: func(ctx context.Context) error { return ctx.Err() }}
	install := &programTemplateNativeInstall{claim: claim, programTemplateNativeGuest: programTemplateNativeGuest{native: native, place: place,
		sandbox: &programTemplateSandbox{}, texts: files,
		checkout: ProgramTemplateCheckout{Template: "guardrails", Scope: ProgramTemplateRunScope{Base: base.String()}}}}
	if err := install.commitHosted(ctx, &ProgramTemplateDelivery{Title: "Install Guardrails", Branch: "ur/guardrails/install",
		Files: map[string]string{".golangci.yml": "version: \"2\"\n"}, Parked: true}); err != nil {
		t.Fatal(err)
	}
	if claim.delivered == nil || len(asked) != 1 || asked[0].pauseLimit != claim.pauseLimit {
		t.Fatalf("the install asks %+v and leaves %+v", asked, claim.delivered)
	}
	if asked[0].clock != Clock(clock) {
		t.Fatalf("the person is asked on another clock than the schedule's: %T", asked[0].clock)
	}
}

// No file of an install's takes a secret to the host, however far into it the secret stands. One the approved commit
// already has in that file is there already.
func TestProgramTemplateInstallKeepsSecrets(t *testing.T) {
	secrets := testServiceSecrets{[]byte("synthetic-credential")}
	long := strings.Repeat("a line nobody reads to the end\n", 1000)
	before := map[string]string{"old.go": long + "synthetic-credential\n", "main.go": "package main\n"}
	for name, one := range map[string]struct {
		files map[string]string
		holds string
	}{
		"clean":     {files: map[string]string{"main.go": long, "new.go": "package new\n"}},
		"new file":  {files: map[string]string{"main.go": long, "new.go": long + "synthetic-credential\n"}, holds: "new.go"},
		"old file":  {files: map[string]string{"main.go": long + "synthetic-credential\n"}, holds: "main.go"},
		"committed": {files: map[string]string{"old.go": "first\n" + before["old.go"]}},
		"one more":  {files: map[string]string{"old.go": "key = synthetic-credential\n" + before["old.go"]}, holds: "old.go"},
	} {
		if holds := templateSecretFile(before, one.files, secrets); holds != one.holds {
			t.Errorf("%s: %q holds a secret, not %q", name, holds, one.holds)
		}
	}
	if holds := templateSecretFile(before, map[string]string{"main.go": "package main\n"}, nil); holds != "main.go" {
		t.Errorf("with nothing to compare with, %q was held back", holds)
	}
}

// An install whose commit would take a secret to the host names the file and stops before it reaches the host at all.
func TestProgramTemplateHostedInstallPushesNoSecret(t *testing.T) {
	device := newTestComputeCustodySidecar(t)
	if err := device.adoptIdentity(device.coreSecrets); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"go.mod": "module example\n"}
	remote, settings := newTestTemplateHosted(), testTemplateNativeSettings(t)
	place, base := programTemplatePlace{host: remote}, remote.commit(t, files)
	repositories := newProgramTemplateRepositories(func() *EvsClient { return nil }, settings)
	defer repositories.Close()
	if _, err := repositories.tree(t.Context(), place, base.String()); err != nil {
		t.Fatal(err)
	}
	host, reached := &testTemplateInstallHost{}, 0
	native := &programTemplateNative{device: device, settings: settings, repositories: repositories,
		publisher: func(args templatePullHostArgs) templatePublishHost {
			reached++
			return host
		}}
	claim := &programTemplateInstallClaim{entry: NewId(), approval: NewId(), program: NewId(), run: NewId(), due: time.Date(2026, 12, 14, 6, 0, 0, 0, time.UTC),
		current: func(ctx context.Context) error { return ctx.Err() }}
	install := &programTemplateNativeInstall{claim: claim, programTemplateNativeGuest: programTemplateNativeGuest{native: native, place: place,
		sandbox: &programTemplateSandbox{}, texts: files,
		checkout: ProgramTemplateCheckout{Template: "guardrails", Scope: ProgramTemplateRunScope{Base: base.String()}}}}
	err := install.commitHosted(t.Context(), &ProgramTemplateDelivery{Title: "Install Guardrails", Branch: "ur/guardrails/install", Draft: true,
		Files: map[string]string{".golangci.yml": "version: \"2\"\n", "deploy/key.pem": "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("A", 96) + "\n-----END PRIVATE KEY-----\n"}})
	if err == nil || !strings.Contains(err.Error(), "deploy/key.pem holds a secret. Nothing was pushed.") || reached != 0 || host.covered != 0 || claim.delivered != nil {
		t.Fatalf("the install ended with %v, reached the host %d times, sent %d and leaves %+v", err, reached, host.covered, claim.delivered)
	}
}

// What is left of an install once its checkout is closed: a covered one is never asked about, a parked one always is,
// and one the person didn't approve leaves no pull request and is no failure. Each record reads back as it was written.
func TestProgramTemplateHostedInstallEnd(t *testing.T) {
	claim := &programTemplateInstallClaim{entry: NewId(), approval: NewId(), current: func(ctx context.Context) error { return ctx.Err() }}
	for name, test := range map[string]struct {
		record    ProgramTemplateInstallRecord
		refuse    error
		delivered int
		pull      string
		state     string
	}{
		"covered":    {record: ProgramTemplateInstallRecord{Pull: "7", Findings: 214}, pull: "7", state: ProgramTemplateRunPassed},
		"parked":     {record: ProgramTemplateInstallRecord{Parked: true}, delivered: 1, pull: "8", state: ProgramTemplateRunPassed},
		"unanswered": {record: ProgramTemplateInstallRecord{Parked: true}, refuse: errTemplateUnanswered, delivered: 1, state: ProgramTemplateRunHeld},
		"declined":   {record: ProgramTemplateInstallRecord{Parked: true}, refuse: errTemplateDeclined, delivered: 1, state: ProgramTemplateRunHeld},
	} {
		host := &testTemplateInstallHost{refuse: test.refuse}
		test.record.Entry, test.record.Branch = claim.entry, "ur/guardrails/install"
		install := &programTemplateHostedInstall{host: host, settings: DefaultProgramTemplateDeliverySettings(), claim: claim, args: &templateDeliverArgs{}, record: test.record}
		record, err := install.finish(t.Context(), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if host.delivered != test.delivered || host.covered != 0 || record.Pull != test.pull || record.Ready != (test.pull != "") || (host.marked == 1) != (test.pull != "") {
			t.Errorf("%s: %+v after %+v", name, record, host)
		}
		outcome := templateInstallOutcome("Guardrails", record, nil)
		raw, err := outcome.encode(nil)
		if err != nil {
			t.Fatal(err)
		}
		if read := programTemplateRunResult(raw, nil); read == nil || read.State != test.state || read.Install == nil || *read.Install != *record {
			t.Errorf("%s: the record reads %+v from %s", name, read, raw)
		}
	}
	if record, err := (*programTemplateHostedInstall)(nil).finish(t.Context(), nil); record != nil || err != nil {
		t.Errorf("an install on evs left %+v %v", record, err)
	}
	if outcome := templateInstallOutcome("Guardrails", nil, templateRefusal(errors.New("a host's own words"), "The repository has no main branch yet.")); outcome.Words != "Guardrails: The repository has no main branch yet." || outcome.State != ProgramTemplateRunStopped {
		t.Errorf("a refused install says %+v", outcome)
	}
	if line := templateInstallLine("Install Guardrails 1.0", "acme/api", []string{"a.go", "b.go", "c.go"}, 2); line != "Open pull request: Install Guardrails 1.0 in acme/api. It also changes a.go, b.go and 1 more, which the preview didn't list" {
		t.Errorf("the request says %q", line)
	}
	// the tap shows what those files change, the first of them within its bounds
	names, before := []string{"a.go", "b.go", "c.go"}, map[string]string{"b.go": "package b\n\nvar old = 1\n"}
	after := map[string]string{"a.go": "package a\n", "b.go": "package b\n\nvar new = 1\n", "c.go": "package c\n"}
	bounds := &ProgramTemplateDeliverySettings{UnlistedMaxCount: 2, DifferenceMaxByteCount: 1024}
	if text := templateInstallDifference(names, before, after, bounds); text != "a.go, new\n  +1 package a\nb.go, changed\n  -3 var old = 1\n  +3 var new = 1" {
		t.Errorf("the difference reads\n%s", text)
	}
	bounds.DifferenceMaxByteCount = 24
	if text := templateInstallDifference([]string{"a.go"}, nil, map[string]string{"a.go": "package é\n"}, bounds); text != "a.go, new\n  +1 package \nThe rest isn't shown here." {
		t.Errorf("a long difference reads\n%s", text)
	}
	if text := templateInstallDifference(nil, before, after, bounds); text != "" {
		t.Errorf("an install of listed files shows\n%s", text)
	}
}

// Only a status known to pass passes: a red one is counted, and any other holds a draft back.
func TestTemplateCiStatus(t *testing.T) {
	for state, want := range map[string][2]bool{
		"success": {}, "skipped": {}, "failure": {true, false}, "error": {true, false}, "pending": {false, true}, "warning": {false, true}, "": {false, true},
	} {
		if red, open := templateCiStatus(state); [2]bool{red, open} != want {
			t.Errorf("%q is red %v and open %v", state, red, open)
		}
	}
}
