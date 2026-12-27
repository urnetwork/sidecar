//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The bundled git where evs's history went back under a worktree (§11.13; DESIGN-COMPUTE §13.4): an import, or a site
// loss, took versions a fetch had passed or a push was built on, and the store in use went on from an earlier one. A
// fetch answers ErrGitFetchBehind and the journal ends such a push, both with no alarm; versions that do not follow what
// the worktree holds alarm as before where no pin of the ref fell.

package sidecar

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A worktree that fetched main at version 2, and the store in use after an import of an older export, which holds the
// export and what another device pushed after it.
type gitTestLostHistory struct {
	t         *testing.T
	publisher *evsTestPublisher
	// the publisher's world as the worktree's own client meets it
	device     *evsTestPublisher
	repository *GitRepository
	// where the export ends
	exportVersion uint64
	exportChain   [32]byte
	// what the worktree fetched
	fetched      EvsGitOid
	fetchVersion uint64
	fetchChain   [32]byte
	// the world before the import, one version past what the worktree fetched, and the store in use
	before *evsTestWorldSnapshot
	inUse  *evsTestWorldSnapshot
}

// The history, its export ending at exportVersion, 1 or the 2 that the worktree fetched, and pushCount versions made in
// the store in use after it, which the world serves from here on. The worktree's client has settled no import yet
// (settle).
func newGitTestLostHistory(t *testing.T, exportVersion uint64, pushCount int) *gitTestLostHistory {
	t.Helper()
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	self := &gitTestLostHistory{t: t, publisher: publisher}
	var export *evsTestWorldSnapshot
	var tip EvsGitOid
	publish := func(content string, parents ...EvsGitOid) EvsGitOid {
		t.Helper()
		oid := evsLocalReseededTestPublish(t, publisher, content, parents...)
		if version, chain := world.head(); version == exportVersion {
			export, tip, self.exportVersion, self.exportChain = world.snapshot(), oid, version, chain
		}
		return oid
	}
	self.fetched = publish("plan two\n", publish("plan one\n"))
	self.fetchVersion, self.fetchChain = world.head()
	self.connect()
	self.repository = gitTestEvsRepository(t, world.repoId, self.device.writer.test, "")
	self.fetchTo(self.fetchVersion)
	publish("plan three\n", self.fetched)
	self.before = world.snapshot()
	// as another read of the worktree's client, whose pin the import lowers whichever version its export ends at
	if exportVersion == self.fetchVersion {
		if _, err := self.device.writer.repo.readHeadAlone(t.Context(), world.refId, true); err != nil {
			t.Fatal(err)
		}
	}

	evsLocalReseededTestLose(t, publisher, export, tip)
	for index := range pushCount {
		tip = evsLocalReseededTestPublish(t, publisher, fmt.Sprintf("another device's push %d\n", index), tip)
	}
	self.inUse = world.snapshot()
	return self
}

// Gives the worktree's side a client with no pin yet, a repository made before it connected to it.
func (self *gitTestLostHistory) connect() {
	self.t.Helper()
	world := self.publisher.writer.world
	reader := world.reader(self.t, evsTestId("the worktree's device"))
	self.device = &evsTestPublisher{t: self.t, writer: &evsTestWriter{
		world: world, server: self.publisher.writer.server, test: reader, repo: reader.client.Repo(world.repoId),
	}}
	if self.repository != nil {
		args := *self.repository.evs
		args.Evs = reader.client
		if err := self.repository.Connect(&args); err != nil {
			self.t.Fatal(err)
		}
	}
}

// Fetches main, which must end at version.
func (self *gitTestLostHistory) fetchTo(version uint64) {
	self.t.Helper()
	fetched, err := self.repository.Fetch(self.t.Context(), []string{"main"})
	if err != nil {
		self.t.Fatal(err)
	}
	if len(fetched.Refs) != 1 || fetched.Refs[0].ToVersion != version || len(fetched.Refs[0].Refused) != 0 {
		self.t.Fatalf("the fetch of main ended at %+v, want version %d", fetched.Refs[0], version)
	}
}

// The worktree fetched again, whole, into a new one from the store in use, whose client's pin holds the loss, and then
// another version pushed there. Answers what it fetched, as its journal would name it.
func (self *gitTestLostHistory) cloneAgain() (uint64, [32]byte) {
	self.t.Helper()
	world := self.publisher.writer.world
	version, chain := world.head()
	self.repository = gitTestEvsRepository(self.t, world.repoId, self.device.writer.test, "")
	self.fetchTo(version)
	if pin, _, err := self.device.writer.test.client.pins.Pin(world.repoId, world.refId); err != nil || pin.Loss == nil || pin.Version != version {
		self.t.Fatalf("the pin after the new clone: %+v, %v", pin, err)
	}
	evsLocalReseededTestPublish(self.t, self.publisher, "the store in use goes on\n", *self.publisher.ref("main").tip)
	return version, chain
}

// The worktree's client settles the import.
func (self *gitTestLostHistory) settle() {
	self.t.Helper()
	evsLocalPublishTestSettle(self.t, self.device, self.exportVersion, self.exportChain)
}

// Puts the store in use in place, and settles the import, before the client's next read of evs's log; answers whether it
// came to that.
func (self *gitTestLostHistory) settleBeforeLog() *bool {
	settled := false
	evsLocalPublishTestBeforeLog(self.device, func() {
		self.publisher.writer.world.restore(self.inUse)
		self.settle()
		settled = true
	})
	return &settled
}

// An attempt of a push of main on version, chain there, sent now.
func (self *gitTestLostHistory) attempt(version uint64, chain [32]byte) *EvsGitPublishAttempt {
	return &EvsGitPublishAttempt{
		PushId: evsTestId("a push with no answer"), BaseVersion: version, BaseChain: chain, New: &self.fetched,
		TimeMs: self.device.writer.test.client.clock.Now().UnixMilli(),
	}
}

// Records an attempt and resolves the journal, which answers for it alone.
func (self *gitTestLostHistory) resolve(attempt *EvsGitPublishAttempt) (GitJournalOutcome, error) {
	self.t.Helper()
	if err := self.repository.journal().record(self.device.writer.world.refId, []byte("main"), attempt); err != nil {
		self.t.Fatal(err)
	}
	resolutions, err := self.repository.resolveJournal(self.t.Context())
	if err != nil {
		return GitJournalPending, err
	}
	if len(resolutions) != 1 {
		self.t.Fatalf("%d attempts resolved", len(resolutions))
	}
	return resolutions[0].Outcome, nil
}

// The worktree holds what it fetched before the import: its remote-tracking ref, that commit, and where its fetch stopped.
func (self *gitTestLostHistory) checkKept(label string) {
	self.t.Helper()
	tracked, err := self.repository.Refs().Read(GitRemotePrefix + "main")
	if err != nil || tracked == nil || *tracked != self.fetched || !self.repository.Objects().Local(self.fetched) {
		self.t.Errorf("%s: origin/main is %v, want %s and its commit held: %v", label, tracked, self.fetched, err)
	}
	states, err := self.repository.readReplayStates()
	if err != nil {
		self.t.Fatal(err)
	}
	if kept := states[self.device.writer.world.refId]; kept == nil || kept.Passed != self.fetchVersion || kept.Chain != self.fetchChain {
		self.t.Errorf("%s: the worktree's kept state: %+v", label, kept)
	}
}

func (self *gitTestLostHistory) checkQuiet(label string) {
	self.t.Helper()
	if alarms := self.device.writer.test.alarms(); len(alarms) != 0 {
		self.t.Errorf("%s: alarms %v", label, alarms)
	}
}

// err is a walk's refusal of versions that do not follow, alarmed once by the version rule.
func (self *gitTestLostHistory) checkAlarmed(label string, err error) {
	self.t.Helper()
	if !errors.Is(err, ErrEvsChainBroken) || errors.Is(err, ErrGitFetchBehind) {
		self.t.Errorf("%s: %v", label, err)
	}
	if alarms := self.device.writer.test.alarms(); len(alarms) != 1 || alarms[0].EvsAlarm != SidecarEvsAlarmVersionRule {
		self.t.Errorf("%s: alarms %v", label, alarms)
	}
}

// A fetch of a branch whose history an import took where the worktree stands answers ErrGitFetchBehind, whether evs's
// head is below the version the worktree passed, at it by another push, or past it, however the log is paged: nothing
// alarms, what the worktree holds stays, and the words say so of commits never pushed. Past it, the versions were walked
// from the lost version's chain, which they do not follow, and the fetch ended in a version rule alarm.
func TestGitFetchPastAVersionAnImportTook(t *testing.T) {
	for _, c := range []struct {
		pushCount int
		pageCount int
	}{{pushCount: 0}, {pushCount: 1}, {pushCount: 2}, {pushCount: 4}, {pushCount: 4, pageCount: 1}} {
		label := fmt.Sprintf("%d pushes after the export, a page of %d", c.pushCount, c.pageCount)
		history := newGitTestLostHistory(t, 1, c.pushCount)
		if c.pageCount != 0 {
			history.device.writer.test.client.settings.HistoryVersionCount = c.pageCount
		}
		history.settle()
		// again, as a person who tries twice
		for range 2 {
			if _, err := history.repository.Fetch(t.Context(), nil); !errors.Is(err, ErrGitFetchBehind) {
				t.Errorf("%s: the fetch: %v", label, err)
			}
		}
		history.checkKept(label)
		history.checkQuiet(label)
	}
	for _, words := range []string{"clone it again into another folder", "Nothing is deleted here", "never pushed"} {
		if !strings.Contains(ErrGitFetchBehind.Error(), words) {
			t.Errorf("the refusal does not say %q: %v", words, ErrGitFetchBehind)
		}
	}
}

// A fetch of a branch another device made from main, where the worktree stands on a main that an import took, is refused
// the same way: main is replayed as the branch's base. It ended in a version rule alarm, on main's versions where the base
// is past the version the worktree passed, and on the branch's own where it is that version by another push.
func TestGitFetchOfABranchWhoseBaseAnImportTook(t *testing.T) {
	for _, pushCount := range []int{1, 2} {
		label := fmt.Sprintf("%d pushes after the export", pushCount)
		history := newGitTestLostHistory(t, 1, pushCount)
		publisher := history.publisher
		branch := publisher.commit(map[string]string{"plan.md": "on the branch\n"}, *publisher.ref("main").tip)
		created, err := publisher.publish("feature", &branch)
		if err != nil {
			t.Fatal(err)
		}
		if version, _ := publisher.writer.world.head(); created.Base == nil || created.Base.GetVersion() != version {
			t.Fatalf("%s: the branch's base: %v", label, created.Base)
		}
		history.settle()
		if _, err := history.repository.Fetch(t.Context(), []string{"feature"}); !errors.Is(err, ErrGitFetchBehind) {
			t.Errorf("%s: the fetch: %v", label, err)
		}
		history.checkKept(label)
		history.checkQuiet(label)
	}
}

// An import that takes what the worktree passed after the fetch read a head past it, and before the versions between are
// read, is refused the same way.
func TestGitFetchWhileAnImportTakesItsVersion(t *testing.T) {
	history := newGitTestLostHistory(t, 1, 2)
	history.publisher.writer.world.restore(history.before)
	settled := history.settleBeforeLog()
	if _, err := history.repository.Fetch(t.Context(), nil); !errors.Is(err, ErrGitFetchBehind) || !*settled {
		t.Errorf("the fetch: %v, the import settled %t", err, *settled)
	}
	history.checkKept("settled in the fetch")
	history.checkQuiet("settled in the fetch")
}

// An import that settles between two pages of a fetch, and takes versions of the first page but none that an earlier fetch
// kept, does not send the person to a new clone: the fetch says to run it again, nothing alarms, what the worktree holds
// stays, and a second fetch reads the store in use from there. The loss was judged by what the fetch itself had read.
func TestGitFetchAgainWhereAnImportTookOnlyWhatThisFetchRead(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	one := evsLocalReseededTestPublish(t, publisher, "plan one\n")
	history := &gitTestLostHistory{t: t, publisher: publisher, fetched: one}
	history.exportVersion, history.exportChain = world.head()
	history.fetchVersion, history.fetchChain = history.exportVersion, history.exportChain
	export := world.snapshot()
	history.connect()
	history.repository = gitTestEvsRepository(t, world.repoId, history.device.writer.test, "")
	history.fetchTo(history.fetchVersion)
	two := evsLocalReseededTestPublish(t, publisher, "plan two\n", one)
	evsLocalReseededTestPublish(t, publisher, "plan three\n", two)
	history.before = world.snapshot()
	// as another read of the worktree's client, whose pin the import lowers
	if _, err := history.device.writer.repo.readHeadAlone(t.Context(), world.refId, true); err != nil {
		t.Fatal(err)
	}
	evsLocalReseededTestLose(t, publisher, export, one)
	other := evsLocalReseededTestPublish(t, publisher, "another device's first push\n", one)
	tip := evsLocalReseededTestPublish(t, publisher, "another device's second push\n", other)
	history.inUse = world.snapshot()
	world.restore(history.before)

	// a page is one version: the import settles before the fetch reads the second, version 3
	client, server, settled := history.device.writer.test.client, history.device.writer.server, false
	client.settings.HistoryVersionCount = 1
	client.http.transport = wrapSidecarApiTransport(&evsTestTransport{
		handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if evsTestIsLog(request) && request.URL.Query().Get("since") == "3" && !settled {
				settled = true
				world.restore(history.inUse)
				history.settle()
			}
			server.ServeHTTP(writer, request)
		}),
	})
	if _, err := history.repository.Fetch(t.Context(), nil); !errors.Is(err, ErrEvsReadStale) || errors.Is(err, ErrGitFetchBehind) || !settled {
		t.Errorf("the fetch the import came into: %v, the import settled %t", err, settled)
	}
	history.checkKept("settled between two pages")
	history.checkQuiet("settled between two pages")

	history.fetchTo(3)
	tracked, err := history.repository.Refs().Read(GitRemotePrefix + "main")
	if err != nil || tracked == nil || *tracked != tip {
		t.Errorf("the second fetch left origin/main at %v, want %s: %v", tracked, tip, err)
	}
	history.checkQuiet("the second fetch")
}

// An import whose export holds the version the worktree passed took nothing from it: the fetch goes on from there, though
// the pin holds a loss.
func TestGitFetchGoesOnWhereAnImportLeftItsVersion(t *testing.T) {
	history := newGitTestLostHistory(t, 2, 2)
	history.settle()
	fetched, err := history.repository.Fetch(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tip, version := history.publisher.ref("main").tip, history.fetchVersion+2
	if ref := fetched.Refs[0]; ref.FromVersion != history.fetchVersion || ref.ToVersion != version || ref.Tip == nil || *ref.Tip != *tip {
		t.Errorf("the fetch: %+v, want %s at version %d", ref, tip, version)
	}
	history.checkQuiet("the version stands")
}

// Versions that do not follow what the worktree passed are refused with a version rule alarm, and never as a history to
// clone again, where no pin of the ref fell, on the client that fetched and on one that never knew what it fetched, and
// where one fell before the worktree was cloned and the log evs serves is not the head's.
func TestGitFetchAlarmsOnAHistoryItsVersionIsNotOf(t *testing.T) {
	check := func(label string, history *gitTestLostHistory) {
		t.Helper()
		_, err := history.repository.Fetch(t.Context(), nil)
		history.checkAlarmed(label, err)
	}
	history := newGitTestLostHistory(t, 1, 2)
	check("no pin fell", history)
	history = newGitTestLostHistory(t, 1, 2)
	history.connect()
	check("another client", history)
	history = newGitTestLostHistory(t, 1, 1)
	history.settle()
	history.cloneAgain()
	evsLocalPublishTestBeforeLog(history.device, func() { history.publisher.writer.world.restore(history.before) })
	check("the pin fell before the clone", history)
}

// A push with no answer whose base an import took is dead at once, whether evs's head is below the base, at it by another
// push, or past it, and nothing alarms: past it, the statement after the base was walked from the lost base's chain, and
// the next fetch or push ended in a version rule alarm. One on the version the export holds is judged as ever: pending
// while evs's head is there, dead once another push has the next version.
func TestGitJournalEndsAPushWhoseBaseAnImportTook(t *testing.T) {
	for _, pushCount := range []int{0, 1, 2, 4} {
		label := fmt.Sprintf("%d pushes after the export", pushCount)
		history := newGitTestLostHistory(t, 1, pushCount)
		history.settle()
		outcome, err := history.resolve(history.attempt(history.fetchVersion, history.fetchChain))
		if err != nil || outcome != GitJournalDead {
			t.Errorf("%s: a push on the version taken: %d, %v", label, outcome, err)
		}
		want := GitJournalDead
		if pushCount == 0 {
			want = GitJournalPending
		}
		outcome, err = history.resolve(history.attempt(history.exportVersion, history.exportChain))
		if err != nil || outcome != want {
			t.Errorf("%s: a push on the version that stands: %d, want %d, %v", label, outcome, want, err)
		}
		if pending, err := history.repository.PendingPushes(); err != nil || (len(pending) != 0) != (want == GitJournalPending) {
			t.Errorf("%s: %d attempts left, %v", label, len(pending), err)
		}
		history.checkKept(label)
		history.checkQuiet(label)
	}
}

// An import that takes a journaled push's base after the resolve read a head past it, and before the statement after the
// base is read, ends the push the same way.
func TestGitJournalWhileAnImportTakesAPushesBase(t *testing.T) {
	history := newGitTestLostHistory(t, 1, 2)
	history.publisher.writer.world.restore(history.before)
	settled := history.settleBeforeLog()
	outcome, err := history.resolve(history.attempt(history.fetchVersion, history.fetchChain))
	if err != nil || outcome != GitJournalDead || !*settled {
		t.Errorf("the push: %d, %v, the import settled %t", outcome, err, *settled)
	}
	history.checkQuiet("settled in the resolve")
}

// A statement that does not follow a journaled push's base is refused with a version rule alarm, and the push stays
// journaled, where no pin of the ref fell, and where one fell before the push and the log evs serves is not the head's.
func TestGitJournalAlarmsOnAHistoryAPushesBaseIsNotOf(t *testing.T) {
	check := func(label string, history *gitTestLostHistory, version uint64, chain [32]byte) {
		t.Helper()
		_, err := history.resolve(history.attempt(version, chain))
		history.checkAlarmed(label, err)
		if pending, err := history.repository.PendingPushes(); err != nil || len(pending) != 1 {
			t.Errorf("%s: %d attempts left, %v", label, len(pending), err)
		}
	}
	history := newGitTestLostHistory(t, 1, 2)
	history.connect()
	check("no pin fell", history, history.fetchVersion, history.fetchChain)
	history = newGitTestLostHistory(t, 1, 1)
	history.settle()
	version, chain := history.cloneAgain()
	evsLocalPublishTestBeforeLog(history.device, func() { history.publisher.writer.world.restore(history.before) })
	check("the pin fell before the push", history, version, chain)
}
