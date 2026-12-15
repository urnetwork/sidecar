//go:build !ios_extension && !sidecar_http

// The native Calendar observation uses the consented link store and remains bound to the generation that opened it.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// An ID refusal happens before enumeration. A read-only device sees just its member's redacted links.
func TestCalendarLinksObservationUsesVerifiedMember(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member, other := NewId(), NewId()
	owner := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	viewer := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true, readOnly: true}, nil)
	foreign := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &other, consented: true}, nil)
	link, err := owner.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "synthetic observation credential"))
	if err != nil {
		t.Fatal(err)
	}
	feed, err := owner.store.Save(t.Context(), testCalendarLinkIcsArgs("feed", "https://feeds.calendar.example/private-ics/path.ics?key=synthetic-token"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.store.Save(t.Context(), testCalendarLinkCaldavArgs("another-member", "another synthetic credential")); err != nil {
		t.Fatal(err)
	}
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: viewer.repos}
	viewer.store.repos = repos
	core, _ := newTestCalendarLinkReadCore(t, viewer)
	if observation, err := core.OpenCalendarLinksObservation(Id{}); observation != nil || !errors.Is(err, ErrCalendarLinkInvalid) {
		t.Fatalf("a zero member returned an observation or the wrong error: %v", err)
	}
	if observation, err := core.OpenCalendarLinksObservation(other); observation != nil || !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a different member returned an observation or the wrong error: %v", err)
	}
	observation := openTestCalendarLinksObservation(t, core, member)
	if len(repos.members) != 0 {
		t.Fatal("opening an observation enumerated link repos")
	}
	snapshot := readTestCalendarLinksObservation(t, observation)
	if len(repos.members) != 1 || repos.members[0] != member || len(snapshot.Links) != 2 ||
		snapshot.Links[0].RepoId != feed.RepoId || snapshot.Links[1].RepoId != link.RepoId {
		t.Fatal("the read did not stay within the admitted member's repos")
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{"synthetic observation credential", "person@mail.example", "/dav/", "private-ics", "synthetic-token", "another-member"} {
		if strings.Contains(string(encoded), private) {
			t.Fatal("the snapshot included a credential, account, path, or foreign link")
		}
	}
}

// Successive store versions can change the observation without changing a visible field.
func TestCalendarLinksObservationTracksCommittedVersions(t *testing.T) {
	ctx := t.Context()
	world := newTestDeviceSealWorld(t)
	member := NewId()
	owner := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	viewer := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	core, _ := newTestCalendarLinkReadCore(t, viewer)
	observation := openTestCalendarLinksObservation(t, core, member)
	empty := readTestCalendarLinksObservation(t, observation)
	entry, err := viewer.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "first synthetic credential"))
	if err != nil {
		t.Fatal(err)
	}
	added := readTestCalendarLinksObservation(t, observation)
	if len(empty.Links) != 0 || len(added.Links) != 1 || added.Revision == empty.Revision {
		t.Fatal("adding a link did not change the snapshot")
	}
	if unchanged := readTestCalendarLinksObservation(t, observation); unchanged.Revision != added.Revision {
		t.Fatal("reading an unchanged link changed its revision")
	}
	replaced, err := owner.store.Save(ctx, testCalendarLinkCaldavArgs("personal", "second synthetic credential"))
	if err != nil {
		t.Fatal(err)
	}
	changed := readTestCalendarLinksObservation(t, observation)
	if replaced.RepoId != entry.RepoId || replaced.Version <= entry.Version ||
		!reflect.DeepEqual(added.Links, changed.Links) || changed.Revision == added.Revision {
		t.Fatal("another device's credential replacement did not change just the observed revision")
	}
	changed.Links[0].Label = "edited by caller"
	if reread := readTestCalendarLinksObservation(t, observation); !reflect.DeepEqual(reread.Links, added.Links) || reread.Revision != changed.Revision {
		t.Fatal("editing a returned view altered a subsequent snapshot")
	}
	if err := owner.store.Remove(ctx, entry.RepoId, true); err != nil {
		t.Fatal(err)
	}
	if removed := readTestCalendarLinksObservation(t, observation); len(removed.Links) != 0 || removed.Revision != empty.Revision {
		t.Fatal("removing the link did not restore the empty snapshot")
	}
}

// A committed re-pair fences a read before its new client starts and never rebinds an existing observation.
func TestCalendarLinksObservationRefusesCommittedReplacement(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	if _, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "synthetic credential")); err != nil {
		t.Fatal(err)
	}
	core, bind := newTestCalendarLinkReadCore(t, device)
	observation := openTestCalendarLinksObservation(t, core, member)
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: device.repos, afterRead: func() { bind(2, false) }}
	device.store.repos = repos
	if snapshot, err := observation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a read crossed a committed generation change: %v", err)
	}
	bind(2, true)
	repos.afterRead = nil
	if snapshot, err := observation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) || len(repos.members) != 1 {
		t.Fatalf("the old observation followed the replacement or scanned again: %v", err)
	}
	newObservation := openTestCalendarLinksObservation(t, core, member)
	if snapshot := readTestCalendarLinksObservation(t, newObservation); len(snapshot.Links) != 1 {
		t.Fatal("the new generation could not read its member's links")
	}
	core.Close()
	if snapshot, err := newObservation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) || len(repos.members) != 2 {
		t.Fatalf("a closed Sidecar returned a snapshot or scanned again: %v", err)
	}
}

// I/O diagnostics stay private and a loss of consent during a scan refuses instead of publishing its result.
func TestCalendarLinksObservationRefusesLostConsent(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	if _, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "synthetic credential")); err != nil {
		t.Fatal(err)
	}
	core, _ := newTestCalendarLinkReadCore(t, device)
	observation := openTestCalendarLinksObservation(t, core, member)
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: device.repos, readErr: errors.New("private store filename diagnostic")}
	device.store.repos = repos
	if snapshot, err := observation.Read(t.Context()); snapshot != nil || err != ErrCalendarLinksReadUnavailable {
		t.Fatal("a storage failure did not return the public availability error")
	}
	repos.readErr = nil
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	repos.afterRead = cancel
	if snapshot, err := observation.Read(ctx); snapshot != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("a canceled caller received a snapshot: %v", err)
	}
	repos.afterRead = func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		delete(world.consentIds, member)
	}
	if snapshot, err := observation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("a read whose consent ended was accepted: %v", err)
	}
}

// Contention in the real enrollment lock postpones proof without enumerating the member's repositories.
func TestCalendarLinksObservationDefersContendedAdmission(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	if _, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "synthetic credential")); err != nil {
		t.Fatal(err)
	}
	core, _ := newTestCalendarLinkReadCore(t, device)
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: device.repos}
	device.store.repos = repos
	observation := openTestCalendarLinksObservation(t, core, member)
	func() {
		core.enrollLock.Lock()
		defer core.enrollLock.Unlock()
		if reopened, err := core.OpenCalendarLinksObservation(member); reopened != nil || !errors.Is(err, ErrCalendarLinksAuthorityBusy) {
			t.Fatalf("a contended observer admission returned an observation or the wrong error: %v", err)
		}
		if snapshot, err := observation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinksAuthorityBusy) {
			t.Fatalf("a contended read returned a snapshot or the wrong error: %v", err)
		}
		if links, err := core.CalendarLinksForMember(t.Context(), member); links != nil || !errors.Is(err, ErrCalendarLinkRefused) {
			t.Fatalf("the legacy read changed its refusal for enrollment contention: %v", err)
		}
		if len(repos.members) != 0 {
			t.Fatal("a contended read enumerated repos")
		}
	}()
	if snapshot := readTestCalendarLinksObservation(t, observation); len(snapshot.Links) != 1 {
		t.Fatal("the same observation could not read after contention cleared")
	}
	core.enrollLock.Lock()
	defer core.enrollLock.Unlock()
	core.runningGeneration().cancel()
	if snapshot, err := observation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("an ended generation returned contention instead of refusal: %v", err)
	}
}

// Contention acquired during a store scan still prevents that scan from exposing its result.
func TestCalendarLinksObservationDefersContendedPublication(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	if _, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "synthetic credential")); err != nil {
		t.Fatal(err)
	}
	core, _ := newTestCalendarLinkReadCore(t, device)
	repos := &testCalendarLinkReadRepos{calendarLinkRepos: device.repos}
	device.store.repos = repos
	observation := openTestCalendarLinksObservation(t, core, member)
	func() {
		held := false
		repos.afterRead = func() {
			core.enrollLock.Lock()
			held = true
		}
		defer func() {
			repos.afterRead = nil
			if held {
				core.enrollLock.Unlock()
			}
		}()
		if snapshot, err := observation.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrCalendarLinksAuthorityBusy) || !held {
			t.Fatalf("a contended publication returned a snapshot or the wrong error: %v", err)
		}
	}()
	if snapshot := readTestCalendarLinksObservation(t, observation); len(snapshot.Links) != 1 {
		t.Fatal("the same observation could not publish after contention cleared")
	}
}

// A pending scan ends with its client, even though a restarted client can carry the same enrolled generation number.
func TestCalendarLinksObservationCancelsPendingRead(t *testing.T) {
	world := newTestDeviceSealWorld(t)
	member := NewId()
	device := newTestCalendarLinkDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, nil)
	if _, err := device.store.Save(t.Context(), testCalendarLinkCaldavArgs("personal", "synthetic credential")); err != nil {
		t.Fatal(err)
	}
	core, _ := newTestCalendarLinkReadCore(t, device)
	observation := openTestCalendarLinksObservation(t, core, member)
	original := core.runningGeneration()
	device.store.repos = &testCalendarLinksObservationBlockedRepos{
		calendarLinkRepos: device.repos,
		stop:              original.cancel,
	}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if snapshot, err := observation.Read(ctx); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) || ctx.Err() != nil {
		t.Fatalf("the pending scan did not end with the original client: %v", err)
	}
	select {
	case <-observation.Done():
	default:
		t.Fatal("the original observation's done channel stayed open")
	}
	// Restart under the unchanged keychain binding, as an app can after a foreground pause.
	restarted, stop := context.WithCancel(t.Context())
	defer stop()
	core.stateLock.Lock()
	core.generation = &sidecarGeneration{identity: original.identity, networkId: original.networkId, generation: original.generation, ctx: restarted, cancel: stop}
	core.stateLock.Unlock()
	device.store.repos = device.repos
	if snapshot, err := observation.Read(ctx); snapshot != nil || !errors.Is(err, ErrCalendarLinkRefused) {
		t.Fatalf("the old observation followed a restart under the same binding: %v", err)
	}
	newObservation := openTestCalendarLinksObservation(t, core, member)
	if snapshot := readTestCalendarLinksObservation(t, newObservation); len(snapshot.Links) != 1 {
		t.Fatal("the restarted client could not read its member's links")
	}
}

// A read waiting on its context after the original generation ends.
type testCalendarLinksObservationBlockedRepos struct {
	calendarLinkRepos
	stop func()
}

// Stops the owning client before waiting for the read's cancellation.
func (self *testCalendarLinksObservationBlockedRepos) readFile(ctx context.Context, _ Id, _ string, _ int) (*deviceSealFile, error) {
	self.stop()
	<-ctx.Done()
	return nil, ctx.Err()
}

// Opens a ready observation.
func openTestCalendarLinksObservation(t *testing.T, core *Sidecar, member Id) *CalendarLinksObservation {
	t.Helper()
	observation, err := core.OpenCalendarLinksObservation(member)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}

// Reads a snapshot under the test's context.
func readTestCalendarLinksObservation(t *testing.T, observation *CalendarLinksObservation) *CalendarLinksSnapshot {
	t.Helper()
	snapshot, err := observation.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}
