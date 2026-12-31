//go:build !ios_extension && !sidecar_http

// Saving a calendar link (DESIGN-COMPUTE §23.6's Checked at save; QD-1468; MAILCAL-M13-04), on
// computetest.FakeCalendarServer through the transport's stand (calendar_http_test.go) and a saver that keeps links in
// memory: what the save screen shows by provider, a link that fails its check never saved, plain http only to a
// sidecar of the network, a private name's key pinned before its credential is sent, a read_only device refused before
// any request, and the save's exit kept with a new link.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The member's links kept in memory (sidecar.CalendarLinkSaver), each save's args kept with its secret's length only.
type testCalendarSaver struct {
	stateLock sync.Mutex
	entries   []*sidecar.CalendarLinkEntry
	saves     []*sidecar.CalendarLinkSaveArgs
	refuse    error
	keptExits int
}

func (self *testCalendarSaver) List(ctx context.Context) ([]*sidecar.CalendarLinkEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.entries), nil
}

func (self *testCalendarSaver) Save(ctx context.Context, args *sidecar.CalendarLinkSaveArgs) (*sidecar.CalendarLinkEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *args
	copied.Secret = nil
	self.saves = append(self.saves, &copied)
	link := &sidecar.CalendarLink{Format: 1, Label: args.Label, Form: args.Form, Url: args.Url, Username: args.Username,
		Calendar: args.Calendar, Account: args.Account, Pin: args.Pin, Salt: make([]byte, 16), Writable: args.Writable,
		TimeZone: args.TimeZone, Default: args.Default, Egress: args.Egress,
		Saved: &sidecar.CalendarLinkSaved{SidecarId: sidecar.NewId(), AtMs: time.Now().UnixMilli()}}
	if link.Egress == "" {
		link.Egress = sidecar.AclComputeEgressAuto
	}
	entry := &sidecar.CalendarLinkEntry{RepoId: sidecar.NewId(), Link: link, Version: 1}
	self.entries = append(self.entries, entry)
	return entry, nil
}

func (self *testCalendarSaver) KeepExit(ctx context.Context, repoId sidecar.Id, previous *sidecar.ServiceExit, next *sidecar.ServiceExit) (*sidecar.ServiceExit, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.entries {
		if entry.RepoId == repoId && testCalendarSameExit(entry.Link.Exit, previous) {
			entry.Link.Exit = next
			self.keptExits += 1
			return next, nil
		}
	}
	return nil, sidecar.ErrCalendarLinkNotFound
}

func (self *testCalendarSaver) Remove(ctx context.Context, repoId sidecar.Id, confirmed bool) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries = slices.DeleteFunc(self.entries, func(entry *sidecar.CalendarLinkEntry) bool { return entry.RepoId == repoId })
	return nil
}

func (self *testCalendarSaver) SetDefault(ctx context.Context, repoId sidecar.Id, confirmed bool) (*sidecar.CalendarLinkEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, entry := range self.entries {
		if entry.RepoId == repoId {
			entry.Link.Default = true
			return entry, nil
		}
	}
	return nil, sidecar.ErrCalendarLinkNotFound
}

func (self *testCalendarSaver) CanSave() error {
	return self.refuse
}

// The saves over the stand and a saver.
func (self *testCalendarStand) saves() (*sidecar.CalendarLinkSaves, *testCalendarSaver) {
	saver := &testCalendarSaver{}
	return sidecar.NewCalendarLinkSaves(saver, self.transport, nil), saver
}

// A caldav account on host with one writable calendar, shared in dialect where it is set.
func (self *testCalendarStand) account(name string, host string, dialect computetest.FakeCalendarSharingDialect) {
	self.t.Helper()
	if err := self.fake.AddAccount(&computetest.FakeCalendarAccountArgs{Protocol: computetest.FakeCalendarCaldav, Name: name,
		Password: testCalendarPassword, Host: host}); err != nil {
		self.t.Fatal(err)
	}
	calendar := &computetest.FakeCalendarArgs{Id: "personal", Name: "Personal", TimeZone: "Europe/Berlin"}
	if dialect != "" {
		calendar.Sharing = &computetest.FakeCalendarSharing{Dialect: dialect}
	}
	if _, err := self.fake.AddCalendar(name, calendar); err != nil {
		self.t.Fatal(err)
	}
}

// The check names what else each provider's app password opens and what to ask for instead, and each calendar's
// summary, for iCloud, Fastmail and Nextcloud alike.
func TestCalendarLinkCheckShowsReach(t *testing.T) {
	stand := newTestCalendarStand(t)
	stand.account("ic", "caldav.icloud.example", "")
	stand.account("fm", "caldav.fastmail.example", "")
	stand.account("nc", "cloud.homeserver.example", computetest.FakeCalendarSharingNextcloud)
	saves, _ := stand.saves()
	for _, want := range []struct {
		user     string
		host     string
		provider string
		reach    string
		ask      string
	}{
		{user: "ic", host: "caldav.icloud.example", provider: "iCloud", reach: "iCloud Mail and Contacts"},
		{user: "fm", host: "caldav.fastmail.example", provider: "Fastmail", reach: "unless it is limited to calendars", ask: "limited to calendars"},
		{user: "nc", host: "cloud.homeserver.example", provider: "Nextcloud", reach: "device password"},
	} {
		check, err := saves.Check(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal", Form: sidecar.CalendarLinkFormCaldav,
			Address: want.host, Username: want.user, Secret: []byte(testCalendarPassword)})
		if err != nil {
			t.Fatalf("%s: %v", want.provider, err)
		}
		if check.Provider != want.provider || !strings.Contains(check.Reach, want.reach) || (want.ask != "" && !strings.Contains(check.Ask, want.ask)) ||
			check.Revoke == "" || !check.Ready || check.Chosen == nil ||
			check.Chosen.Summary != "Personal ("+want.provider+"): reads and adds events" ||
			!strings.Contains(check.Notice, "read-only address or a credential that writes") || !strings.Contains(check.Notice, "enclaves") ||
			!strings.Contains(check.Notice, "audit reader") {
			t.Errorf("%s: %+v", want.provider, check)
		}
	}
}

// A link whose check fails, a wrong password among them, is not saved; nor is a check that waits on the person.
func TestCalendarLinkCheckFailureNotSaved(t *testing.T) {
	stand := newTestCalendarStand(t)
	saves, saver := stand.saves()
	_, err := saves.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal", Form: sidecar.CalendarLinkFormCaldav,
		Address: testCalendarHost, Username: testCalendarUser, Secret: []byte("wrong-" + testCalendarPassword)}, true)
	if sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected || len(saver.saves) != 0 {
		t.Fatalf("a wrong password: %v, %d saves", err, len(saver.saves))
	}
	// alice has two calendars: the save waits for the person to pick one
	result, err := saves.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal", Form: sidecar.CalendarLinkFormCaldav,
		Address: testCalendarHost, Username: testCalendarUser, Secret: []byte(testCalendarPassword)}, true)
	if !errors.Is(err, sidecar.ErrCalendarLinkCheckIncomplete) || result == nil || len(result.Check.Calendars) != 2 || len(saver.saves) != 0 {
		t.Fatalf("no calendar picked: %+v, %v", result, err)
	}
	if _, err := saves.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal"}, false); !errors.Is(err, sidecar.ErrCalendarLinkUnconfirmed) {
		t.Errorf("unconfirmed: %v", err)
	}
	// a transport with no connections to take a google link through answers unreachable, sending nothing
	if _, err := saves.Check(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "work", Form: sidecar.CalendarLinkFormGoogle}); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeUnreachable {
		t.Errorf("google: %v", err)
	}
	picked, err := saves.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal", Form: sidecar.CalendarLinkFormCaldav,
		Address: testCalendarHost, Username: testCalendarUser, Secret: []byte(testCalendarPassword), Calendar: result.Check.Calendars[0].Url}, true)
	if err != nil || len(saver.saves) != 1 || saver.saves[0].Url != result.Check.Calendars[0].Url ||
		saver.saves[0].Account != "https://"+testCalendarHost+"/dav/"+testCalendarUser+"/" {
		t.Fatalf("picked: %+v, %v", saver.saves, err)
	}
	if picked.Link.Host != testCalendarHost || saver.keptExits != 1 || saver.entries[0].Link.Exit == nil {
		t.Errorf("the saved view %+v, %d exits kept", picked.Link, saver.keptExits)
	}
	readOnly, refused := stand.saves()
	refused.refuse = sidecar.ErrCalendarLinkRefused
	before := len(stand.fake.Requests())
	if _, err := readOnly.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal", Form: sidecar.CalendarLinkFormCaldav,
		Address: testCalendarHost, Username: testCalendarUser, Secret: []byte(testCalendarPassword)}, true); !errors.Is(err, sidecar.ErrCalendarLinkRefused) ||
		len(stand.fake.Requests()) != before {
		t.Errorf("a read_only device: %v", err)
	}
}

// An http link to a public host is refused, an exit could read its credential; plain http to a private name that is
// a sidecar of the network is saved with its url's own http.
func TestCalendarLinkHttpRefusedSidecarAllowed(t *testing.T) {
	stand := newTestCalendarStand(t)
	stand.account(testCalendarSidecarUser, testCalendarSidecarHost, "")
	stand.overlay.nameSidecars[testCalendarSidecarHost] = true
	saves, saver := stand.saves()
	if _, err := saves.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "public", Form: sidecar.CalendarLinkFormCaldav,
		Address: "http://" + testCalendarHost + "/", Username: testCalendarUser, Secret: []byte(testCalendarPassword)}, true); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeAddressRefused {
		t.Errorf("http to a public host: %v", err)
	}
	saved, err := saves.Save(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "box", Form: sidecar.CalendarLinkFormCaldav,
		Address: "http://" + testCalendarSidecarHost + "/", Username: testCalendarSidecarUser, Secret: []byte(testCalendarPassword)}, true)
	if err != nil || len(saver.saves) != 1 || !strings.HasPrefix(saver.saves[0].Url, "http://"+testCalendarSidecarHost+"/") ||
		saver.saves[0].Pin != "" || !saved.Check.PlainHttp {
		t.Fatalf("plain http to a sidecar: %+v, %v", saver.saves, err)
	}
}

// A private name over TLS: the first save shows the key's pin and waits, nothing sent with the credential; with the
// pin the person confirmed, the link is saved with it, and reaches its calendar.
func TestCalendarLinkPrivateNamePinned(t *testing.T) {
	stand := newTestCalendarStand(t)
	stand.account(testCalendarPrivateUser, testCalendarPrivateHost, "")
	stand.overlay.nameSidecars[testCalendarPrivateHost] = false
	saves, saver := stand.saves()
	args := &sidecar.CalendarLinkCheckArgs{Label: "home", Form: sidecar.CalendarLinkFormCaldav, Address: testCalendarPrivateHost,
		Username: testCalendarPrivateUser, Secret: []byte(testCalendarPassword)}
	waiting, err := saves.Save(context.Background(), args, true)
	if !errors.Is(err, sidecar.ErrCalendarLinkCheckIncomplete) || !waiting.Check.NeedsPin || len(waiting.Check.Pin) != 64 ||
		len(stand.requestsTo(testCalendarPrivateHost)) != 0 {
		t.Fatalf("the first save: %+v, %v", waiting, err)
	}
	args.Pin = waiting.Check.Pin
	saved, err := saves.Save(context.Background(), args, true)
	if err != nil || len(saver.saves) != 1 || saver.saves[0].Pin != waiting.Check.Pin || !saved.Link.Private {
		t.Fatalf("pinned: %+v, %v", saver.saves, err)
	}
	opened := sidecar.NewCalendarLinkOpenedForTest(saver.entries[0].RepoId, saver.entries[0].Link, []byte(testCalendarPassword))
	_, client := stand.client(stand.transport, opened)
	if info, err := client.Calendar(context.Background()); err != nil || info.Name != "Personal" {
		t.Errorf("the pinned link's calendar: %+v, %v", info, err)
	}
}

// After a revocation every link that held, or may have held, the device's copy is listed to replace, with where its
// provider revokes it; a link saved after it is not; an enclave incarnation's end lists none; a leaving member's
// lists every link that holds a secret.
func TestCalendarLinksToReplaceAfterRevocation(t *testing.T) {
	revoked := sidecar.NewId()
	revokedAt := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	entry := func(label string, form sidecar.CalendarLinkForm, holders []sidecar.Id, savedAt time.Time) *sidecar.CalendarLinkEntry {
		secret := &sidecar.DeviceSealedSecret{Purpose: "calendar-link/" + string(form), Platform: sidecar.DeviceSealPlatformAny}
		for _, holder := range holders {
			secret.Entries = append(secret.Entries, &sidecar.DeviceSealEntry{SidecarId: holder})
		}
		link := &sidecar.CalendarLink{Format: 1, Label: label, Form: form, Url: "https://caldav.fastmail.example/dav/" + label + "/",
			Secret: secret, Calendar: &sidecar.CalendarLinkCalendar{Name: label}, Saved: &sidecar.CalendarLinkSaved{SidecarId: holders[0], AtMs: savedAt.UnixMilli()}}
		return &sidecar.CalendarLinkEntry{RepoId: sidecar.NewId(), Link: link}
	}
	other := sidecar.NewId()
	entries := []*sidecar.CalendarLinkEntry{
		entry("held", sidecar.CalendarLinkFormCaldav, []sidecar.Id{other, revoked}, revokedAt.Add(-time.Hour)),
		entry("stood", sidecar.CalendarLinkFormCaldav, []sidecar.Id{other}, revokedAt.Add(-time.Hour)),
		entry("later", sidecar.CalendarLinkFormCaldav, []sidecar.Id{other}, revokedAt.Add(time.Hour)),
		{RepoId: sidecar.NewId(), Link: &sidecar.CalendarLink{Label: "oauth", Form: sidecar.CalendarLinkFormGoogle, Calendar: &sidecar.CalendarLinkCalendar{Name: "x"}}},
	}
	listed := sidecar.CalendarLinksToReplace(entries, &sidecar.CalendarReplaceArgs{RevokedSidecarId: &revoked, RevokedAt: revokedAt})
	if len(listed) != 2 || listed[0].Link.Label != "held" || listed[0].Reason != sidecar.CalendarReplaceReasonHeld ||
		listed[1].Link.Label != "stood" || listed[1].Reason != sidecar.CalendarReplaceReasonStood || !strings.Contains(listed[0].Revoke, "Fastmail") {
		t.Fatalf("after a revocation: %+v", listed)
	}
	if ended := sidecar.CalendarLinksToReplace(entries, &sidecar.CalendarReplaceArgs{RevokedSidecarId: &revoked, RevokedAt: revokedAt,
		EnclaveIncarnationEnded: true}); len(ended) != 0 {
		t.Errorf("an enclave incarnation's end: %+v", ended)
	}
	if leaving := sidecar.CalendarLinksToReplace(entries, &sidecar.CalendarReplaceArgs{LeavingMember: true}); len(leaving) != 3 {
		t.Errorf("a leaving member: %+v", leaving)
	}
}

// The check says which way its server was reached, so the person is told whose address it saw: as they chose, unless
// the network's policy has another way. A private name goes over the overlay either way.
func TestCalendarLinkCheckSaysWhichWayItWent(t *testing.T) {
	for _, way := range []struct {
		policy sidecar.AclComputeEgress
		chosen sidecar.AclComputeEgress
		went   sidecar.AclComputeEgress
	}{
		{policy: sidecar.AclComputeEgressAuto, went: sidecar.AclComputeEgressAuto},
		{policy: sidecar.AclComputeEgressAuto, chosen: sidecar.AclComputeEgressDirect, went: sidecar.AclComputeEgressDirect},
		{policy: sidecar.AclComputeEgressDirect, went: sidecar.AclComputeEgressDirect},
	} {
		stand := newTestCalendarStand(t)
		stand.policy = &sidecar.ComputeRoutePolicy{Enabled: true, Egress: way.policy}
		saves, _ := stand.saves()
		check, err := saves.Check(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "personal", Form: sidecar.CalendarLinkFormCaldav,
			Address: testCalendarHost, Username: testCalendarUser, Secret: []byte(testCalendarPassword), Egress: way.chosen})
		if err != nil || check.Egress != way.went {
			t.Errorf("%+v went by %+v, %v", way, check, err)
		}
	}
	stand := newTestCalendarStand(t)
	stand.account(testCalendarSidecarUser, testCalendarSidecarHost, "")
	stand.overlay.nameSidecars[testCalendarSidecarHost] = true
	saves, _ := stand.saves()
	check, err := saves.Check(context.Background(), &sidecar.CalendarLinkCheckArgs{Label: "home", Form: sidecar.CalendarLinkFormCaldav,
		Address: "http://" + testCalendarSidecarHost + "/", Username: testCalendarSidecarUser, Secret: []byte(testCalendarPassword),
		Egress: sidecar.AclComputeEgressDirect})
	if err != nil || !check.Private || check.Egress != "" {
		t.Errorf("a private name went by %+v, %v", check, err)
	}
}
