//go:build !ios_extension && !sidecar_http && !js

// SCRUB-14's flags as data (scrub_flag.go): what a notice may hold, whose notices a person is shown, and what the review
// sends to whom and takes from others, on synthetic members and records.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const testScrubFlagField = "urnetwork.sidecar.CoordinationBody.text"

// The recipient's own flags alone are in its notice, in one order, within the bounds, and nothing else reads as one.
func TestScrubFlagNotice(t *testing.T) {
	settings := DefaultScrubSettings()
	logId, admin, author, both, own := NewId(), NewId(), NewId(), NewId(), NewId()
	flags := map[scrubTeamFlag]bool{
		{entry: both, field: testScrubFlagField, recipient: admin}: true, {entry: both, field: testScrubFlagField, recipient: author}: true,
		{entry: own, field: testScrubFlagField, recipient: admin}: true, {entry: own, field: "urnetwork.sidecar.ContextBody.project", recipient: admin}: true,
	}
	for recipient, want := range map[Id][]Id{admin: {both, own}, author: {both}, NewId(): {}} {
		encoded, err := scrubFlagNoticeFor(logId, recipient, flags, settings)
		if err != nil {
			t.Fatal(err)
		}
		again, err := scrubFlagNoticeFor(logId, recipient, flags, settings)
		if err != nil || !bytes.Equal(encoded, again) {
			t.Fatalf("one set of flags has two notices: %v", err)
		}
		notice, err := parseScrubFlagNotice(encoded, settings.TeamFlagEntryCount)
		if err != nil || notice.LogId != logId || notice.MoreCount != 0 {
			t.Fatalf("a notice does not read back: %+v, %v", notice, err)
		}
		slices.SortFunc(want, Id.Cmp)
		got := []Id{}
		for _, entry := range notice.Entries {
			got = append(got, entry.EntryId)
			if entry.EntryId == own && !slices.Equal(entry.Fields, []string{"urnetwork.sidecar.ContextBody.project", testScrubFlagField}) {
				t.Errorf("the fields of an entry: %v", entry.Fields)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("a notice names %v, want %v", got, want)
		}
	}

	many := map[scrubTeamFlag]bool{}
	for range 40 {
		many[scrubTeamFlag{entry: NewId(), field: testScrubFlagField, recipient: admin}] = true
	}
	for _, bound := range []struct {
		entryCount int
		byteCount  int
	}{{entryCount: 16, byteCount: settings.TeamFlagByteCount}, {entryCount: 256, byteCount: 2048}} {
		settings.TeamFlagEntryCount, settings.TeamFlagByteCount = bound.entryCount, bound.byteCount
		encoded, err := scrubFlagNoticeFor(logId, admin, many, settings)
		if err != nil || bound.byteCount < len(encoded) {
			t.Fatalf("a notice of %d bytes, past %d: %v", len(encoded), bound.byteCount, err)
		}
		notice, err := parseScrubFlagNotice(encoded, bound.entryCount)
		if err != nil || len(notice.Entries) == 0 || len(notice.Entries)+notice.MoreCount != len(many) {
			t.Fatalf("a notice of 40 entries names %d and counts %d more: %v", len(notice.Entries), notice.MoreCount, err)
		}
	}

	entry := func(fields string) string { return `{"entry":"` + both.String() + `","fields":[` + fields + `]}` }
	for name, body := range map[string]string{
		"another version":    `{"v":2,"log":"` + logId.String() + `","entries":[]}`,
		"no log":             `{"v":1,"entries":[]}`,
		"a field of a value": `{"v":1,"log":"` + logId.String() + `","entries":[` + entry(`"the code is 4711"`) + `]}`,
		"a terminal's codes": `{"v":1,"log":"` + logId.String() + `","entries":[` + entry(`"a\u001b[2J"`) + `]}`,
		"a long field":       `{"v":1,"log":"` + logId.String() + `","entries":[` + entry(`"`+strings.Repeat("a", 129)+`"`) + `]}`,
		"no field":           `{"v":1,"log":"` + logId.String() + `","entries":[` + entry(``) + `]}`,
		"an entry twice":     `{"v":1,"log":"` + logId.String() + `","entries":[` + entry(`"a"`) + `,` + entry(`"a"`) + `]}`,
		"a word beside":      `{"v":1,"log":"` + logId.String() + `","entries":[],"value":"4711"}`,
		"fewer than none":    `{"v":1,"log":"` + logId.String() + `","entries":[],"more":-1}`,
		"two notices":        `{"v":1,"log":"` + logId.String() + `","entries":[]}{}`,
		"past the count":     `{"v":1,"log":"` + logId.String() + `","entries":[` + entry(`"a"`) + `]}`,
	} {
		count := 8
		if name == "past the count" {
			count = 0
		}
		if _, err := parseScrubFlagNotice([]byte(body), count); !errors.Is(err, errScrubFlagNotice) {
			t.Errorf("%s reads as a notice: %v", name, err)
		}
	}
}

// Members by their devices, and who reads the Team's record.
type testScrubFlagAuth struct {
	RecordAuthUnavailable
	deviceMembers map[Id]Id
	readers       []Id
}

func (self *testScrubFlagAuth) Member(sidecarId Id) (Id, bool) {
	member, ok := self.deviceMembers[sidecarId]
	return member, ok
}

func (self *testScrubFlagAuth) Reads(repoId Id, sidecarId Id) bool {
	return slices.Contains(self.readers, sidecarId)
}

// A person is shown what other members' devices say that read the record themselves, once an entry, whoever said it, and
// what their own review found as an admin. A device that lost the record, or of nobody any more, counts for nothing.
func TestScrubFlagsShown(t *testing.T) {
	logId, person, dana, erin := NewId(), NewId(), NewId(), NewId()
	danaDevice, erinDevice, ownDevice, lostDevice, gone := NewId(), NewId(), NewId(), NewId(), NewId()
	auth := &testScrubFlagAuth{
		deviceMembers: map[Id]Id{danaDevice: dana, erinDevice: erin, ownDevice: person, lostDevice: dana},
		readers:       []Id{danaDevice, erinDevice, ownDevice, gone},
	}
	shared, erased, wrong := NewId(), NewId(), NewId()
	says := func(signerId Id, logId Id, more int, entryIds ...Id) *scrubFlagReceived {
		notice := &scrubFlagNotice{Version: scrubFlagNoticeVersion, LogId: logId, MoreCount: more}
		for _, entryId := range entryIds {
			notice.Entries = append(notice.Entries, &scrubFlagEntry{EntryId: entryId, Fields: []string{testScrubFlagField}})
		}
		return &scrubFlagReceived{signerId: signerId, notice: notice}
	}
	received := []*scrubFlagReceived{
		says(danaDevice, logId, 2, shared, erased), says(erinDevice, logId, 0, shared), says(ownDevice, logId, 0, wrong),
		says(lostDevice, logId, 7, wrong), says(gone, logId, 0, wrong), says(erinDevice, NewId(), 0, wrong),
	}
	flags, more := scrubFlagsOf(auth, logId, person, true, received, func(entryId Id) bool { return entryId != erased })
	members := []Id{dana, erin}
	slices.SortFunc(members, Id.Cmp)
	if len(flags) != 1 || more != 2 || flags[0].EntryId != shared || !flags[0].Erases || !slices.Equal(flags[0].MemberIds, members) ||
		!slices.Equal(flags[0].Fields, []string{"CoordinationBody.text"}) {
		t.Fatalf("an admin is shown %+v and %d more", flags, more)
	}
	own := scrubFlagsOwn(logId, person, map[scrubTeamFlag]bool{
		{entry: shared, field: testScrubFlagField, recipient: person}: true, {entry: erased, field: testScrubFlagField, recipient: erin}: true,
	})
	merged := scrubFlagsMerged(own, flags)
	if len(own) != 1 || len(merged) != 1 || len(merged[0].MemberIds) != 3 || !merged[0].Erases {
		t.Fatalf("an admin's own and others' flags: %+v", merged)
	}
	if text := merged[0].Text(); !strings.Contains(text, "ur record erase --log="+logId.String()+" --entry="+shared.String()) {
		t.Errorf("an admin's flag does not say how to erase the entry: %s", text)
	}
	authors, _ := scrubFlagsOf(auth, logId, person, false, received, nil)
	if len(authors) != 2 || authors[0].Erases || strings.Contains(authors[0].Text(), "ur record erase") {
		t.Errorf("an author who erases nothing there is shown %+v", authors)
	}
}

// A route that keeps what it is given.
type testScrubFlagRoute struct {
	notices map[Id]*scrubFlagTold
	pending func(waits bool)
	from    []*scrubFlagReceived
	// how often it was asked what others flagged
	asked int
}

func (self *testScrubFlagRoute) send(logId Id, notices map[Id]*scrubFlagTold, pending func(waits bool)) {
	self.notices, self.pending = notices, pending
	pending(true)
}

func (self *testScrubFlagRoute) received(ctx context.Context) []*scrubFlagReceived {
	self.asked += 1
	return self.from
}

// The review tells every other member's standing device: the admins of each entry, an author of their own alone, and the
// rest of nothing, which ends what they heard before. A body that is not here takes back no flag. The list says that the
// notices wait until the route says that they came.
func TestScrubTeamPageSendsItsFlags(t *testing.T) {
	world, _ := testScrubSearchWorld(t, &testRedactionListStore{})
	running, record := world.source.host.running, world.source.record
	record.writer.wake = make(chan struct{}, 1)
	list := running.historyList()
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	owner, member, author, other := NewId(), NewId(), NewId(), NewId()
	ownerDevice, memberDevice, otherDevice, revoked := NewId(), NewId(), NewId(), NewId()
	row := func(sidecarId Id, memberId Id) *bridge.SidecarRow {
		return &bridge.SidecarRow{SidecarId: sidecarId.Bytes(), MemberId: memberId.Bytes()}
	}
	state := &ConfigState{
		members: map[Id]*bridge.MemberRow{
			owner: {Role: bridge.MemberRole_MEMBER_ROLE_OWNER}, member: {Role: bridge.MemberRole_MEMBER_ROLE_MEMBER},
			author: {Role: bridge.MemberRole_MEMBER_ROLE_MEMBER}, other: {Role: bridge.MemberRole_MEMBER_ROLE_MEMBER},
		},
		sidecars: map[Id]*bridge.SidecarRow{
			world.writer: row(world.writer, author), ownerDevice: row(ownerDevice, owner), memberDevice: row(memberDevice, member),
			otherDevice: row(otherDevice, other), revoked: row(revoked, owner),
		},
	}
	state.sidecars[revoked].RevokedAt = 1
	template := world.log.ordered[0]
	add := func(writer Id) Id {
		entry := template.clone()
		entry.EntryId = NewId()
		header := *entry.Header
		header.Header = &protocol.RecordHeader{Kind: uint32(RecordKindNote), EntryId: entry.EntryId.Bytes(), WriterSidecarId: writer.Bytes()}
		entry.Header = &header
		world.log.ordered = append(world.log.ordered, entry)
		return entry.EntryId
	}
	world.log.ordered = nil
	hers, his := add(memberDevice), add(world.writer)
	route := &testScrubFlagRoute{}
	review := &scrubRuleReview{owner: running, record: record, list: list, route: route, decision: list.historyRevision, flags: map[scrubTeamFlag]bool{}}
	tells := func() map[Id][]Id {
		t.Helper()
		route.notices = nil
		review.teamPage(t.Context(), world.repo, member, &configRecordAuth{state: state}, func(Id) bool { return true })
		if route.notices == nil {
			t.Fatal("the review looked through the record and sent nothing")
		}
		told := map[Id][]Id{}
		for deviceId, one := range route.notices {
			notice, err := parseScrubFlagNotice(one.text, list.settings.TeamFlagEntryCount)
			if err != nil || notice.LogId != world.repo {
				t.Fatalf("what the review sends does not read: %v", err)
			}
			told[deviceId] = []Id{}
			for _, entry := range notice.Entries {
				told[deviceId] = append(told[deviceId], entry.EntryId)
			}
		}
		return told
	}
	view := func() *RedactionListView {
		t.Helper()
		view, err := list.List()
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	told := tells()
	both := []Id{hers, his}
	slices.SortFunc(both, Id.Cmp)
	if len(told) != 3 || !slices.Equal(told[ownerDevice], both) || !slices.Equal(told[world.writer], []Id{his}) || len(told[otherDevice]) != 0 {
		t.Fatalf("the review tells %v of %v", told, both)
	}
	if shown := view(); !shown.TeamDeliveryPending || shown.TeamNoticeCount != 2 || len(shown.TeamFlags) != 0 {
		t.Fatalf("the list while the notices wait: %+v", shown)
	}
	route.pending(false)
	if shown := view(); shown.TeamDeliveryPending || shown.TeamNoticeCount != 2 {
		t.Fatalf("the list once they came: %+v", shown)
	}

	// his is erased, and the words of hers are not here now, so nobody hears yet that nothing is flagged
	world.log.ordered[0].State, world.log.ordered[0].Body = RecordEntryDeferred, nil
	world.log.ordered[1].State, world.log.ordered[1].Body = RecordEntryErased, nil
	world.log.searchRevision++
	if told := tells(); len(told) != 0 {
		t.Fatalf("a body that is not here took flags back: %v", told)
	}
	world.log.ordered[0].State = RecordEntryErased
	world.log.searchRevision++
	if told := tells(); len(told) != 3 || len(told[ownerDevice])+len(told[world.writer])+len(told[otherDevice]) != 0 {
		t.Fatalf("both entries are erased and the review tells %v", told)
	}
	if shown := view(); shown.TeamNoticeCount != 0 {
		t.Fatalf("both entries are erased and the list flags %d", shown.TeamNoticeCount)
	}
}

// What another member's device flagged reaches the list's view while the entry stands in the record, and leaves it with
// the entry's words. A person who no longer has the Team's record hears nothing of it.
func TestScrubReviewTakesFlags(t *testing.T) {
	world, _ := testScrubSearchWorld(t, &testRedactionListStore{})
	running, record := world.source.host.running, world.source.record
	record.writer.wake = make(chan struct{}, 1)
	list := running.historyList()
	person, dana, danaDevice := NewId(), NewId(), NewId()
	auth := &testScrubFlagAuth{
		deviceMembers: map[Id]Id{record.writer.sidecarId: person, danaDevice: dana},
		readers:       []Id{record.writer.sidecarId, danaDevice},
	}
	entry := world.log.ordered[0]
	entry.EntryId = NewId()
	world.log.complete = true
	route := &testScrubFlagRoute{from: []*scrubFlagReceived{{signerId: danaDevice, notice: &scrubFlagNotice{
		Version: scrubFlagNoticeVersion, LogId: world.repo, Entries: []*scrubFlagEntry{{EntryId: entry.EntryId, Fields: []string{testScrubFlagField}}},
	}}}}
	review := &scrubRuleReview{owner: running, record: record, route: route}
	shown := func(team *Id) int {
		t.Helper()
		review.receive(t.Context(), list, team, person, auth)
		view, err := list.List()
		if err != nil {
			t.Fatal(err)
		}
		return len(view.TeamFlags)
	}
	if count := shown(&world.repo); count != 1 {
		t.Fatalf("%d flags of an entry that stands", count)
	}
	if count := shown(nil); count != 0 {
		t.Fatalf("%d flags without the Team's record", count)
	}
	entry.State, entry.Body = RecordEntryErased, nil
	if count := shown(&world.repo); count != 0 {
		t.Fatalf("%d flags of an erased entry", count)
	}
	// what this device has not read whole yet says nothing of an entry
	world.log.complete = false
	if count := shown(&world.repo); count != 1 {
		t.Fatalf("%d flags while the record is still being read", count)
	}
}

// The review that a Sidecar's own record is opened with has its route: what others flagged reaches the person's list at
// the record's next pass.
func TestAnOpenedRecordsReviewHasItsRoute(t *testing.T) {
	routed := recordSidecarFlags
	t.Cleanup(func() { recordSidecarFlags = routed })
	routes := map[*SidecarRecord]*testScrubFlagRoute{}
	recordSidecarFlags = func(owner *Sidecar, record *SidecarRecord) scrubFlagRoute {
		if _, ok := routed(owner, record).(*scrubFlagDelivery); !ok {
			t.Error("a record's flags have no way to another device")
		}
		routes[record] = &testScrubFlagRoute{}
		return routes[record]
	}
	host, _, _ := testPinSession(t, evsTestId("vault"))
	if _, err := host.Redactions(); err != nil {
		t.Fatal(err)
	}
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	for _, tend := range record.tendHooks {
		tend(t.Context())
	}
	if route := routes[record]; route == nil || route.asked == 0 {
		t.Fatal("the opened record's review asks nobody for what others flagged")
	}
}
