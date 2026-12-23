//go:build !ios_extension && !sidecar_http && !js

// SCRUB-13 and SCRUB-14 on a sealed local fixture. No remote index,
// push, authority change or Team delivery participates.
package sidecar

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A loaded earlier rule set, three runs and an existing Keep. A changed
// reader and a restart must not multiply a sighting or close it early.
func TestScrubRuleReview(t *testing.T) {
	store := &testRedactionListStore{}
	world, auth := testScrubSearchWorld(t, store)
	auth.pin = &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{1}, 32)}
	running := world.source.host.running
	record := world.source.record
	running.records.record = record
	record.writer.wake = make(chan struct{}, 1)
	list := running.historyList()
	known := testScrubToken("ghp_", testScrubAlnum, 36, 81)
	fresh := testScrubToken("ghp_", testScrubAlnum, 36, 82)
	mandatory := testScrubToken("urn_", testScrubUpper, 52, 83)
	redactor := newTestRedactor(t)
	redactor.SetList(list, func() bool { return true })
	redactor.Redact([]byte(known))
	view, err := list.List()
	if err != nil || len(view.Entries) != 1 {
		t.Fatal("missing initial decision")
	}
	kept := view.Entries[0].Id
	if _, err := list.Decide([]*RedactionDecision{{EntryId: kept, Answer: RedactionAnswerKeep}}); err != nil {
		t.Fatal(err)
	}
	list.stateLock.Lock()
	list.file.RulesVersion = ScrubRulesVersion - 1
	list.dirty = true
	err = list.flushWithLock()
	list.stateLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	template := world.log.ordered[0]
	world.log.ordered = nil
	for i := range 3 {
		entry := template.clone()
		entry.EntryId = NewId()
		header := *entry.Header
		header.Header = &protocol.RecordHeader{Kind: uint32(RecordKindNote), RunId: NewId().Bytes(), EntryId: entry.EntryId.Bytes(), WriterSidecarId: world.writer.Bytes()}
		entry.Header = &header
		text := known + " and " + fresh
		if i == 1 {
			text += " and " + mandatory
		}
		entry.Body = testScrubEncode(t, &protocol.CoordinationBody{Text: text})
		world.log.ordered = append(world.log.ordered, entry)
	}
	restart := func(seed uint64) *scrubRuleReview {
		list = newTestRedactionList(t, store, seed)
		list.settings.HistoryPageCount = 1
		running.records.redactions = list
		return &scrubRuleReview{owner: running, record: record}
	}
	assert := func(pending bool, entries int) *RedactionListView {
		t.Helper()
		view, err := list.List()
		if err != nil || view.RescanPending != pending || len(view.Entries) != entries {
			t.Fatalf("review did not preserve its progress, wanted pending %t and %d entries: %v", pending, entries, err)
		}
		return view
	}
	review := restart(84)
	assert(true, 1)
	world.log.complete = false
	review.step(t.Context())
	assert(true, 1)
	world.log.complete = true
	auth.consent = false
	review.step(t.Context())
	assert(true, 1)
	auth.consent = true
	review.step(t.Context())
	assert(true, 2)
	review.step(t.Context())
	assert(true, 3)
	world.log.searchRevision++
	review.step(t.Context())
	assert(true, 3)
	review = restart(85)
	for range 3 {
		review.step(t.Context())
	}
	view = assert(false, 3)
	open, automatic, remembered := 0, 0, 0
	for _, entry := range view.Entries {
		switch entry.State {
		case RedactionStateAsked:
			open++
			if entry.FirstSeenRunId == nil || len(entry.SeenAgainRunIds) != 2 {
				t.Fatal("duplicate or absent run")
			}
		case RedactionStateRedact:
			if entry.Class != ScrubClassAlways {
				t.Fatal("non-mandatory decision changed")
			}
			automatic++
		case RedactionStateKept:
			if entry.Id != kept {
				t.Fatal("changed earlier decision")
			}
			remembered++
		}
	}
	if open != 1 || automatic != 1 || remembered != 1 || len(view.Asks) != 2 {
		t.Fatal("wrong decisions or questions")
	}
	data, err := store.ReadList()
	if err != nil || bytes.Contains(data, []byte(fresh)) || bytes.Contains(data, []byte(mandatory)) {
		t.Fatal("raw value in sealed list")
	}
	review = restart(86)
	if !assert(false, 3).HistoryRewritePending {
		t.Fatal("a fresh review implied that other holders had confirmed")
	}
	review.step(t.Context())
	if review.vault.from != 0 {
		t.Fatal("repeated a completed scan")
	}
}

// A sync under way as the pass runs stops it, and what it then reads is
// nothing new. The end of that sync must wake the pass again, once.
func TestScrubRuleReviewOverlapsSync(t *testing.T) {
	world, auth := testScrubSearchWorld(t, &testRedactionListStore{})
	auth.pin = &bridge.AuthPin{Version: 1, Chain: bytes.Repeat([]byte{1}, 32)}
	running, record := world.source.host.running, world.source.record
	running.records.record = record
	record.writer.wake = make(chan struct{}, 1)
	woken := func() bool {
		select {
		case <-record.writer.wake:
			return true
		default:
			return false
		}
	}
	list := running.historyList()
	if _, err := list.List(); err != nil {
		t.Fatal(err)
	}
	list.stateLock.Lock()
	list.file.RulesVersion = ScrubRulesVersion - 1
	list.stateLock.Unlock()
	synced := record.wakeHistory()
	review := &scrubRuleReview{owner: running, record: record}
	world.log.complete = true
	synced(t.Context(), world.repo)
	if !woken() {
		t.Fatal("the first sync did not wake the pass")
	}
	synced(t.Context(), world.repo)
	if woken() {
		t.Fatal("a sync that read nothing new woke a pass nothing had stopped")
	}
	world.log.complete = false
	review.step(t.Context())
	if view, err := list.List(); err != nil || !view.RescanPending {
		t.Fatalf("the pass ended over a sync under way: %v", err)
	}
	world.log.complete = true
	synced(t.Context(), world.repo)
	if !woken() {
		t.Fatal("the sync that stopped the pass ended and did not wake it")
	}
	review.step(t.Context())
	if view, err := list.List(); err != nil || view.RescanPending {
		t.Fatalf("the pass did not end once the sync had: %v", err)
	}
	woken()
	synced(t.Context(), world.repo)
	if woken() {
		t.Fatal("a sync that read nothing new woke the finished pass")
	}
}

// A prepared notice names only the authenticated entry, the descriptor
// field and an eligible recipient. Another member's list is untouched.
func TestScrubTeamFlags(t *testing.T) {
	world, _ := testScrubSearchWorld(t, &testRedactionListStore{})
	list := world.source.host.running.historyList()
	other := newTestRedactionList(t, nil, 90)
	owner, admin, member, author, auditor := NewId(), NewId(), NewId(), NewId(), NewId()
	state := &ConfigState{members: map[Id]*bridge.MemberRow{
		owner: {Role: bridge.MemberRole_MEMBER_ROLE_OWNER}, admin: {Role: bridge.MemberRole_MEMBER_ROLE_ADMIN},
		member: {Role: bridge.MemberRole_MEMBER_ROLE_MEMBER}, author: {Role: bridge.MemberRole_MEMBER_ROLE_MEMBER},
		auditor: {Role: bridge.MemberRole_MEMBER_ROLE_AUDITOR},
	}}
	if _, err := list.Redact([]byte("orchard")); err != nil {
		t.Fatal(err)
	}
	entry := world.log.ordered[0]
	for _, writer := range []Id{member, author} {
		flags, err := list.prepareTeamFlags(world.repo, member, writer, state, entry)
		want := 2
		if writer != member {
			want++
		}
		if err != nil || len(flags) != want {
			t.Fatalf("prepared %d notices: %v", len(flags), err)
		}
		field := string((&protocol.CoordinationBody{}).ProtoReflect().Descriptor().Fields().ByName("text").FullName())
		for _, recipient := range []Id{owner, admin, author, member, auditor} {
			allowed := recipient == owner || recipient == admin || recipient == author && writer == author
			if flags[scrubTeamFlag{entry: entry.EntryId, field: field, recipient: recipient}] != allowed {
				t.Fatal("wrong field or recipient")
			}
		}
	}
	view, err := other.List()
	if err != nil || len(view.Entries) != 0 || len(view.Asks) != 0 {
		t.Fatal("crossed a member boundary")
	}
	if flags, err := list.prepareTeamFlags(world.repo, member, NewId(), state, entry); err == nil || flags != nil {
		t.Fatal("guessed an author")
	}
	if !bytes.Contains(entry.Body, []byte("orchard")) {
		t.Fatal("altered a Team original")
	}
}
