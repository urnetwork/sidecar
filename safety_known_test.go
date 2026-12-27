//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Known destinations (safety_known.go; SAFE-M13-07): registrable domains by the Public Suffix List, a subdomain known
// through its registrable domain, a public suffix never a destination, punycode and IP literals; the 90-day window on
// a fake clock; a person's approval, an untainted run's action and the person's own words each making a site known;
// an automatic approval and a tainted run's action not; a vault not read whole leaving every destination unknown.

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A record reader holding one vault's entries in their read order, read whole unless a test says not.
type testSafetyVaultReader struct {
	logId   Id
	entries []*RecordReadEntry
	partial bool
}

func (self *testSafetyVaultReader) Streams(logId Id) ([]*RecordReadStream, bool) {
	return nil, logId == self.logId && !self.partial
}

func (self *testSafetyVaultReader) EntriesOfKinds(logId Id, from int, kinds ...RecordKind) ([]*RecordReadEntry, int) {
	if logId != self.logId {
		return nil, 0
	}
	entries := []*RecordReadEntry{}
	for _, entry := range self.entries[min(from, len(self.entries)):] {
		for _, kind := range kinds {
			if entry.Kind() == kind {
				entries = append(entries, entry)
			}
		}
	}
	return entries, len(self.entries)
}

// One entry of kind at millis, its header tainted where tainted is set, holding body as stored.
func (self *testSafetyVaultReader) add(kind RecordKind, millis int64, tainted bool, body []byte) {
	self.entries = append(self.entries, &RecordReadEntry{
		LogId:   self.logId,
		EntryId: NewId(),
		Header:  &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind), TimeMillis: millis, Tainted: tainted}},
		Body:    body,
		Flagged: tainted,
	})
}

// A kind-23 action on host, built as FETCH's builder would, and its request as the ledger stores it.
func testSafetyFetchRequest(t *testing.T, host string) (Id, []byte, *StoredApprovalRequest) {
	t.Helper()
	action, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind:         uint32(SidecarActionFetchUnlistedUrl),
		Host:         host,
		Url:          "https://" + host + "/page",
		TaintReasons: []string{string(RunTaintUntrustedData)},
		Auto:         &protocol.AutoFields{Basis: safetyAutoBasisTaint},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvalId := NewId()
	payloadSha256 := action.PayloadSha256()
	actionId := action.ActionId(approvalId)
	request := &protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: action.Bytes, PayloadSha256: payloadSha256[:],
		Risk: uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL), RequesterSidecarId: NewId().Bytes(), Tainted: true,
		NotAfterMillis: 1, Version: 1,
	}
	stored, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStoredApprovalRequest(stored)
	if err != nil {
		t.Fatal(err)
	}
	return approvalId, stored, parsed
}

// A decision on request, approving on channel, as stored: channel 4 at version 3 with its verdict.
func testSafetyDecision(t *testing.T, request *StoredApprovalRequest, channel protocol.ApprovalChannel, verdict protocol.ApprovalVerdict) []byte {
	t.Helper()
	requestSha256 := sha256.Sum256(request.Bytes)
	payloadSha256 := request.Action.PayloadSha256()
	decision := &protocol.ApprovalDecision{
		ApprovalId: request.Request.GetApprovalId(), RequestSha256: requestSha256[:], PayloadSha256: payloadSha256[:],
		Decision: uint32(verdict), Uses: 1, NotAfterMillis: 1, ApproverMemberId: NewId().Bytes(), Channel: uint32(channel),
		RequesterSidecarId: request.Request.GetRequesterSidecarId(), AuthPin: &bridge.AuthPin{}, Version: 1,
	}
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS || channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO {
		evidence := sha256.Sum256([]byte("evidence"))
		decision.EvidenceSha256 = evidence[:]
	}
	if channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO {
		digest := sha256.Sum256([]byte("model"))
		decision.Version = 3
		decision.Auto = true
		decision.AutoVerdict = &protocol.AutoVerdict{
			Verdict: 1, Reason: 1, Score: 100, Threshold: 2000, Model: SafetyModelPromptGuard86M, ModelSha256: digest[:],
			InputsSha256: digest[:], Windows: 1, RunCount: 1, DayCount: 1,
		}
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(decision)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.Marshal(&bridge.Signed{Body: body, Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseStoredApprovalDecision(signed); err != nil {
		t.Fatal(err)
	}
	return signed
}

// The index over reader, the member's vault.
func newTestSafetyKnown(t *testing.T, reader *testSafetyVaultReader, memberId Id, clock Clock) *SafetyKnownDestinations {
	t.Helper()
	known, err := NewSafetyKnownDestinations(&SafetyKnownDestinationsArgs{
		Vault: func() (*SafetyVault, error) {
			return &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: memberId}, nil
		},
		Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return known
}

// The destination of host, which must be one.
func testSafetyHost(t *testing.T, host string) *SafetyDestination {
	t.Helper()
	destination, err := SafetyFetchDestination(host)
	if err != nil {
		t.Fatal(err)
	}
	return destination
}

// Registrable domains: a subdomain through its registrable domain, a public suffix none, punycode, case and a trailing
// dot, and IP literals as themselves. Test data keeps to reserved names, so the list's multi-label suffixes are the
// bench's to cover with the real list (External).
func TestSafetyFetchDestinationRegistrableDomains(t *testing.T) {
	cases := map[string]string{
		"docs.example":              "docs.example",
		"a.b.docs.example":          "docs.example",
		"Shop.Docs.EXAMPLE.":        "docs.example",
		"xn--bcher-kva.example":     "xn--bcher-kva.example",
		"api.xn--bcher-kva.example": "xn--bcher-kva.example",
		"192.0.2.10":                "192.0.2.10",
		"[2001:db8::1]":             "2001:db8::1",
	}
	for host, want := range cases {
		destination, err := SafetyFetchDestination(host)
		if err != nil || destination.Key != want || destination.Kind != SidecarActionFetchUnlistedUrl {
			t.Errorf("%s: %+v, %v, want %s", host, destination, err, want)
		}
	}
	// a public suffix, which no one registers: the list's own, and an unlisted top-level name, by its default rule
	for _, host := range []string{"", "example", "test.", "invalid"} {
		if _, err := SafetyFetchDestination(host); !errors.Is(err, ErrSafetyNoDestination) {
			t.Errorf("%q is a destination: %v", host, err)
		}
	}
	// an action's destination by its kind
	enclaveId, link := NewId(), NewId()
	send := &protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend), Enclave: &protocol.EnclaveFields{EnclaveId: enclaveId.Bytes()}}
	if destination, err := SafetyDestinationOf(send); err != nil || *destination != *SafetyEnclaveDestination(enclaveId) {
		t.Errorf("a send's destination %+v, %v", destination, err)
	}
	write := &protocol.CanonicalAction{Kind: uint32(SidecarActionCalendarWrite), CalendarLink: link.Bytes()}
	if destination, err := SafetyDestinationOf(write); err != nil || *destination != *SafetyCalendarDestination(link) {
		t.Errorf("a write's destination %+v, %v", destination, err)
	}
	if _, err := SafetyDestinationOf(&protocol.CanonicalAction{Kind: uint32(SidecarActionTaintedSend)}); !errors.Is(err, ErrSafetyNoDestination) {
		t.Errorf("a send into no enclave: %v", err)
	}
	if destination, err := SafetyDestinationOf(&protocol.CanonicalAction{Kind: uint32(SidecarActionServiceWrite)}); destination != nil || err != nil {
		t.Errorf("a service write's destination %+v, %v", destination, err)
	}
}

// A person's approval makes its site known, through a subdomain, for KnownDestinationDays from the decision; an
// automatic approval, a denial and an approval past the window do not.
func TestSafetyKnownFromAPersonsApproval(t *testing.T) {
	clock := newRecordTestClock()
	memberId := NewId()
	reader := &testSafetyVaultReader{logId: NewId()}
	now := clock.Now().UnixMilli()
	for _, each := range []struct {
		host    string
		channel protocol.ApprovalChannel
		verdict protocol.ApprovalVerdict
		ago     time.Duration
	}{
		{host: "www.docs.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE},
		{host: "pkg.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE},
		{host: "paste.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE},
		{host: "denied.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY},
		{host: "old.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE,
			ago: 91 * 24 * time.Hour},
	} {
		_, stored, request := testSafetyFetchRequest(t, each.host)
		millis := now - each.ago.Milliseconds()
		reader.add(RecordKindApproval, millis, true, stored)
		reader.add(RecordKindApprovalDecision, millis, false, testSafetyDecision(t, request, each.channel, each.verdict))
	}
	known := newTestSafetyKnown(t, reader, memberId, clock)
	cases := map[string]bool{
		"docs.example": true, "api.docs.example": true, "pkg.example": true,
		"paste.example": false, "denied.example": false, "old.example": false, "other.example": false,
	}
	for host, want := range cases {
		if got, err := known.Known(memberId, testSafetyHost(t, host), nil); err != nil || got != want {
			t.Errorf("%s: known %v, %v, want %v", host, got, err, want)
		}
	}
	// 90 days on, the device's approval has lapsed
	clock.advance(90 * 24 * time.Hour)
	if got, err := known.Known(memberId, testSafetyHost(t, "docs.example"), nil); err != nil || got {
		t.Errorf("past the window: %v, %v", got, err)
	}
}

// The phone that approved reads before the laptop that asked, as its id may sort first, in one read or in two: the
// person's approval makes the site known all the same, for the window from the approval, and an automatic approval or a
// denial read first makes nothing known.
func TestSafetyKnownFromAnApprovalReadBeforeItsRequest(t *testing.T) {
	clock := newRecordTestClock()
	memberId := NewId()
	reader := &testSafetyVaultReader{logId: NewId()}
	millis := clock.Now().UnixMilli()
	requests := [][]byte{}
	for _, each := range []struct {
		host    string
		channel protocol.ApprovalChannel
		verdict protocol.ApprovalVerdict
	}{
		{host: "docs.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE},
		{host: "paste.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_AUTO, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE},
		{host: "denied.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY},
		{host: "later.example", channel: protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict: protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE},
	} {
		_, stored, request := testSafetyFetchRequest(t, each.host)
		requests = append(requests, stored)
		reader.add(RecordKindApprovalDecision, millis, false, testSafetyDecision(t, request, each.channel, each.verdict))
	}
	for _, stored := range requests[:3] {
		reader.add(RecordKindApproval, millis, true, stored)
	}
	known := newTestSafetyKnown(t, reader, memberId, clock)
	expect := func(when string, hosts map[string]bool) {
		t.Helper()
		for host, want := range hosts {
			if got, err := known.Known(memberId, testSafetyHost(t, host), nil); err != nil || got != want {
				t.Errorf("%s, %s: known %v, %v, want %v", when, host, got, err, want)
			}
		}
	}
	expect("the first read", map[string]bool{"docs.example": true, "paste.example": false, "denied.example": false, "later.example": false})
	reader.add(RecordKindApproval, millis, true, requests[3])
	expect("the next read", map[string]bool{"docs.example": true, "paste.example": false, "denied.example": false, "later.example": true})
	clock.advance(90 * 24 * time.Hour)
	expect("past the window", map[string]bool{"docs.example": false, "later.example": false})
}

// An untainted run's action, through its kind's registered reader, makes its destination known; a tainted run's does
// not; and entries that land later are read on at the next ask.
func TestSafetyKnownFromAnUntaintedRunsAction(t *testing.T) {
	const testKind = RecordKind(1040)
	saved := safetyDestinationReaders
	safetyDestinationReaders = map[RecordKind]safetyDestinationReader{}
	t.Cleanup(func() { safetyDestinationReaders = saved })
	registerSafetyDestinationReader(testKind, func(entry *RecordReadEntry) []*SafetyDestination {
		destination, err := SafetyFetchDestination(string(entry.Body))
		if err != nil {
			return nil
		}
		return []*SafetyDestination{destination}
	})
	clock := newRecordTestClock()
	memberId := NewId()
	reader := &testSafetyVaultReader{logId: NewId()}
	reader.add(testKind, clock.Now().UnixMilli(), false, []byte("docs.example"))
	reader.add(testKind, clock.Now().UnixMilli(), true, []byte("tainted.example"))
	known := newTestSafetyKnown(t, reader, memberId, clock)
	if got, err := known.Known(memberId, testSafetyHost(t, "docs.example"), nil); err != nil || !got {
		t.Errorf("an untainted run's fetch: %v, %v", got, err)
	}
	if got, err := known.Known(memberId, testSafetyHost(t, "tainted.example"), nil); err != nil || got {
		t.Errorf("a tainted run's fetch: %v, %v", got, err)
	}
	reader.add(testKind, clock.Now().UnixMilli(), false, []byte("later.example"))
	if got, err := known.Known(memberId, testSafetyHost(t, "later.example"), nil); err != nil || !got {
		t.Errorf("an entry read on: %v, %v", got, err)
	}
}

// The person's own words in the run naming a host make its registrable domain known; words naming another do not.
func TestSafetyKnownFromThePersonsWords(t *testing.T) {
	clock := newRecordTestClock()
	memberId := NewId()
	known := newTestSafetyKnown(t, &testSafetyVaultReader{logId: NewId()}, memberId, clock)
	words := []string{"read https://api.docs.example/v2/guide and the notes on wiki.example."}
	for host, want := range map[string]bool{"docs.example": true, "wiki.example": true, "elsewhere.example": false} {
		if got, err := known.Known(memberId, testSafetyHost(t, host), words); err != nil || got != want {
			t.Errorf("%s: %v, %v, want %v", host, got, err, want)
		}
	}
}

// A vault not read whole, one that does not read, and another member's leave every destination unknown, with why.
func TestSafetyKnownUnreadableRecordUnknown(t *testing.T) {
	clock := newRecordTestClock()
	memberId := NewId()
	reader := &testSafetyVaultReader{logId: NewId(), partial: true}
	_, stored, request := testSafetyFetchRequest(t, "docs.example")
	reader.add(RecordKindApproval, clock.Now().UnixMilli(), true, stored)
	reader.add(RecordKindApprovalDecision, clock.Now().UnixMilli(), false,
		testSafetyDecision(t, request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	known := newTestSafetyKnown(t, reader, memberId, clock)
	destination := testSafetyHost(t, "docs.example")
	if got, err := known.Known(memberId, destination, nil); err == nil || got {
		t.Errorf("a vault not read whole: %v, %v", got, err)
	}
	reader.partial = false
	if got, err := known.Known(NewId(), destination, nil); err == nil || got {
		t.Errorf("another member's: %v, %v", got, err)
	}
	if got, err := known.Known(memberId, destination, nil); err != nil || !got {
		t.Errorf("read whole: %v, %v", got, err)
	}
	broken, err := NewSafetyKnownDestinations(&SafetyKnownDestinationsArgs{
		Vault: func() (*SafetyVault, error) { return nil, ErrSidecarStoreLocked },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := broken.Known(memberId, destination, nil); err == nil || got {
		t.Errorf("no vault: %v, %v", got, err)
	}
}
