//go:build !js && !ios_extension && !sidecar_http

// How versions that were not judged part from the line, and what an unchecked entry of a schedule's own approval does
// (record_unchecked.go). The lists over a real config log are in record_unchecked_lists_test.go.

package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func TestRecordVersionLinesPartWhatNothingJudgedGoesBackTo(t *testing.T) {
	link := func(id byte, replaces byte, unchecked bool) recordVersionLink {
		return recordVersionLink{entryId: Id{id}, replaces: Id{replaces}, unchecked: unchecked}
	}
	check := func(label string, versions []recordVersionLink, looseIndexes ...int) {
		t.Helper()
		line, loose := recordVersionLines(versions, func(version recordVersionLink) recordVersionLink { return version })
		wantLine, wantLoose := []recordVersionLink{}, []recordVersionLink{}
		for index, version := range versions {
			if slices.Contains(looseIndexes, index) {
				wantLoose = append(wantLoose, version)
			} else {
				wantLine = append(wantLine, version)
			}
		}
		if !slices.Equal(line, wantLine) || !slices.Equal(loose, wantLoose) {
			t.Errorf("%s: line %v, loose %v", label, line, loose)
		}
	}
	check("all judged", []recordVersionLink{link(1, 0, false), link(2, 1, false)})
	check("one at the end", []recordVersionLink{link(1, 0, false), link(2, 1, true), link(3, 2, true)}, 1, 2)
	check("two below a judged one", []recordVersionLink{link(3, 2, false), link(1, 0, true), link(2, 1, true), link(4, 2, true)}, 3)
	check("only unchecked ones", []recordVersionLink{link(1, 0, true), link(2, 1, true)}, 0, 1)
	check("under a judged one's id", []recordVersionLink{link(1, 0, false), link(2, 1, false), link(1, 0, true)}, 2)
	check("two under one id", []recordVersionLink{link(2, 1, false), link(1, 0, true), link(1, 0, true)}, 2)
	check("a loop", []recordVersionLink{link(3, 1, false), link(1, 2, true), link(2, 1, true)})
}

// An approval whose request, approval or refusal is not judged is one no schedule runs on. A judged request and
// approval beside such ones stand, and a cancel or a denial that is not judged still counts.
func TestProgramScheduleOfAnUncheckedApprovalIsOff(t *testing.T) {
	phoneId, scheduleId, programId := NewId(), NewId(), NewId()
	approvalId, stored, request := testSafetyFetchRequest(t, "docs.example")
	decision := func(verdict protocol.ApprovalVerdict) []byte {
		return testSafetyDecision(t, request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict)
	}
	approve := decision(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	cancel := testRecordStored(t, &bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL), Body: testRecordStored(t, &protocol.ApprovalCancel{ApprovalId: approvalId.Bytes()}),
	})
	entry := func(kind RecordKind, body []byte, right RecordEntryRight) *RecordReadEntry {
		return &RecordReadEntry{EntryId: NewId(), State: RecordEntryLive, Body: body, Right: right,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(kind), WriterSidecarId: phoneId.Bytes()}}}
	}
	state := func(entries ...*RecordReadEntry) (uint32, Id) {
		t.Helper()
		log := &recordReadLog{}
		for _, entry := range entries {
			log.addWithLock(entry)
		}
		catalog := &programScheduleCatalog{complete: true, uncheckedApprovals: programUncheckedApprovals(log), versions: []*programScheduleVersion{{
			entryId: NewId(), writtenMillis: 1, actionId: make([]byte, sha256.Size), body: &protocol.ProgramScheduleBody{
				ScheduleId: scheduleId.Bytes(), ProgramId: programId.Bytes(), State: programScheduleStateActive, ApprovalId: approvalId.Bytes(),
			},
		}}}
		heads, err := catalog.heads()
		if err != nil || len(heads) != 1 {
			t.Fatalf("%d heads, %v", len(heads), err)
		}
		return heads[scheduleId].body.GetState(), heads[scheduleId].uncheckedWriter
	}
	judged, unchecked := RecordEntryRightJudged, RecordEntryRightUnchecked
	ask, answer := entry(RecordKindApproval, stored, judged), entry(RecordKindApprovalDecision, approve, judged)
	if got, writer := state(ask, answer, entry(RecordKindApproval, stored, unchecked), entry(RecordKindApprovalDecision, approve, unchecked)); got != programScheduleStateActive || writer != (Id{}) {
		t.Errorf("a judged approval: state %d by %s", got, writer)
	}
	for label, entries := range map[string][]*RecordReadEntry{
		"an unchecked approval": {ask, entry(RecordKindApprovalDecision, approve, unchecked)},
		"an unchecked request":  {entry(RecordKindApproval, stored, unchecked), answer},
		"an unchecked denial":   {ask, answer, entry(RecordKindApprovalDecision, decision(protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY), RecordEntryRightVouched)},
		"an unchecked cancel":   {ask, answer, entry(RecordKindApprovalCancel, cancel, unchecked)},
	} {
		if got, writer := state(entries...); got != programScheduleStateOff || writer != phoneId {
			t.Errorf("%s: state %d by %s", label, got, writer)
		}
	}
}

// A continuation over nodes of several writers: a judged start over judged and vouched nodes goes on, and every other
// is refused, naming the node and the newest one before it that a fork can start at.
func TestSessionContinueJudgesItsPath(t *testing.T) {
	judged, vouched, unchecked := RecordEntryRightJudged, RecordEntryRightVouched, RecordEntryRightUnchecked
	runId, writerId := NewId(), NewId()
	for _, c := range []struct {
		name   string
		rights []RecordEntryRight
		// what the last node reads its item from, where that is another node
		item    RecordEntryRight
		refused int
		last    int
	}{
		{name: "all judged", rights: []RecordEntryRight{judged, judged}, refused: -1},
		{name: "a judged start over vouched ones", rights: []RecordEntryRight{vouched, vouched, judged}, refused: -1},
		{name: "a vouched start", rights: []RecordEntryRight{judged, vouched, vouched}, refused: 2, last: 0},
		{name: "a vouched start over vouched ones", rights: []RecordEntryRight{vouched, vouched}, refused: 1, last: -1},
		{name: "an unchecked start", rights: []RecordEntryRight{judged, judged, unchecked}, refused: 2, last: 1},
		{name: "a judged start over an unchecked one", rights: []RecordEntryRight{judged, vouched, unchecked, judged}, refused: 2, last: 0},
		{name: "an unchecked root", rights: []RecordEntryRight{unchecked, judged, judged}, refused: 0, last: -1},
		{name: "an item read from an unchecked node", rights: []RecordEntryRight{judged, judged}, item: unchecked, refused: 1, last: 0},
		{name: "an item read from a vouched node", rights: []RecordEntryRight{judged, judged}, item: vouched, refused: 1, last: 0},
	} {
		path := []*sessionContinueNode{}
		for _, right := range c.rights {
			read := &SessionReadNode{Right: right, WriterSidecarId: writerId, TimeMillis: int64(1 + len(path)), Body: &protocol.SessionEntryBody{NodeId: NewId().Bytes()}}
			path = append(path, &sessionContinueNode{runId: runId, read: read, itemNode: read})
		}
		if c.item != judged {
			path[len(path)-1].itemNode = &SessionReadNode{Right: c.item}
		}
		err := sessionContinueJudged(path)
		if c.refused < 0 {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		refusedId, _ := path[c.refused].read.NodeId()
		want := "no node before it was"
		if 0 <= c.last {
			lastId, _ := path[c.last].read.NodeId()
			want = "node " + lastId.String() + " of run " + runId.String()
		}
		if !errors.Is(err, ErrSessionRunUnchecked) || !strings.Contains(err.Error(), "node "+refusedId.String()+" is from "+writerId.String()) ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", c.name, err)
		}
		// the same as data, here and over the daemon's answer, for an app's own words and its offer
		wantUnchecked := &SessionUncheckedError{
			RunId: runId, NodeId: refusedId, WriterSidecarId: writerId, TimeMillis: int64(1 + c.refused),
			Vouched: c.rights[c.refused] != unchecked && c.item != unchecked,
		}
		if 0 <= c.last {
			lastId, _ := path[c.last].read.NodeId()
			wantUnchecked.Last = &SessionCheckedNode{RunId: runId, NodeId: lastId, TimeMillis: int64(1 + c.last)}
		}
		sent, marshalErr := json.Marshal(daemonRpcReasonOf(fmt.Errorf("synthetic: %w", err)))
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		data := &DaemonRpcErrorData{}
		if json.Unmarshal(sent, data) != nil || data.Reason != DaemonReasonSessionNotChecked {
			t.Fatalf("%s: the daemon answers %s", c.name, sent)
		}
		for where, held := range map[string]error{"here": err, "over the daemon": &DaemonRpcError{Code: DaemonRpcFailed, Message: err.Error(), Data: data}} {
			got := (*SessionUncheckedError)(nil)
			if !errors.As(held, &got) || !reflect.DeepEqual(got, wantUnchecked) || !errors.Is(held, ErrSessionContinueRefused) || !errors.Is(held, ErrSessionRunUnchecked) {
				t.Errorf("%s, %s: %+v, want %+v", c.name, where, got, wantUnchecked)
			}
		}
	}
}
