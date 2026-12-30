//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// What a launch that ends before running leaves, and who closes it: a lost answer is asked for again or read from the
// broker's row, an enclave that runs unsaved is finished, a guest whose room ended is revoked, and an enclave that never
// ran can be started again or removed.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A provisioner on a sponsor's device in a signed test network, its enclave's settings in a test vault and its broker
// one scripted view.
type testEnclaveCutOff struct {
	*EnclaveProvisioner
	net       *testEnclaveNet
	enclaveId Id
	// The broker's view, or what it answers instead, and the views read.
	view    *protocol.EnclaveView
	away    error
	refused int
	reads   int
	revoked []Id
	records []*protocol.EnclaveEntryBody
	// What the record's append answers, and what its reader does: nothing, until recording gives it entries.
	appendErr error
	entries   []*RecordReadEntry
	entryErr  error
	looks     int
}

// The device's authority with the log as it is at each read.
type testEnclaveLogAuthority struct {
	*testActAuthority
	log *ConfigLog
}

// The log's state now.
func (self *testEnclaveLogAuthority) configVerifiedState() *ConfigState { return self.log.State() }

// One incarnation saved at step, and admitted by its sponsor.
func newTestEnclaveCutOff(t *testing.T, step int) *testEnclaveCutOff {
	t.Helper()
	net := newTestEnclaveNet(t)
	guest := net.incarnation("cut off incarnation")
	owner := newTestEnclaveStoreWorld()
	owner.vault.writer = owner.phone
	file, _, _ := testEnclaveSettingsFile(t, step)
	file.Provider, file.Label = EnclaveProviderCathedral, ""
	last := file.Incarnations[0]
	last.SidecarId, last.Attestation, last.EffectKey = &guest.sidecarId, nil, enclaveWireKey(bytes.Repeat([]byte{7}, 32))
	hash := EnclaveBootstrapSha256(last.Bootstrap)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, file.EnclaveId))
	device := newTestEnclaveDaemonSidecar(net.testConfigNet, net.sponsorDevice)
	t.Cleanup(device.InstallAuthority(&testEnclaveLogAuthority{testActAuthority: newTestActAuthority(), log: net.log}))
	test := &testEnclaveCutOff{net: net, enclaveId: file.EnclaveId, view: &protocol.EnclaveView{
		EnclaveId: file.EnclaveId.Bytes(), Incarnation: last.Incarnation, State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING,
		Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, Provider: file.Provider, Shape: file.Shape, BootstrapSha256: hash[:],
	}}
	store := owner.storeOf(t, owner.phone)
	test.EnclaveProvisioner = &EnclaveProvisioner{
		device: device, store: store,
		client: newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(*http.Request) (*http.Response, error) {
			test.reads++
			if test.away != nil {
				return nil, test.away
			}
			if test.refused != 0 {
				return testEnclaveClientReply(test.refused, computeServiceJsonContentType, []byte(`{"code":"not_found"}`)), nil
			}
			body, err := proto.MarshalOptions{Deterministic: true}.Marshal(test.view)
			return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), err
		}),
		recorder: &EnclaveRecorder{Store: store, Append: func(draft *RecordDraft) ([]*RecordEntryRef, error) {
			if test.appendErr != nil {
				return nil, test.appendErr
			}
			test.records = append(test.records, draft.Body.(*protocol.EnclaveEntryBody))
			return nil, nil
		}},
		revoke: func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			if target.EnclaveId != test.enclaveId || !bytes.Equal(key, bytes.Repeat([]byte{7}, 32)) {
				t.Errorf("revoked %+v under %x", target, key)
			}
			test.revoked = append(test.revoked, target.SidecarId)
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				net.revocation(testConfigDevice{sidecarId: target.SidecarId}, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			return nil
		},
	}
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(t.Context(), read, file); err != nil {
		t.Fatal(err)
	}
	return test
}

// The step the newest incarnation's record stands at.
func (self *testEnclaveCutOff) step(t *testing.T) int {
	t.Helper()
	read, err := self.store.Read(t.Context(), self.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	return read.File.Incarnations[len(read.File.Incarnations)-1].Step
}

// §11.7 step 9: a device cut off after the broker took its report leaves an enclave that runs and is charged. The next
// one of the sponsor's saves that it runs and records it once, from the broker's row for that same incarnation alone.
func TestEnclaveCutOffAfterItsReportIsFinished(t *testing.T) {
	for name, change := range map[string]func(test *testEnclaveCutOff){
		"still joining":        func(test *testEnclaveCutOff) { test.view.State = protocol.EnclaveState_ENCLAVE_STATE_JOINING },
		"failed":               func(test *testEnclaveCutOff) { test.view.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED },
		"another incarnation":  func(test *testEnclaveCutOff) { test.view.Incarnation++ },
		"another bootstrap":    func(test *testEnclaveCutOff) { test.view.BootstrapSha256 = bytes.Repeat([]byte{1}, 32) },
		"a broker that's away": func(test *testEnclaveCutOff) { test.away = errors.New("the synthetic broker is away") },
	} {
		test := newTestEnclaveCutOff(t, EnclaveStepJoined)
		change(test)
		if err := test.finish(t.Context(), test.enclaveId); (err != nil) != (test.away != nil) || test.step(t) != EnclaveStepJoined || len(test.records) != 0 {
			t.Errorf("%s: at step %d with records %v: %v", name, test.step(t), test.records, err)
		}
	}
	// one that this device never saw ready is not finished on the broker's word
	early := newTestEnclaveCutOff(t, EnclaveStepAdmitted)
	if err := early.finish(t.Context(), early.enclaveId); err != nil || early.step(t) != EnclaveStepAdmitted || early.reads != 0 {
		t.Errorf("an incarnation nobody saw ready: step %d after %d reads, %v", early.step(t), early.reads, err)
	}
	test := newTestEnclaveCutOff(t, EnclaveStepJoined)
	for range 2 {
		if err := test.finish(t.Context(), test.enclaveId); err != nil || test.step(t) != EnclaveStepRunning {
			t.Fatalf("at step %d: %v", test.step(t), err)
		}
	}
	if len(test.records) != 1 || test.records[0].GetEvent() != enclaveRecordRunning || test.records[0].GetIncarnation() != 1 {
		t.Errorf("recorded %v", test.records)
	}
}

// What the record's reader answers of a running entry by writer, made now.
func (self *testEnclaveCutOff) runningEntry(t *testing.T, writer Id) *RecordReadEntry {
	t.Helper()
	read, err := self.store.Read(t.Context(), self.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	target, bootstrap, err := enclaveKeeperTarget(read.File, self.store.settings)
	if err != nil {
		t.Fatal(err)
	}
	body, err := proto.Marshal(&protocol.EnclaveEntryBody{
		EnclaveId: target.EnclaveId.Bytes(), Incarnation: target.Incarnation, SidecarId: target.SidecarId.Bytes(),
		Role: uint32(bootstrap.GetRole()), Provider: read.File.Provider, Event: enclaveRecordRunning,
	})
	if err != nil {
		t.Fatal(err)
	}
	header := &protocol.RecordHeader{WriterSidecarId: writer.Bytes(), Kind: uint32(RecordKindEnclave), TimeMillis: self.device.clock.Now().UnixMilli()}
	return &RecordReadEntry{EntryId: NewId(), Header: &StoredRecordHeader{Header: header}, Body: body, State: RecordEntryLive}
}

// The daemon's pass over the enclave, by this device's provisioner or, where again, by one that just started.
func (self *testEnclaveCutOff) pass(t *testing.T, again bool) error {
	t.Helper()
	if again {
		self.runningRecords = nil
	}
	return self.finish(context.WithValue(t.Context(), enclaveHousekeepKey{}, &enclaveHousekeepProof{live: func() bool { return true }}), self.enclaveId)
}

// §11.12: a device that ended, or whose append failed, between saving that an enclave runs and recording it left no
// entry that it started. A later pass makes that entry once: not before the wait, in which the device's own may still
// come, nor where one stands, by a device that left since too, one doesn't read or the room ended.
func TestEnclaveRunningRecordAnAppendLostIsMadeOnce(t *testing.T) {
	lost := errors.New("the synthetic append failed")
	left := func(t *testing.T) (*testEnclaveCutOff, *identityTestClock) {
		t.Helper()
		test := newTestEnclaveCutOff(t, EnclaveStepJoined)
		clock := test.device.clock.(*identityTestClock)
		test.stops = &EnclaveStopReader{Entries: func(ctx context.Context) ([]*RecordReadEntry, func(writer Id) bool, error) {
			test.looks++
			return test.entries, func(writer Id) bool { return writer == test.net.sponsorDevice.sidecarId }, test.entryErr
		}}
		test.appendErr = lost
		if err := test.pass(t, false); !errors.Is(err, lost) || test.step(t) != EnclaveStepRunning {
			t.Fatalf("the pass whose append fails: %v at step %d", err, test.step(t))
		}
		test.appendErr = nil
		return test, clock
	}
	wait := DefaultEnclaveSettings().RunningRecordWait

	test, clock := left(t)
	if err := test.pass(t, true); err != nil || test.looks != 0 || len(test.records) != 0 {
		t.Fatalf("within the wait: %v, %d looks, recorded %v", err, test.looks, test.records)
	}
	clock.advance(wait)
	for range 2 {
		if err := test.pass(t, false); err != nil {
			t.Fatal(err)
		}
	}
	if len(test.records) != 1 || test.records[0].GetEvent() != enclaveRecordRunning || test.records[0].GetIncarnation() != 1 || test.looks != 1 {
		t.Fatalf("recorded %v after %d looks, want one running entry after one", test.records, test.looks)
	}
	// another device's pass finds the step saved again, and later the entry
	if err := test.pass(t, true); err != nil || test.looks != 1 {
		t.Fatalf("another device within the wait: %v, %d looks", err, test.looks)
	}
	test.entries = append(test.entries, test.runningEntry(t, test.net.sponsorDevice.sidecarId))
	clock.advance(wait)
	reads := test.reads
	for range 2 {
		if err := test.pass(t, true); err != nil || len(test.records) != 1 || test.reads != reads {
			t.Fatalf("where the entry stands: %v, recorded %v, %d reads of the broker", err, test.records, test.reads-reads)
		}
	}

	for name, c := range map[string]struct {
		change func(t *testing.T, test *testEnclaveCutOff)
		want   int
		fails  bool
	}{
		"an entry of another event": {want: 1, change: func(t *testing.T, test *testEnclaveCutOff) {
			entry := test.runningEntry(t, test.net.sponsorDevice.sidecarId)
			body := enclaveEntryBodyOf(entry)
			body.Event = enclaveRecordLost
			body.Cause = enclaveRecordLoss
			data, err := proto.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			entry.Body = data
			test.entries = append(test.entries, entry)
		}},
		"an entry of a device that left since": {change: func(t *testing.T, test *testEnclaveCutOff) {
			test.entries = append(test.entries, test.runningEntry(t, NewId()))
		}},
		"an entry that doesn't read yet": {change: func(t *testing.T, test *testEnclaveCutOff) {
			entry := test.runningEntry(t, test.net.sponsorDevice.sidecarId)
			entry.State, entry.Body = RecordEntryWithheld, nil
			test.entries = append(test.entries, entry)
		}},
		"a room that ended": {change: func(t *testing.T, test *testEnclaveCutOff) {
			test.view.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
		}},
		"a broker that's away": {fails: true, change: func(t *testing.T, test *testEnclaveCutOff) {
			test.away = errors.New("the synthetic broker is away")
		}},
		"a record that doesn't read": {fails: true, change: func(t *testing.T, test *testEnclaveCutOff) {
			test.entryErr = errors.New("the synthetic record is away")
		}},
	} {
		test, clock := left(t)
		c.change(t, test)
		clock.advance(wait)
		if err := test.pass(t, false); (err != nil) != c.fails || len(test.records) != c.want {
			t.Errorf("%s: recorded %v, %v", name, test.records, err)
		}
		// a person's stop waits on none of it
		if err := test.finish(t.Context(), test.enclaveId); err != nil || len(test.records) != c.want {
			t.Errorf("%s, before a person's stop: recorded %v, %v", name, test.records, err)
		}
	}
}

// §11.4: a machine that failed or was destroyed cannot revoke itself, so the sponsor's next device does. A room that has
// not ended, a broker that does not answer and one that holds no such enclave revoke nothing.
func TestEnclaveIncarnationWhoseRoomEndedIsRevoked(t *testing.T) {
	for name, change := range map[string]func(test *testEnclaveCutOff){
		"running":  func(test *testEnclaveCutOff) {},
		"joining":  func(test *testEnclaveCutOff) { test.view.State = protocol.EnclaveState_ENCLAVE_STATE_JOINING },
		"stopping": func(test *testEnclaveCutOff) { test.view.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPING },
		"another incarnation": func(test *testEnclaveCutOff) {
			test.view.State, test.view.Incarnation = protocol.EnclaveState_ENCLAVE_STATE_FAILED, 2
		},
		"a broker that's away": func(test *testEnclaveCutOff) { test.away = errors.New("the synthetic broker is away") },
		"no such enclave":      func(test *testEnclaveCutOff) { test.refused = http.StatusNotFound },
	} {
		test := newTestEnclaveCutOff(t, EnclaveStepAdmitted)
		change(test)
		if err := test.revokeEnded(t.Context(), test.enclaveId); (err != nil) != (test.away != nil || test.refused != 0) || len(test.revoked) != 0 || test.reads != 1 {
			t.Errorf("%s: revoked %v after %d reads, %v", name, test.revoked, test.reads, err)
		}
	}
	for _, step := range []int{EnclaveStepVerified, EnclaveStepAdmitted, EnclaveStepJoined, EnclaveStepRunning} {
		for _, state := range []protocol.EnclaveState{protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_STOPPED, protocol.EnclaveState_ENCLAVE_STATE_DELETED} {
			test := newTestEnclaveCutOff(t, step)
			test.view.State = state
			for range 2 {
				if err := test.revokeEnded(t.Context(), test.enclaveId); err != nil || len(test.revoked) != 1 {
					t.Errorf("%s at step %d: revoked %v, %v", state, step, test.revoked, err)
				}
			}
			if standing, err := test.standing(test.enclaveId); err != nil || len(standing) != 0 || test.reads != 1 {
				t.Errorf("%s at step %d: %v stands after %d reads, %v", state, step, standing, test.reads, err)
			}
		}
	}
}

// §11.4: a new incarnation is admitted only once none of the enclave's earlier ones is, whichever device admitted them.
// Where one cannot be revoked nothing follows. Another enclave's guest is left alone.
func TestEnclaveStartRevokesEveryEarlierIncarnation(t *testing.T) {
	test := newTestEnclaveCutOff(t, EnclaveStepAdmitted)
	ctx, key := t.Context(), enclaveWireKey(bytes.Repeat([]byte{7}, 32))
	other := test.net.incarnation("another enclave's incarnation")
	otherId := testConfigId("another enclave")
	test.net.mustPost(test.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, test.net.enclaveAdmission(other, test.net.member, otherId))
	second := test.net.incarnation("second cut off incarnation")
	test.net.mustPost(test.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, test.net.enclaveAdmission(second, test.net.member, test.enclaveId))
	before, err := test.standing(test.enclaveId)
	if err != nil || len(before) != 2 {
		t.Fatalf("the enclave has %v admitted, %v", before, err)
	}
	revoke := test.revoke
	test.revoke = nil
	if err := test.revokeStanding(ctx, test.enclaveId, key); !errors.Is(err, ErrEnclaveSettingsUnavailable) {
		t.Errorf("a device that cannot revoke: %v", err)
	}
	test.revoke = func(context.Context, EnclaveLifecycleTarget, []byte) error { return nil }
	if err := test.revokeStanding(ctx, test.enclaveId, key); !errors.Is(err, ErrEnclaveRemovalPending) {
		t.Errorf("a revocation the config does not show: %v", err)
	}
	test.revoke = revoke
	if err := test.revokeStanding(ctx, test.enclaveId, key); err != nil || !slices.Equal(test.revoked, before) {
		t.Errorf("revoked %v of %v, %v", test.revoked, before, err)
	}
	if left, err := test.standing(otherId); err != nil || !slices.Equal(left, []Id{other.sidecarId}) {
		t.Errorf("another enclave has %v admitted, %v", left, err)
	}
	if err := test.revokeStanding(ctx, test.enclaveId, key); err != nil || len(test.revoked) != 2 {
		t.Errorf("with none left: %v, %v", test.revoked, err)
	}
}

// §11.4, §11.12: where self_admit is off, a second person's cosign may admit a guest after its enclave was removed. The
// daemon's pass knows the enclave by the removal's entry, made once, and revokes the guest. An enclave whose settings
// stand, one whose removal no device of the member's recorded and a record that does not read revoke nothing.
func TestEnclaveGuestAdmittedAfterItsRemovalIsRevoked(t *testing.T) {
	approvalId := testConfigId("the removal's decision")
	removed := func(t *testing.T, writer func(test *testEnclaveCutOff) Id) *testEnclaveCutOff {
		t.Helper()
		test := newTestEnclaveCutOff(t, EnclaveStepVerified)
		test.stops = &EnclaveStopReader{Entries: func(ctx context.Context) ([]*RecordReadEntry, func(writer Id) bool, error) {
			test.looks++
			return test.entries, func(writer Id) bool { return writer == test.net.sponsorDevice.sidecarId }, test.entryErr
		}}
		test.revoke = func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			if target.EnclaveId != test.enclaveId || key != nil {
				t.Errorf("revoked %+v under %x", target, key)
			}
			test.revoked = append(test.revoked, target.SidecarId)
			test.net.mustPost(test.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				test.net.revocation(testConfigDevice{sidecarId: target.SidecarId}, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			return nil
		}
		read, err := test.store.Read(t.Context(), test.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		target, _, err := enclaveRemovalSubject(read.File, test.store.settings)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := test.recordRemoval(t.Context(), target, approvalId); err != nil {
				t.Fatal(err)
			}
			if len(test.records) != 1 {
				t.Fatalf("the removal is recorded as %v", test.records)
			}
			body := test.records[0]
			if body.GetEvent() != enclaveRecordRemove || body.GetCause() != enclaveRecordPerson || Id(body.GetApprovalId()) != approvalId ||
				Id(body.GetEnclaveId()) != test.enclaveId || Id(body.GetSidecarId()) != target.SidecarId || body.GetIncarnation() != target.Incarnation {
				t.Fatalf("the removal's entry: %v", body)
			}
			data, err := proto.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			header := &protocol.RecordHeader{WriterSidecarId: test.net.sponsorDevice.sidecarId.Bytes(), Kind: uint32(RecordKindEnclave), TimeMillis: test.device.clock.Now().UnixMilli()}
			test.entries = []*RecordReadEntry{{EntryId: NewId(), Header: &StoredRecordHeader{Header: header}, Body: data, State: RecordEntryLive}}
		}
		test.entries[0].Header.Header.WriterSidecarId = writer(test).Bytes()
		return test
	}
	sponsor := func(test *testEnclaveCutOff) Id { return test.net.sponsorDevice.sidecarId }
	erase := func(t *testing.T, test *testEnclaveCutOff) {
		t.Helper()
		read, err := test.store.Read(t.Context(), test.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := test.store.Remove(t.Context(), read); err != nil {
			t.Fatal(err)
		}
	}

	test := removed(t, sponsor)
	looks := test.looks
	if err := test.revokeRemoved(t.Context(), []Id{test.enclaveId}); err != nil || test.looks != looks || len(test.revoked) != 0 {
		t.Fatalf("with its settings named: revoked %v after %d looks, %v", test.revoked, test.looks-looks, err)
	}
	if err := test.revokeRemoved(t.Context(), nil); err != nil || len(test.revoked) != 0 {
		t.Fatalf("with its settings read again: revoked %v, %v", test.revoked, err)
	}
	erase(t, test)
	for range 2 {
		if err := test.revokeRemoved(t.Context(), nil); err != nil || len(test.revoked) != 1 {
			t.Fatalf("after the removal: revoked %v, %v", test.revoked, err)
		}
	}
	if standing, err := test.standing(test.enclaveId); err != nil || len(standing) != 0 {
		t.Fatalf("%v stands after the pass, %v", standing, err)
	}

	stranger := removed(t, func(*testEnclaveCutOff) Id { return testConfigId("an agent in an enclave") })
	erase(t, stranger)
	if err := stranger.revokeRemoved(t.Context(), nil); err != nil || len(stranger.revoked) != 0 {
		t.Errorf("an entry no device of the member's wrote: revoked %v, %v", stranger.revoked, err)
	}
	unread := removed(t, sponsor)
	erase(t, unread)
	unread.entryErr = errors.New("the synthetic record is away")
	if err := unread.revokeRemoved(t.Context(), nil); !errors.Is(err, unread.entryErr) || len(unread.revoked) != 0 {
		t.Errorf("a record that does not read: revoked %v, %v", unread.revoked, err)
	}
}

// A scripted broker's next answers, one for each request: a view's state, a refusal's code, or a lost answer.
type testEnclaveAnswers struct {
	view    *protocol.EnclaveView
	answers []string
	asked   []string
}

// A client whose broker gives those answers, the methods it was asked with noted.
func (self *testEnclaveAnswers) client(t *testing.T) *EnclaveClient {
	return newTestEnclaveClient(t, testEnclaveClientBrokerUrl, &testComputeCredentials{tokens: []string{"synthetic-room-token"}}, func(request *http.Request) (*http.Response, error) {
		self.asked = append(self.asked, request.Method)
		if len(self.answers) == 0 {
			t.Errorf("unexpected request %d", len(self.asked))
			return nil, errors.New("nothing scripted")
		}
		answer := self.answers[0]
		self.answers = self.answers[1:]
		switch answer {
		case "lost":
			return nil, errors.New("the connection was lost")
		case "scope":
			return testEnclaveClientReply(http.StatusForbidden, computeServiceJsonContentType, []byte(`{"code":"scope"}`)), nil
		case "unavailable":
			return testEnclaveClientReply(http.StatusServiceUnavailable, computeServiceJsonContentType, []byte(`{"code":"unavailable"}`)), nil
		}
		view := proto.CloneOf(self.view)
		view.State = protocol.EnclaveState(protocol.EnclaveState_value["ENCLAVE_STATE_"+strings.ToUpper(answer)])
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(view)
		return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), err
	})
}

// Runs run to its end, moving clock past each of its waits.
func testEnclaveWaits(clock *tokenTestClock, pause time.Duration, run func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		run()
	}()
	for {
		_, changed := clock.armed.Get()
		clock.stateLock.Lock()
		waiting := len(clock.waits) != 0
		clock.stateLock.Unlock()
		if waiting {
			clock.Advance(pause)
			continue
		}
		select {
		case <-done:
			return
		case <-changed:
		}
	}
}

// §11.7: a create whose answer was lost is asked for again under its own effect key. One the broker answered is not, one
// that it is unavailable for too, which it also says while the enclave's last room stands: a refused start must not wait
// for that room's end and then make its own.
func TestEnclaveRoomIsAskedForAgainOnlyUnanswered(t *testing.T) {
	request := testEnclaveCreateRequest(t)
	bootstrap, err := ParseEnclaveBootstrap(request.GetBootstrap(), DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	view := testEnclaveClientView()
	view.EnclaveId, view.BootstrapSha256 = bootstrap.GetEnclaveId(), request.BootstrapSha256
	settings := DefaultEnclaveSettings()
	for _, c := range []struct {
		name    string
		answers []string
		code    string
	}{
		{name: "made", answers: []string{"creating"}},
		{name: "twice lost", answers: []string{"lost", "lost", "creating"}},
		{name: "while the last room stands", answers: []string{"unavailable"}, code: "unavailable"},
		{name: "lost and then refused", answers: []string{"lost", "unavailable"}, code: "unavailable"},
		{name: "not this device's to make", answers: []string{"scope"}, code: "scope"},
	} {
		broker := &testEnclaveAnswers{view: view, answers: c.answers}
		client, clock := broker.client(t), newTokenTestClock()
		client.shapes = testEnclaveShapes{{Provider: EnclaveProviderReference, ShapeId: request.Shape}}
		asks := len(c.answers)
		var made *protocol.EnclaveView
		launch, err := client.roomLaunch(t.Context(), request, "synthetic-effect-key", false)
		if err != nil {
			t.Fatal(err)
		}
		testEnclaveWaits(clock, settings.ReadinessPollInterval, func() {
			made, err = client.askRoom(t.Context(), launch, clock, settings)
		})
		var refusal *ComputeServiceError
		errors.As(err, &refusal)
		if (made != nil) != (c.code == "") || (refusal != nil) != (c.code != "") || refusal != nil && refusal.Code != c.code || len(broker.asked) != asks {
			t.Errorf("%s: %v, %v after %d asks", c.name, made, err, len(broker.asked))
		}
	}
}

// §11.7 steps 7 and 9: an answer lost on its way decides nothing. The broker's row does: a bundle is sent once, a report
// again until the row runs, and a refused one that did not run is final. Whether the enclave may be charged is known.
func TestEnclaveLostAnswersAreReadFromTheRow(t *testing.T) {
	view := testEnclaveClientView()
	view.BootstrapSha256 = bytes.Repeat([]byte{0x43}, 32)
	settings := DefaultEnclaveSettings()
	matches := func(seen *protocol.EnclaveView) bool { return seen.GetIncarnation() == view.Incarnation }
	refusal := &ComputeServiceError{Code: "scope"}
	for _, c := range []struct {
		name     string
		answers  []string
		report   bool
		posts    int
		err      error
		reported bool
	}{
		{name: "a bundle taken", answers: []string{"provisioned"}, posts: 1},
		{name: "a bundle whose answer was lost", answers: []string{"lost", "lost", "provisioned"}, posts: 1},
		{name: "a bundle taken by a guest that went on", answers: []string{"unavailable", "joining"}, posts: 1},
		{name: "a bundle that never arrived", answers: []string{"lost", "attesting"}, posts: 1, err: errEnclaveReadTransport},
		{name: "a bundle refused", answers: []string{"scope"}, posts: 1, err: refusal},
		{name: "a bundle for a room that ended", answers: []string{"lost", "failed"}, posts: 1, err: ErrEnclaveLaunchChanged},
		{name: "a report taken", answers: []string{"running"}, report: true, posts: 1, reported: true},
		{name: "a report whose answer was lost", answers: []string{"lost", "running"}, report: true, posts: 1, reported: true},
		{name: "a report that never arrived", answers: []string{"lost", "joining", "running"}, report: true, posts: 2, reported: true},
		{name: "a report with no way to the broker", answers: []string{"lost", "lost", "lost", "lost", "scope", "running"}, report: true, posts: 3, reported: true},
		{name: "a report refused", answers: []string{"scope", "joining"}, report: true, posts: 1, err: refusal},
		{name: "a report for a room that ended", answers: []string{"lost", "failed"}, report: true, posts: 1, err: ErrEnclaveLaunchChanged, reported: true},
	} {
		broker := &testEnclaveAnswers{view: view, answers: c.answers}
		client, clock := broker.client(t), newTokenTestClock()
		message := &protocol.EnclaveProvisionRequest{Incarnation: view.Incarnation, BootstrapSha256: view.BootstrapSha256}
		var err error
		reported := false
		testEnclaveWaits(clock, settings.ReadinessPollInterval, func() {
			if !c.report {
				message.SealedBundle = []byte("synthetic ciphertext")
				err = client.handBundle(t.Context(), testEnclaveClientId, message, matches, clock, settings)
				return
			}
			message.Ready = &protocol.EnclaveReadyReport{Role: view.Role, HostKeyVerified: true, HarnessServing: true, CardsTakenOver: true}
			reported, err = client.reportReady(t.Context(), testEnclaveClientId, message, matches, func(context.Context) error { return nil }, clock, settings)
		})
		posts := 0
		for _, method := range broker.asked {
			if method == http.MethodPost {
				posts++
			}
		}
		if !errors.Is(err, c.err) || reported != c.reported || posts != c.posts || len(broker.answers) != 0 {
			t.Errorf("%s: %v, reported %t, sent %d times, %v left", c.name, err, reported, posts, broker.answers)
		}
	}
	// a sponsor whose own standing ended sends no report
	broker := &testEnclaveAnswers{view: view}
	reported, err := broker.client(t).reportReady(t.Context(), testEnclaveClientId, &protocol.EnclaveProvisionRequest{}, matches,
		func(context.Context) error { return ErrDisclosureRequired }, newTokenTestClock(), settings)
	if !errors.Is(err, ErrDisclosureRequired) || reported || len(broker.asked) != 0 {
		t.Errorf("without its sponsor's standing: %v, reported %t after %v", err, reported, broker.asked)
	}
}

// §11.7: a room that boots for minutes outlives a broker that is away for one of the asks, and a refusal ends the wait.
func TestEnclaveRoomKeysSurviveALostAnswer(t *testing.T) {
	settings := DefaultEnclaveSettings()
	nonce := bytes.Repeat([]byte{0x5c}, settings.Formats.NonceByteCount)
	broker := &testEnclaveAnswers{view: testEnclaveClientView(), answers: []string{"lost", "unavailable", "lost", "scope"}}
	client, clock := broker.client(t), newTokenTestClock()
	var err error
	testEnclaveWaits(clock, settings.ReadinessPollInterval, func() {
		_, err = client.awaitRoomKeys(t.Context(), testEnclaveClientId, nonce, clock, settings)
	})
	if !errors.Is(err, &ComputeServiceError{Code: "scope"}) || len(broker.asked) != 4 {
		t.Errorf("ended after %d asks with %v", len(broker.asked), err)
	}
	// and it is not asked for longer than the room may take
	asks := int(settings.AttestingTimeout+settings.EvidencePollTimeout) / int(settings.ReadinessPollInterval)
	broker = &testEnclaveAnswers{view: testEnclaveClientView(), answers: slices.Repeat([]string{"lost"}, asks+1)}
	client, clock = broker.client(t), newTokenTestClock()
	testEnclaveWaits(clock, settings.ReadinessPollInterval, func() {
		_, err = client.awaitRoomKeys(t.Context(), testEnclaveClientId, nonce, clock, settings)
	})
	if !errors.Is(err, errEnclaveReadTransport) || len(broker.asked) != asks+1 {
		t.Errorf("a broker away for good: %d asks, %v", len(broker.asked), err)
	}
}

// §11.7: three tries in all since the enclave last was ready, a room the settings never named among them, and the settings
// hold its newest incarnations however often it starts.
func TestEnclaveTriesAndIncarnationsKept(t *testing.T) {
	settings := DefaultEnclaveSettings()
	for _, c := range []struct {
		previous EnclaveProvisionState
		next     uint64
		tries    int
		err      error
	}{
		{previous: EnclaveProvisionState{Incarnation: 4, Step: EnclaveStepRunning, Tries: 3}, next: 5, tries: 1},
		{previous: EnclaveProvisionState{Incarnation: 4, Step: EnclaveStepJoined, Tries: 3}, next: 5, tries: 1},
		{previous: EnclaveProvisionState{Incarnation: 4, Step: EnclaveStepRunning, Tries: 1}, next: 6, tries: 2},
		{previous: EnclaveProvisionState{Incarnation: 4, Step: EnclaveStepRunning, Tries: 1}, next: 8, err: ErrEnclaveLaunchChanged},
		{previous: EnclaveProvisionState{Incarnation: 1, Step: EnclaveStepCreate, Tries: 1}, next: 2, tries: 2},
		{previous: EnclaveProvisionState{Incarnation: 1, Step: EnclaveStepAdmitted, Tries: 1}, next: 3, tries: 3},
		{previous: EnclaveProvisionState{Incarnation: 3, Step: EnclaveStepCreate, Tries: 3}, next: 4, err: ErrEnclaveLaunchChanged},
		{previous: EnclaveProvisionState{Incarnation: 3, Step: EnclaveStepRunning, Tries: 1}, next: 3, err: ErrEnclaveSettingsConflict},
	} {
		if tries, err := enclaveNextTry(&c.previous, c.next, settings); tries != c.tries || !errors.Is(err, c.err) {
			t.Errorf("incarnation %d after %+v is try %d, %v", c.next, c.previous, tries, err)
		}
	}
	file := &EnclaveSettingsFile{}
	for incarnation := range uint64(settings.SettingsIncarnationMaxCount) + 3 {
		file.addIncarnation(&EnclaveProvisionState{Incarnation: incarnation + 1}, settings)
	}
	if first := file.Incarnations[0].Incarnation; len(file.Incarnations) != settings.SettingsIncarnationMaxCount || first != 4 {
		t.Errorf("%d incarnations kept from %d", len(file.Incarnations), first)
	}
}

// §11.10: a start designates the indexer where no incarnation got as far, keeps its own designation, and restores none
// that was withdrawn, nor takes another enclave's.
func TestEnclaveStartDesignatesOnlyWhereNoneWas(t *testing.T) {
	enclaveId := testConfigId("indexer enclave")
	own, other := &ConfigEnclaveIndexer{EnclaveId: enclaveId}, &ConfigEnclaveIndexer{EnclaveId: testConfigId("other indexer")}
	for _, c := range []struct {
		name        string
		incarnation uint64
		earlier     int
		prior       *ConfigEnclaveIndexer
		needed      bool
		err         error
	}{
		{name: "the first", incarnation: 1, needed: true},
		{name: "the first beside its own designation", incarnation: 1, prior: own, err: ErrEnclaveSettingsConflict},
		{name: "after one that never proved itself", incarnation: 2, earlier: EnclaveStepCreate, needed: true},
		{name: "after one that ran", incarnation: 2, earlier: EnclaveStepRunning, prior: own},
		{name: "after a withdrawal", incarnation: 2, earlier: EnclaveStepRunning, err: ErrEnclaveSettingsConflict},
		{name: "beside another", incarnation: 2, earlier: EnclaveStepCreate, prior: other, err: ErrEnclaveSettingsConflict},
	} {
		file := &EnclaveSettingsFile{EnclaveId: enclaveId}
		if c.incarnation == 2 {
			file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: 1, Step: c.earlier})
		}
		file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: c.incarnation, Step: EnclaveStepVerified})
		needed, err := enclaveDesignationNeeded(file, EnclaveLifecycleTarget{EnclaveId: enclaveId, Incarnation: c.incarnation}, c.prior, c.prior != nil)
		if needed != c.needed || !errors.Is(err, c.err) {
			t.Errorf("%s: needed %t, %v", c.name, needed, err)
		}
	}
}

// Puts an incarnation that ran before the one that was cut off, and returns it.
func (self *testEnclaveCutOff) ranBefore(t *testing.T) *EnclaveProvisionState {
	t.Helper()
	read, err := self.store.Read(t.Context(), self.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	last, ranId := read.File.Incarnations[0], testConfigId("the incarnation that ran")
	ran := *last
	ran.Step, ran.SidecarId = EnclaveStepRunning, &ranId
	_, args := testEnclaveBootstrap(t)
	args.Incarnation = last.Incarnation + 1
	bootstrap, err := NewEnclaveBootstrap(args, self.store.settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	last.Incarnation, last.Bootstrap = args.Incarnation, bootstrap
	read.File.Incarnations = []*EnclaveProvisionState{&ran, last}
	if _, err := self.store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	hash := EnclaveBootstrapSha256(bootstrap)
	self.view.Incarnation, self.view.BootstrapSha256 = args.Incarnation, hash[:]
	return &ran
}

// Whether the settings say that the newest start let nothing in, with ran standing as before it.
func (self *testEnclaveCutOff) settled(t *testing.T, ran *EnclaveProvisionState) bool {
	t.Helper()
	read, err := self.store.Read(t.Context(), self.enclaveId)
	if err != nil || len(read.File.Incarnations) != 2 {
		t.Fatal(read, err)
	}
	last := read.File.Incarnations[1]
	target, _, err := enclaveRanTarget(read.File, self.store.settings)
	stands := err == nil && target == EnclaveLifecycleTarget{EnclaveId: self.enclaveId, Incarnation: ran.Incarnation, SidecarId: *ran.SidecarId}
	if stands != (last.SidecarId == nil) || stands && (EnclaveStepVerified < last.Step || last.Tries != 1 || last.EffectKey == "") {
		t.Fatalf("the settings hold %+v, and %+v stands, %v", last, target, err)
	}
	return stands
}

// §11.10: a start that failed past its admission, as one whose key to join was lost does, is made again. So once its
// guest is revoked the enclave stands as before it. One that may have run stays as it is.
func TestEnclaveStartThatFailedPastItsAdmissionIsSettled(t *testing.T) {
	failed, stopped := protocol.EnclaveState_ENCLAVE_STATE_FAILED, protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	for _, test := range []struct {
		step    int
		state   protocol.EnclaveState
		failure string
		settled bool
	}{
		{step: EnclaveStepVerified, state: failed, settled: true},
		{step: EnclaveStepAdmitted, state: failed, settled: true},
		{step: EnclaveStepAdmitted, state: failed, failure: EnclaveFailureLost, settled: true},
		{step: EnclaveStepAdmitted, state: stopped, settled: true},
		{step: EnclaveStepAdmitted, state: protocol.EnclaveState_ENCLAVE_STATE_JOINING},
		{step: EnclaveStepJoined, state: failed, settled: true},
		{step: EnclaveStepJoined, state: failed, failure: EnclaveFailureLost},
		{step: EnclaveStepJoined, state: stopped},
		{step: EnclaveStepRunning, state: failed, failure: EnclaveFailureLost},
	} {
		world := newTestEnclaveCutOff(t, test.step)
		ran := world.ranBefore(t)
		world.view.State, world.view.Failure = test.state, test.failure
		for range 2 {
			if err := world.revokeEnded(t.Context(), world.enclaveId); err != nil || world.settled(t, ran) != test.settled {
				t.Errorf("step %d, %s %q: settled %t, %v", test.step, test.state, test.failure, !test.settled, err)
			}
		}
	}
	// the device that made the start settles it at once
	world := newTestEnclaveCutOff(t, EnclaveStepAdmitted)
	ran := world.ranBefore(t)
	world.view.State = failed
	read, err := world.store.Read(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	last := read.File.Incarnations[1]
	attempt := &enclaveAttempt{host: world.EnclaveProvisioner, read: read, state: last,
		review: EnclaveLaunchReview{EnclaveId: world.enclaveId, Incarnation: last.Incarnation}}
	attempt.abandon(t.Context(), errors.New("the synthetic key was lost"))
	if !world.settled(t, ran) || len(world.revoked) != 1 {
		t.Errorf("the start that failed here is not settled, revoked %v", world.revoked)
	}
	// a guest that the config never showed may still be let in, so the settings go on naming it
	world = newTestEnclaveCutOff(t, EnclaveStepVerified)
	ran = world.ranBefore(t)
	world.view.State = failed
	if read, err = world.store.Read(t.Context(), world.enclaveId); err != nil {
		t.Fatal(err)
	}
	waits := testConfigId("a guest whose yes is on its way")
	read.File.Incarnations[1].SidecarId = &waits
	if _, err := world.store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	if err := world.revokeEnded(t.Context(), world.enclaveId); err != nil || world.settled(t, ran) {
		t.Errorf("a guest that may still be let in was forgotten, %v", err)
	}
}
