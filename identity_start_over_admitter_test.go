//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the net's log, served three entries a page, says of who lets a new device of member's in once lost started over.
func testStartOverAdmission(t *testing.T, net *testConfigNet, member Id, lost testConfigDevice) SidecarStartOverAdmission {
	t.Helper()
	projection := newTestConfigProjection(net)
	projection.pageCount = 3
	state, err := readConfigStateWhole(context.Background(), projection, net.networkId)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(state.Pin().GetChain(), net.chain[:]) {
		t.Fatalf("read up to %d of %d", state.Pin().GetVersion(), net.n)
	}
	return *startOverAdmissionAt(state, member, lost.sidecarId, time.UnixMilli(net.timeMs))
}

// A device and somebody's code are named where the log would take them now, and nobody where it would take no one. The
// answer follows the log: a device that was let in is named, and once it is revoked it no longer is.
func TestWhoLetsADeviceInThatStartsOver(t *testing.T) {
	window := 72 * time.Hour
	nobody := SidecarStartOverAdmission{By: SidecarAdmitterNobody}
	check := func(name string, got SidecarStartOverAdmission, want SidecarStartOverAdmission) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}

	t.Log("an owner alone")
	func() {
		net := newTestConfigNet(t)
		answer := func() SidecarStartOverAdmission { return testStartOverAdmission(t, net, net.ownerMemberId, net.owner) }
		check("an only device", answer(), nobody)

		// devices that sign nothing for a person
		reader := net.device("reader", net.ownerMemberId)
		net.admitDevice(net.owner, reader, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(net.device("for an hour", net.ownerMemberId), nil, true, net.timeMs+testConfigHourMs, 0))
		check("beside a read-only and an ephemeral one", answer(), nobody)

		second := net.device("second", net.ownerMemberId)
		net.admitDevice(net.owner, second, 0)
		check("a second device", answer(), SidecarStartOverAdmission{By: SidecarAdmitterDevice})
		net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		check("the second one revoked", answer(), nobody)

		key := testConfigRecovery(net.ownerMemberId, "owner")
		net.mustPost(net.owner, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
		check("with a code", answer(), SidecarStartOverAdmission{By: SidecarAdmitterCode, Code: true, CodeWait: window})
	}()

	t.Log("a member of a team")
	func() {
		net := newTestConfigNet(t)
		member, first := net.consentedMember("m")
		answer := func() SidecarStartOverAdmission { return testStartOverAdmission(t, net, member, first) }
		check("an only device", answer(), SidecarStartOverAdmission{By: SidecarAdmitterAdmin})
		net.mustPost(first, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(testConfigRecovery(member, "m")))
		check("with a code", answer(), SidecarStartOverAdmission{By: SidecarAdmitterAdmin, Code: true})
		net.admitDevice(first, net.device("m second", member), 0)
		check("a second device", answer(), SidecarStartOverAdmission{By: SidecarAdmitterDevice, Code: true})
	}()

	t.Log("an owner beside two admins")
	func() {
		team := newTestConfigTeam(t)
		answer := func() SidecarStartOverAdmission {
			return testStartOverAdmission(t, team.testConfigNet, team.ownerMemberId, team.owner)
		}
		signed := func(signedType bridge.SignedType, body proto.Message) {
			t.Helper()
			_, proposalId := team.propose(team.owner, signedType, body)
			if verdict := team.cosign(team.adminB, proposalId); !verdict.Completed() {
				t.Fatalf("%s: %v", signedType, verdict.Refusal)
			}
		}
		check("both admins", answer(), SidecarStartOverAdmission{By: SidecarAdmitterAdmin})
		signed(bridge.SignedType_SIGNED_SIDECAR_REVOKE, team.revocation(team.adminC, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		check("one of the two signatures", answer(), nobody)
		signed(bridge.SignedType_SIGNED_RECOVERY_BIND, team.recoveryBind(testConfigRecovery(team.ownerMemberId, "owner")))
		check("one, and the code", answer(), SidecarStartOverAdmission{By: SidecarAdmitterAdmin, CodeNeeded: true, CodeWait: window})
	}()
}

// "Nobody" and every name come only from a log that was read whole. A log that ends early, starts late, breaks, or has
// something in it that this version doesn't know is unknown, though a reader of the rest would say nobody.
func TestALogThatIsNotWholeNamesNoOne(t *testing.T) {
	newNet := func() *testConfigNet {
		net := newTestConfigNet(t)
		net.admitDevice(net.owner, net.device("reader", net.ownerMemberId), uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
		return net
	}
	net := newNet()
	entry := func(kind uint32, body []byte) func(projection *testConfigProjection) {
		return func(projection *testConfigProjection) {
			projection.entries = append(projection.entries, net.makeEntry(kind, body))
		}
	}
	for _, test := range []struct {
		name string
		edit func(projection *testConfigProjection)
	}{
		{name: "the first entries gone", edit: func(projection *testConfigProjection) { projection.retainedFrom = 2 }},
		{name: "a base's rows gone", edit: func(projection *testConfigProjection) { clear(projection.rows) }},
		{name: "an entry of a new kind", edit: entry(9, []byte("new"))},
		{name: "a statement of a new type", edit: entry(bridge.AuthEntryKindStatement, testConfigMarshal(t, &bridge.Signed{Type: 0x7f7f, Body: []byte("new")}))},
		{name: "an entry altered", edit: func(projection *testConfigProjection) {
			altered := &bridge.AuthEntry{}
			if err := proto.Unmarshal(projection.entries[0], altered); err != nil {
				t.Fatal(err)
			}
			altered.TimeMs += 1
			projection.entries[0] = testConfigMarshal(t, altered)
		}},
		{name: "another network's log", edit: func(projection *testConfigProjection) {
			projection.signedGenesis = newTestConfigNetOf(t, "another network").signedGenesis
		}},
	} {
		projection := newTestConfigProjection(net)
		test.edit(projection)
		if state, err := readConfigStateWhole(context.Background(), projection, net.networkId); state != nil || !errors.Is(err, errStartOverLogNotWhole) {
			t.Errorf("%s: %v", test.name, err)
		}
	}

	// a server that names a later tip than it serves
	projection := newTestConfigProjection(net)
	cut := &testCutProjection{inner: projection, tip: &bridge.AuthPin{Version: net.n + 1, Chain: net.chain[:]}}
	if _, err := readConfigStateWhole(context.Background(), cut, net.networkId); !errors.Is(err, errStartOverLogNotWhole) {
		t.Errorf("a log shorter than its tip: %v", err)
	}
	// a server that can't be read is no answer at all
	failed := errors.New("no route")
	if _, err := readConfigStateWhole(context.Background(), &testCutProjection{err: failed}, net.networkId); !errors.Is(err, failed) {
		t.Errorf("no answer: %v", err)
	}

	// a log from before this device was let in, and one without the person
	state := net.log.State()
	for name, answer := range map[string]*SidecarStartOverAdmission{
		"a stale log":        startOverAdmissionAt(state, net.ownerMemberId, testConfigId("let in later"), time.UnixMilli(net.timeMs)),
		"not a member there": startOverAdmissionAt(state, testConfigId("somebody"), net.owner.sidecarId, time.UnixMilli(net.timeMs)),
	} {
		if *answer != (SidecarStartOverAdmission{By: SidecarAdmitterUnknown}) {
			t.Errorf("%s: %+v", name, *answer)
		}
	}
}

type testCutProjection struct {
	inner ConfigProjectionReader
	tip   *bridge.AuthPin
	err   error
}

func (self *testCutProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.err != nil {
		return nil, self.err
	}
	projection, err := self.inner.ReadConfigProjection(ctx, after)
	if err == nil {
		projection.Tip = self.tip
	}
	return projection, err
}

// Two devices of one person that lost their keys at once each still find the other in the log, which can't say that its
// keys are gone too. So neither reads "nobody", neither new device can let the other in, and the code lets in both.
func TestTwoDevicesThatLostTheirKeysAtOnce(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	second := net.device("m second", member)
	net.admitDevice(first, second, 0)
	key := testConfigRecovery(member, "m")
	net.mustPost(first, bridge.SignedType_SIGNED_RECOVERY_BIND, net.recoveryBind(key))
	for _, lost := range []testConfigDevice{first, second} {
		if got := testStartOverAdmission(t, net, member, lost); got != (SidecarStartOverAdmission{By: SidecarAdmitterDevice, Code: true}) {
			t.Errorf("%+v", got)
		}
	}

	newFirst, newSecond := net.device("m first again", member), net.device("m second again", member)
	net.mustRefuse(newFirst, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(newSecond, nil, false, 0, 0), ErrConfigSigner)
	net.mustRefuse(newSecond, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(newFirst, nil, false, 0, 0), ErrConfigSigner)
	for _, device := range []testConfigDevice{newFirst, newSecond} {
		if verdict := net.postByRecovery(key, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(device, nil, false, 0, 0)); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	// and the log names the new ones from then on
	net.mustPost(newFirst, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(second, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if got := testStartOverAdmission(t, net, member, first); got.By != SidecarAdmitterDevice {
		t.Errorf("after both are in: %+v", got)
	}
}

// The wait after too many tries is what countPassAttemptWithLock holds the next one to.
func TestTheWaitForTheNextTry(t *testing.T) {
	now := time.UnixMilli(10_000_000)
	instance := &SidecarInstance{settings: &SidecarKeychainSettings{PassAttemptCount: 3, PassAttemptInterval: 10 * time.Minute}, now: func() time.Time { return now }}
	for _, test := range []struct {
		minutesAgo []int64
		wait       time.Duration
	}{
		{minutesAgo: nil, wait: 0},
		{minutesAgo: []int64{3, 2}, wait: 0},
		{minutesAgo: []int64{11, 3, 2}, wait: 0},
		{minutesAgo: []int64{9, 3, 2}, wait: time.Minute},
		{minutesAgo: []int64{9, 8, 3, 2}, wait: 2 * time.Minute},
		// a clock that was set back
		{minutesAgo: []int64{-600, -600, -600}, wait: 10 * time.Minute},
	} {
		document := &sidecarStateDocument{}
		for _, minutes := range test.minutesAgo {
			document.PassAttemptMillis = append(document.PassAttemptMillis, now.UnixMilli()-minutes*60_000)
		}
		instance.setDocument(document)
		if wait := instance.PassAttemptWait(); wait != test.wait {
			t.Errorf("%v: %s, want %s", test.minutesAgo, wait, test.wait)
		}
	}
}

// The server's answers, each as what the page can say of it. Only one that is no answer is an error, so a log that the
// server has and can't be judged never reads as no connection, and no answer never as "unknown".
func TestWhatTheServerSaysOfAStartOver(t *testing.T) {
	world := newStartOverTestWorld(t)
	networkId := world.api.networkId
	token := testClientTokenOf(networkId, NewId())
	refusal := func(status int, code string) func(bearer string) (*http.Response, error) {
		return func(bearer string) (*http.Response, error) {
			return testApiAnswer(status, map[string]string{"error": "synthetic refusal", "code": code})
		}
	}
	bearers := []string{}
	ask := func(answer func(bearer string) (*http.Response, error)) (*SidecarStartOverAdmission, error) {
		t.Helper()
		world.api.stateLock.Lock()
		world.api.onProjection = func(bearer string) (*http.Response, error) {
			bearers = append(bearers, bearer)
			return answer(bearer)
		}
		world.api.stateLock.Unlock()
		return world.sidecar.StartOverAdmission(t.Context(), networkId, token, networkId)
	}
	before := backendSnapshot(t, world.backend)
	unknown := SidecarStartOverAdmission{By: SidecarAdmitterUnknown}
	local := refusal(http.StatusConflict, AclGateApiLocalStoreCode)
	for _, test := range []struct {
		name    string
		answer  func(bearer string) (*http.Response, error)
		answers bool
	}{
		{name: "no network", answer: func(bearer string) (*http.Response, error) { return nil, errors.New("synthetic: no route") }, answers: false},
		{name: "a page that isn't the server's", answer: func(bearer string) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("<html>"))}, nil
		}, answers: false},
		{name: "an old token", answer: refusal(http.StatusUnauthorized, "unauthorized"), answers: false},
		{name: "too many asks", answer: refusal(http.StatusTooManyRequests, "rate_limited"), answers: false},
		{name: "a server that fails", answer: refusal(http.StatusBadGateway, ""), answers: false},
		{name: "no log", answer: refusal(http.StatusNotFound, "not_found"), answers: true},
		{name: "a refusal", answer: refusal(http.StatusForbidden, "forbidden"), answers: true},
		{name: "an empty log", answer: func(bearer string) (*http.Response, error) {
			return testApiAnswer(http.StatusOK, &sidecarConfigProjectionReply{})
		}, answers: true},
		{name: "a store elsewhere", answer: local, answers: true},
	} {
		admission, err := ask(test.answer)
		if (err == nil) != test.answers || (admission != nil) != test.answers || admission != nil && *admission != unknown {
			t.Errorf("%s: %+v, %v", test.name, admission, err)
		}
	}
	for _, bearer := range bearers {
		if bearer != token {
			t.Error("an ask with another token than the app's own")
		}
	}

	// the network's store lies here (Community), under the directory of an instance on the plain backend, as a host's is
	world.close(t)
	world.instance = newInstanceOn(t, world.backend.osStoreBackend, world.keyStore)
	if err := world.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	world.sidecar = world.newSidecar(t, &networkId, world.api)
	stateDirectory := world.sidecar.storageStateDirectory()
	if stateDirectory == "" {
		t.Fatal("the instance has no directory")
	}
	if err := os.MkdirAll(EnclaveDataDiskStoreDirectory(stateDirectory, networkId), 0o700); err != nil {
		t.Fatal(err)
	}
	if admission, err := ask(local); err != nil || *admission != (SidecarStartOverAdmission{By: SidecarAdmitterItself}) {
		t.Errorf("this device's own store: %+v, %v", admission, err)
	}

	// another network's sign-in, and none, ask nothing
	asked := len(bearers)
	_, err := world.sidecar.StartOverAdmission(t.Context(), NewId(), token, networkId)
	requireError(t, err, ErrSidecarOtherMember)
	_, err = world.sidecar.StartOverAdmission(t.Context(), networkId, "", networkId)
	requireError(t, err, ErrSidecarClosed)
	if len(bearers) != asked {
		t.Error("the server was asked")
	}
	requireSameBackend(t, before, world.backend)
}

// What the page says is lost, and that nothing is once this network started over. Reading it writes nothing.
func TestWhatIsLostHere(t *testing.T) {
	world := newStartOverTestWorld(t)
	require := func(name string, want SidecarLostKeys) {
		t.Helper()
		before := backendSnapshot(t, world.backend)
		if lost, ok := world.sidecar.LostKeys(); !ok || *lost != want {
			t.Errorf("%s: %+v, %t", name, lost, ok)
		}
		requireSameBackend(t, before, world.backend)
	}
	// its keychain.wrap is gone, and with it the copy that a code opens
	require("one network's keys", SidecarLostKeys{SidecarId: world.oldSidecarId})

	world.close(t)
	if err := writeBackendFile(world.backend, keychainWrapPath(world.api.networkId), world.keychainWrap); err != nil {
		t.Fatal(err)
	}
	world.keyStore.lose()
	world.instance = newInstanceOn(t, world.backend, world.keyStore)
	requireError(t, world.instance.Unlock(nil), ErrSidecarKeystoreLost)
	world.sidecar = world.newSidecar(t, &world.api.networkId, world.api)
	awaitSidecarStatus(t, world.sidecar, startOverTestLost)
	require("the key store's key", SidecarLostKeys{SidecarId: world.oldSidecarId, PassOpens: true, OtherNetworkCount: 1, OtherPass: true})

	world.confirm(t)
	if lost, ok := world.sidecar.LostKeys(); ok {
		t.Errorf("after it started over: %+v", lost)
	}
}
