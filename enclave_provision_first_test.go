//go:build !ios_extension && !sidecar_http && !js

// An enclave's first start, against a broker that is a map in this test: its settings file is there before the broker is
// asked, so that a device which stops at any step leaves the person nothing they don't know of and can't start or remove,
// and a refusal takes it back. No machine is made and nothing is paid.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Where a device stops, by itself.
const (
	testFirstStopBeforeFile = "before its file is written"
	testFirstStopAfterFile  = "after its file is written"
	testFirstStopAsked      = "after the broker took the request"
	testFirstStopRefused    = "after the broker refused"
	testFirstStopTakenBack  = "after the file was taken back"
)

// What the broker does with a request.
const (
	testFirstTakes = "takes it"
	// it holds the start as failed, as without money or with no machine left
	testFirstRefuses = "refuses it"
	// it refuses before it holds anything
	testFirstForbids = "forbids it"
	// as many enclaves run as the plan has room for
	testFirstLimits = "is at its limit"
	// something before it answers, and it may still get the request
	testFirstGateway = "isn't reached"
	// it takes it, and the answer is lost
	testFirstLost = "answers in vain"
	// it answers with the failed start itself
	testFirstShowsFailed = "answers with a failed start"
)

// The panic of a device that stops.
type testFirstStop struct{}

// A sponsor's device with its launcher, over a vault and a broker that outlive it.
type testFirstStart struct {
	*testEnclaveLaunch
	t       *testing.T
	gate    *ComputePolicyGate
	keys    *protocol.EnclaveEvidenceAnswer
	does    string
	stopsAt string
	// the broker's newest incarnation of each enclave, and every request for one
	rooms map[string]*protocol.EnclaveView
	asked []uint64
	// runs as the machine's keys are read
	reading func()
	// the end of the image's profile
	expiresMs int64
}

// A clock on which every wait is over at once: a lost answer is asked for again until its step's time is up.
type testFirstClock struct {
	*mailReceiverTestClock
}

func (self *testFirstClock) After(timeout time.Duration) <-chan time.Time {
	fire := self.mailReceiverTestClock.After(timeout)
	self.Advance(timeout)
	return fire
}

func newTestFirstStart(t *testing.T) *testFirstStart {
	t.Helper()
	attest := newTestAttestGateWorld(t, false)
	attest.clock.Set(time.Date(2026, time.December, 3, 1, 0, 0, 0, time.UTC))
	attest.keep(t, testAttestTicketAt(t, attest.batch(t, testAttestSitting, 3, false), time.Date(2026, time.December, 3, 0, 0, 0, 0, time.UTC)))
	keys, _ := testEnclaveKeys(t)
	full := bridge.TestSigningKey("first-start-room").PublicKey()
	hash := bridge.SigningKeyHash(full)
	keys.IdentityPublicKey = hash[:]
	test := &testFirstStart{
		testEnclaveLaunch: newTestEnclaveLaunch(t, false), t: t, gate: attest.gate, does: testFirstTakes,
		keys: &protocol.EnclaveEvidenceAnswer{Keys: keys, IdentityPublicKey: full}, rooms: map[string]*protocol.EnclaveView{},
	}
	device := test.launch.device
	clock, ok := device.clock.(*mailReceiverTestClock)
	if !ok {
		t.Fatal("the launch's clock is another one")
	}
	device.clock = &testFirstClock{mailReceiverTestClock: clock}
	test.expiresMs = clock.Now().Add(time.Hour).UnixMilli()
	device.identity = &SidecarIdentity{NetworkId: test.net.networkId, SidecarId: test.net.sponsorDevice.sidecarId}
	test.vault.writer = test.net.sponsorDevice.sidecarId
	// the person approves on this device, which a removal asks of the store's own reading of the network too
	authority, err := test.launch.store.args.Authority()
	if err != nil {
		t.Fatal(err)
	}
	authority.(*testMemberConfigAuthority).approvalCapable[test.net.sponsorDevice.sidecarId] = true
	test.launch.store.args.Vault = func(Id) MemberHarnessConfigVault {
		return &testFirstVault{testEnclaveDirectory: test.vault, test: test}
	}
	t.Cleanup(device.InstallGate(test))
	test.boot()
	return test
}

// The device's program from its start: nothing that the last one held in memory is left.
func (self *testFirstStart) boot() {
	self.stopsAt = ""
	before := self.launch
	launch := &EnclaveLauncher{device: before.device, store: before.store, state: before.state, check: before.check, seal: before.seal}
	client := newTestEnclaveClientOffering(self.t, testEnclaveShapes{{ShapeId: "cpu-1", Provider: EnclaveProviderCathedral, HourNanoUsd: self.quote.HourNanoUsd}}, self.serve)
	admitter, err := NewEnclaveAdmitter(&EnclaveAdmitterArgs{Sidecar: before.device, State: before.state})
	if err != nil {
		self.t.Fatal(err)
	}
	launch.host = &EnclaveProvisioner{
		EnclaveProvisionSource: &testFirstSource{testEnclaveLaunch: self.testEnclaveLaunch, client: client, expiresMs: self.expiresMs}, device: before.device, client: client,
		store: before.store, admitter: admitter, gate: self.gate, verifier: &EnclaveVerifier{formats: DefaultEnclaveFormatSettings(), supportLog: SupportLogOrNone(nil)},
	}
	client.launch = launch
	before.device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		{registration: &sidecarComputeRegistration{name: enclaveClientComponentName}, component: client},
	}})
	self.launch = launch
}

// Starts the enclave that spec names as a person's confirmed act, and answers whether the device stopped on the way.
func (self *testFirstStart) start(spec EnclaveLaunchSpec) (stopped bool, err error) {
	self.t.Helper()
	review, err := self.launch.Plan(self.t.Context(), spec)
	if err != nil {
		self.t.Fatal("the terms", err)
	}
	defer func() {
		if caught := recover(); caught != nil {
			if _, ok := caught.(testFirstStop); !ok {
				panic(caught)
			}
			stopped = true
		}
	}()
	return false, self.launch.Launch(self.t.Context(), spec, *review, SidecarActConfirmed)
}

// Stops the device where the test says.
func (self *testFirstStart) at(place string) {
	if self.stopsAt == place {
		panic(testFirstStop{})
	}
}

// The approval's own key, as the approval gate gives it.
func (self *testFirstStart) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		return err
	}
	spend := &ApprovalSpend{ApprovalId: NewId(), Action: action.Canonical, Decisions: [][]byte{[]byte("approved")}}
	key := ApprovalEffectKey(spend.ApprovalId, stored.ActionId(spend.ApprovalId))
	ref, err := action.Effect.Run(withApprovalSpend(ctx, spend), key[:])
	if err == nil {
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
	}
	return err
}

// The broker, by its wire.
func (self *testFirstStart) serve(request *http.Request) (*http.Response, error) {
	refuse := func(status int, code string) (*http.Response, error) {
		return testEnclaveClientReply(status, computeServiceJsonContentType, []byte(`{"code":"`+code+`"}`)), nil
	}
	answer := func(message proto.Message) (*http.Response, error) {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
		if err != nil {
			self.t.Fatal(err)
		}
		return testEnclaveClientReply(http.StatusOK, computeServiceProtobufContentType, body), nil
	}
	path, _ := strings.CutPrefix(request.URL.Path, enclavesPath)
	key, act, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if request.Method == http.MethodPost && (path == "" || act == "start") {
		return self.create(request, act == "start", refuse, answer)
	}
	room := self.rooms[key]
	if room == nil {
		return refuse(http.StatusNotFound, "not_found")
	}
	switch {
	case request.Method == http.MethodDelete:
		room.State = protocol.EnclaveState_ENCLAVE_STATE_DELETED
	case act == "stop":
		room.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	case act == "evidence":
		if self.reading == nil {
			return refuse(http.StatusServiceUnavailable, "unavailable")
		}
		self.reading()
		return answer(self.keys)
	}
	return answer(room)
}

// The broker's create and start.
func (self *testFirstStart) create(request *http.Request, start bool, refuse func(int, string) (*http.Response, error), answer func(proto.Message) (*http.Response, error)) (*http.Response, error) {
	raw, err := io.ReadAll(request.Body)
	if err != nil {
		self.t.Fatal(err)
	}
	body := &protocol.EnclaveCreateRequest{}
	if err := proto.Unmarshal(raw, body); err != nil {
		self.t.Fatal(err)
	}
	bootstrap, err := ParseEnclaveBootstrap(body.Bootstrap, DefaultEnclaveFormatSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	id, err := IdFromBytes(bootstrap.EnclaveId)
	if err != nil {
		self.t.Fatal(err)
	}
	// the file stands before anybody is asked, whatever comes of it
	if file := self.file(id); file == nil || !enclaveUnfinished(file) || file.Incarnations[len(file.Incarnations)-1].Incarnation != bootstrap.Incarnation {
		self.t.Fatalf("the broker is asked for a machine that no file names: %+v", file)
	}
	key := EvsKeyId(id)
	if held := self.rooms[key]; held != nil && bytes.Equal(held.BootstrapSha256, body.BootstrapSha256) {
		// the same start under its own key, whose answer was lost: one room, however often it is asked for
		if self.does == testFirstLost {
			return nil, errors.New("the connection was reset")
		}
		return answer(held)
	}
	self.asked = append(self.asked, bootstrap.Incarnation)
	if held := self.rooms[key]; start != (held != nil) || held != nil && held.Incarnation+1 != bootstrap.Incarnation {
		return refuse(http.StatusForbidden, "scope")
	}
	room := &protocol.EnclaveView{
		EnclaveId: id.Bytes(), Incarnation: bootstrap.Incarnation, State: protocol.EnclaveState_ENCLAVE_STATE_CREATING, Shape: body.Shape,
		Provider: EnclaveProviderCathedral, PricePerHour: uint64(self.quote.HourNanoUsd), Role: body.Role, BootstrapSha256: body.BootstrapSha256,
	}
	switch self.does {
	case testFirstForbids:
		self.at(testFirstStopRefused)
		return refuse(http.StatusForbidden, "scope")
	case testFirstLimits:
		return testEnclaveClientReply(http.StatusTooManyRequests, computeServiceJsonContentType, []byte(`{"code":"rate_limited","reason":"enclaves"}`)), nil
	case testFirstGateway:
		return testEnclaveClientReply(http.StatusBadGateway, "text/html", []byte("<html></html>")), nil
	case testFirstRefuses, testFirstShowsFailed:
		room.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
		self.rooms[key] = room
		self.at(testFirstStopRefused)
		if self.does == testFirstShowsFailed {
			return answer(room)
		}
		return refuse(http.StatusServiceUnavailable, "unavailable")
	}
	self.rooms[key] = room
	self.at(testFirstStopAsked)
	if self.does == testFirstLost {
		return nil, errors.New("the connection was reset")
	}
	return answer(room)
}

// The enclave's settings file as it stands, nil for none.
func (self *testFirstStart) file(id Id) *EnclaveSettingsFile {
	self.t.Helper()
	read, err := self.launch.store.Read(self.t.Context(), id)
	if err != nil {
		self.t.Fatal(err)
	}
	return read.File
}

// The one enclave that the person's list shows, zero for none. A machine of the broker's that no file names fails the test.
func (self *testFirstStart) listed() *EnclaveSummary {
	self.t.Helper()
	provisioner := self.launch.host.(*EnclaveProvisioner)
	cards, err := self.launch.store.summaries(self.t.Context(), "", "en", &testFirstInspector{client: provisioner.client}, nil, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if 1 < len(cards) {
		self.t.Fatalf("%d cards of one enclave", len(cards))
	}
	named := map[string]bool{}
	for _, card := range cards {
		named[EvsKeyId(card.EnclaveId)] = true
	}
	for key, room := range self.rooms {
		alive := room.State != protocol.EnclaveState_ENCLAVE_STATE_FAILED && room.State != protocol.EnclaveState_ENCLAVE_STATE_DELETED
		if alive && !named[key] {
			self.t.Error("the broker holds a machine that the person's list doesn't show")
		}
	}
	if len(cards) == 0 {
		return nil
	}
	return cards[0]
}

// Removes the enclave as its confirmed removal does, by the person's signed decision.
func (self *testFirstStart) remove(id Id) error {
	provisioner := self.launch.host.(*EnclaveProvisioner)
	lifecycle := &EnclaveLifecycle{
		Sidecar: self.launch.device, Store: self.launch.store, Keeper: &EnclaveKeeper{Store: self.launch.store, Clock: self.launch.device.clock},
		DecideRemoval: func(context.Context, []byte) (*bridge.Signed, error) { return &bridge.Signed{}, nil },
		Status: func(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) {
			status := EnclaveRemovalStatus{Known: true, Revoked: true, CardsRetired: true}
			view, err := provisioner.client.Get(ctx, target.EnclaveId)
			if err != nil && !enclaveRoomUnknown(err) {
				return EnclaveRemovalStatus{}, err
			}
			status.VmGone = err != nil || view.State == protocol.EnclaveState_ENCLAVE_STATE_DELETED
			status.Starting = err == nil && view.State == protocol.EnclaveState_ENCLAVE_STATE_CREATING
			return status, nil
		},
		Revoke: func(context.Context, EnclaveLifecycleTarget, []byte) error {
			self.t.Error("revoked an enclave that nothing was admitted to")
			return nil
		},
		Destroy: func(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
			return provisioner.deleteRoom(ctx, target)
		},
		Retire: func(context.Context, EnclaveLifecycleTarget, []byte) error { return nil },
	}
	unregister, err := lifecycle.RegisterRemoval()
	if err != nil {
		return err
	}
	defer unregister()
	review, err := lifecycle.ReviewChange(self.t.Context(), id, true)
	if err != nil {
		return err
	}
	return lifecycle.ConfirmChange(self.t.Context(), *review, SidecarActConfirmed)
}

// The room's own source: the test's price and approval, an image, and the broker's newest incarnation.
type testFirstSource struct {
	*testEnclaveLaunch
	EnclaveProvisionSource
	client    *EnclaveClient
	expiresMs int64
}

func (self *testFirstSource) Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error) {
	quote := self.quote
	quote.StoppedIncarnation = review.Incarnation - 1
	return quote, nil
}

func (self *testFirstSource) QuoteIndexer(ctx context.Context, networkId Id, reserveMonth bool) (EnclaveIndexerQuote, error) {
	return EnclaveIndexerQuote{}, ErrEnclaveIndexerUnavailable
}

func (self *testFirstSource) Decide(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
	return self.testEnclaveLaunch.Decide(ctx, canonical)
}

func (self *testFirstSource) RoomImage(ctx context.Context, review EnclaveLaunchReview) (EnclaveRoomImage, error) {
	return EnclaveRoomImage{Version: "1.0.0", PayloadRootSha256: [32]byte{1}, ProfileExpiresMs: self.expiresMs}, nil
}

func (self *testFirstSource) LatestIncarnation(ctx context.Context, enclaveId Id) (uint64, error) {
	return (&enclaveBrokerSource{view: self.client.Get}).LatestIncarnation(ctx, enclaveId)
}

// The broker's word on a card.
type testFirstInspector struct {
	client *EnclaveClient
}

func (self *testFirstInspector) InspectEnclave(ctx context.Context, enclaveId Id, incarnation uint64) (*EnclaveInspection, error) {
	view, err := self.client.Get(ctx, enclaveId)
	if enclaveRoomUnknown(err) || err == nil && view.Incarnation < incarnation {
		return nil, errors.Join(ErrEnclaveSettingsUnavailable, errEnclaveUnplaced)
	}
	if err != nil {
		return nil, err
	}
	return &EnclaveInspection{View: view}, nil
}

// The person's vault, whose directory lists what is in it, and in which a device may stop around a write.
type testFirstVault struct {
	*testEnclaveDirectory
	test *testFirstStart
}

func (self *testFirstVault) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	listing, err := self.testEnclaveVault.List(ctx, args)
	if err == nil {
		listing.HeadVersion = self.head
	}
	return listing, err
}

func (self *testFirstVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	first := !args.Writes[0].Remove && len(self.written) == 0
	if first {
		self.test.at(testFirstStopBeforeFile)
	}
	result, err := self.testEnclaveDirectory.WritePaths(ctx, args)
	if first {
		self.test.at(testFirstStopAfterFile)
	}
	if args.Writes[0].Remove {
		self.test.at(testFirstStopTakenBack)
	}
	return result, err
}

var testFirstSpec = EnclaveLaunchSpec{Provider: EnclaveProviderCathedral, Name: "studio", Shape: "cpu-1"}

// A device that stops at any step of an enclave's first start. What it leaves is in the person's list or nowhere, and from
// there both ways lead on: the start again, which asks for a number once, and the removal, which leaves nothing.
func TestEnclaveFirstStartStopsAtEachStep(t *testing.T) {
	for _, step := range []struct {
		stopsAt string
		does    string
		// what is left: the file, and the numbers that the broker was asked for
		file  bool
		asked int
		// the number that the start after it has
		next uint64
	}{
		{stopsAt: testFirstStopBeforeFile},
		{stopsAt: testFirstStopAfterFile, file: true, next: 1},
		{stopsAt: testFirstStopAsked, file: true, asked: 1, next: 2},
		{stopsAt: testFirstStopRefused, does: testFirstRefuses, file: true, asked: 1, next: 2},
		{stopsAt: testFirstStopRefused, does: testFirstForbids, file: true, asked: 1, next: 1},
		{stopsAt: testFirstStopTakenBack, does: testFirstRefuses, asked: 1},
	} {
		for _, then := range []string{"start", "remove"} {
			name := step.stopsAt + " " + step.does + ", then " + then
			t.Log(name)
			func() {
				test := newTestFirstStart(t)
				if step.does != "" {
					test.does = step.does
				}
				test.stopsAt = step.stopsAt
				if stopped, err := test.start(testFirstSpec); !stopped {
					t.Fatal(name+": the device didn't stop", err)
				}
				test.boot()
				test.does = testFirstTakes
				card := test.listed()
				if (card != nil) != step.file || len(test.asked) != step.asked {
					t.Fatalf("%s: left behind: %+v, asked %v", name, card, test.asked)
				}
				if card == nil {
					// nothing was made, and the name is free
					if _, err := test.start(testFirstSpec); test.listed() == nil {
						t.Fatal(name+": the same enclave can't be started afterwards", err)
					}
					return
				}
				if card.Name != testFirstSpec.Name || card.Incarnation != 1 || card.SidecarId != nil {
					t.Fatalf("%s: the card %+v", name, card)
				}
				// the broker gives up a machine that nobody goes on with, and until then the enclave isn't removed
				if room := test.rooms[EvsKeyId(card.EnclaveId)]; room != nil && room.State != protocol.EnclaveState_ENCLAVE_STATE_FAILED {
					if err := test.remove(card.EnclaveId); !errors.Is(err, ErrEnclaveLaunchPending) {
						t.Fatal(name+": the removal of an enclave whose machine is on its way", err)
					}
					room.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
				}
				if then == "remove" {
					if err := test.remove(card.EnclaveId); err != nil {
						t.Fatal(name+": it can't be removed", err)
					}
					if test.listed() != nil {
						t.Fatal(name + ": it is still listed")
					}
					return
				}
				asked := len(test.asked)
				if _, err := test.start(EnclaveLaunchSpec{Name: card.Name, StartId: card.EnclaveId}); err == nil || errors.Is(err, ErrSidecarEffectNotDone) {
					t.Fatal(name+": the broker wasn't asked again", err)
				}
				if len(test.asked) != asked+1 || test.asked[asked] != step.next {
					t.Fatalf("%s: asked for %v, the last of which should be %d", name, test.asked, step.next)
				}
				if again := test.listed(); again == nil || again.EnclaveId != card.EnclaveId || again.Incarnation != step.next {
					t.Fatalf("%s: listed after the second start: %+v", name, again)
				}
			}()
		}
	}
}

// The broker's no takes the file back, and only a no does: after a lost answer a machine may stand there.
func TestEnclaveFirstStartRefused(t *testing.T) {
	for _, test := range []struct {
		does string
		// whether the file stays
		stays bool
	}{
		{does: testFirstRefuses}, {does: testFirstForbids}, {does: testFirstShowsFailed},
		{does: testFirstGateway, stays: true}, {does: testFirstLost, stays: true},
	} {
		t.Log(test.does)
		{
			first := newTestFirstStart(t)
			first.does = test.does
			stopped, err := first.start(testFirstSpec)
			if stopped || err == nil || len(first.asked) != 1 {
				t.Fatal("the start", stopped, err, first.asked)
			}
			var refusal *ComputeServiceError
			if refused := test.does == testFirstRefuses || test.does == testFirstForbids; refused != errors.As(err, &refusal) {
				t.Error("the broker's own word is lost", err)
			}
			if card := first.listed(); (card != nil) != test.stays {
				t.Fatalf("listed: %+v", card)
			}
			if !test.stays {
				first.does = testFirstLost
				if _, _ = first.start(testFirstSpec); first.listed() == nil {
					t.Fatal("the name isn't free again")
				}
			}
		}
	}
}

// What the device refuses after the approval, before it asks the seller, was never a launch: without the policy's daily
// ticket nothing is asked for, no list shows an enclave that failed, and its name is free. One that the seller was asked
// for and that failed is in the list.
func TestEnclaveRefusedBeforeTheSellerIsAsked(t *testing.T) {
	test := newTestFirstStart(t)
	ticketed := test.gate
	unticketed := newTestAttestGateWorld(t, false)
	unticketed.clock.Set(time.Date(2026, time.December, 3, 1, 0, 0, 0, time.UTC))
	test.gate = unticketed.gate
	test.boot()
	var lapsed *ComputeRemoteLapsedError
	if stopped, err := test.start(testFirstSpec); stopped || !errors.As(err, &lapsed) || lapsed.Reason != ComputeRemoteLapseTicketUnavailable {
		t.Fatalf("a start without a ticket: %t, %v", stopped, err)
	}
	if card := test.listed(); card != nil || len(test.asked) != 0 {
		t.Fatalf("the seller was asked %d times, saved: %+v", len(test.asked), card)
	}
	if cards := test.launch.startCards(nil, ""); len(cards) != 0 {
		t.Fatalf("the list shows a launch that was never made: %+v", cards[0])
	}

	test.gate, test.does = ticketed, testFirstForbids
	test.boot()
	if stopped, err := test.start(testFirstSpec); stopped || err == nil || len(test.asked) != 1 {
		t.Fatalf("a start that the seller refuses: %t, %v, asked %d times", stopped, err, len(test.asked))
	}
	if cards := test.launch.startCards(nil, ""); len(cards) != 1 || cards[0].State != EnclaveStartFailed || cards[0].Name != testFirstSpec.Name {
		t.Fatalf("the list after the seller's refusal: %+v", cards)
	}
}

// A refusal takes back only a file that the same attempt made: one that stood in the person's list stays there.
func TestEnclaveFirstStartAgainRefusedStays(t *testing.T) {
	test := newTestFirstStart(t)
	test.stopsAt = testFirstStopAfterFile
	if stopped, err := test.start(testFirstSpec); !stopped {
		t.Fatal(err)
	}
	test.boot()
	id := test.listed().EnclaveId
	test.does = testFirstForbids
	if _, err := test.start(EnclaveLaunchSpec{Name: testFirstSpec.Name, StartId: id}); err == nil {
		t.Fatal("the broker forbade it")
	}
	if card := test.listed(); card == nil || card.EnclaveId != id {
		t.Fatalf("listed: %+v", card)
	}
}

// The broker's no to a later start, as at a plan's limit, takes back the entry that the attempt added: the stopped enclave
// reads as it did, its Start is there again and has the same number. A start that the broker holds, or may hold, keeps it.
func TestEnclaveLaterStartRefusedLeavesItsNumberFree(t *testing.T) {
	for _, test := range []struct {
		does string
		// whether the entry stays, and the number that the start after it has
		stays bool
		next  uint64
	}{
		{does: testFirstForbids, next: 2}, {does: testFirstLimits, next: 2},
		{does: testFirstRefuses, stays: true, next: 3}, {does: testFirstShowsFailed, stays: true, next: 3},
		{does: testFirstGateway, stays: true, next: 2}, {does: testFirstLost, stays: true, next: 3},
	} {
		later := newTestFirstStart(t)
		later.stopsAt = testFirstStopAsked
		if stopped, err := later.start(testFirstSpec); !stopped {
			t.Fatal(err)
		}
		later.boot()
		// the first incarnation ran, and the person stopped it
		id, store := later.listed().EnclaveId, later.launch.store
		read, err := store.Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		sidecarId := testConfigId("the first room")
		ran := read.File.Incarnations[0]
		ran.Step, ran.SidecarId = EnclaveStepRunning, &sidecarId
		if _, err := store.Write(t.Context(), read, read.File); err != nil {
			t.Fatal(err)
		}
		later.rooms[EvsKeyId(id)].State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
		before := later.file(id)
		again := EnclaveLaunchSpec{Name: testFirstSpec.Name, StartId: id}

		later.does = test.does
		if stopped, err := later.start(again); stopped || err == nil {
			t.Fatal(test.does+":", "the start", stopped, err)
		}
		after := later.file(id)
		if test.stays {
			if !enclaveUnfinished(after) || len(after.Incarnations) != 2 {
				t.Fatalf("%s: the settings lost a start that the broker may hold: %+v", test.does, after)
			}
		} else if !reflect.DeepEqual(after, before) {
			t.Fatalf("%s: the settings hold %+v, before %+v", test.does, after, before)
		} else if target, _, err := enclaveKeeperTarget(after, store.settings); err != nil || target != (EnclaveLifecycleTarget{EnclaveId: id, SidecarId: sidecarId, Incarnation: 1}) {
			t.Fatalf("%s: the stopped enclave reads as %+v, %v", test.does, target, err)
		}
		later.boot()
		later.does = testFirstLost
		if _, _ = later.start(again); later.asked[len(later.asked)-1] != test.next {
			t.Fatalf("%s: the start after it was asked for as %v, want %d", test.does, later.asked, test.next)
		}
	}
}

// A stopped enclave whose next start the broker refuses before it holds anything stands as it stood: its admitted
// incarnation is the newest, which its keeper and an import's page read, and the start is asked for again by its number.
// After a lost answer, or a start that the broker holds as failed, the settings keep it.
func TestEnclaveLaterStartRefused(t *testing.T) {
	for _, test := range []struct {
		does string
		// whether the start stays in the settings
		stays bool
	}{
		{does: testFirstLimits}, {does: testFirstForbids},
		{does: testFirstRefuses, stays: true}, {does: testFirstGateway, stays: true}, {does: testFirstLost, stays: true},
	} {
		t.Log(test.does)
		{
			later := newTestFirstStart(t)
			later.does = test.does
			file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
			file.Provider, file.Label, file.Shape, file.Keeper = EnclaveProviderCathedral, "", "cpu-1", nil
			admitted, guestId := file.Incarnations[0], testConfigId("the enclave's guest")
			admitted.SidecarId = &guestId
			data, err := MarshalEnclaveSettingsFile(file, later.launch.store.settings)
			if err != nil {
				t.Fatal(err)
			}
			writerId := later.net.sponsorDevice.sidecarId
			later.vault.save(t, writerId, file.EnclaveId, file.Name)
			later.vault.put(EnclaveSettingsPath(file.EnclaveId), writerId, data)
			hash := EnclaveBootstrapSha256(admitted.Bootstrap)
			later.rooms[EvsKeyId(file.EnclaveId)] = &protocol.EnclaveView{
				EnclaveId: file.EnclaveId.Bytes(), Incarnation: admitted.Incarnation, State: protocol.EnclaveState_ENCLAVE_STATE_STOPPED, Shape: file.Shape,
				Provider: file.Provider, PricePerHour: uint64(later.quote.HourNanoUsd), Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, BootstrapSha256: hash[:],
			}

			spec := EnclaveLaunchSpec{Name: file.Name, StartId: file.EnclaveId}
			stopped, err := later.start(spec)
			if stopped || err == nil || !slices.Equal(later.asked, []uint64{admitted.Incarnation + 1}) {
				t.Fatal("the start", stopped, err, later.asked)
			}
			if limited := new(EnclaveLimitError); (test.does == testFirstLimits) != errors.As(err, &limited) {
				t.Error("the broker's limit is lost", err)
			}
			target, _, err := enclaveKeeperTarget(later.file(file.EnclaveId), later.launch.store.settings)
			if test.stays {
				if err == nil || !enclaveUnfinished(later.file(file.EnclaveId)) {
					t.Fatalf("the settings forgot a start that may stand: %+v", target)
				}
				continue
			}
			if err != nil || target != (EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, Incarnation: admitted.Incarnation, SidecarId: guestId}) {
				t.Fatal("the enclave isn't as it stood", target, err)
			}
			if _, err := later.start(spec); err == nil || !slices.Equal(later.asked, []uint64{admitted.Incarnation + 1, admitted.Incarnation + 1}) {
				t.Fatal("the start again", err, later.asked)
			}
		}
	}
}

// The enclave's settings go while its machine comes up, by another device of the person's: nothing is admitted for it. Its
// removal itself waits for that machine.
func TestEnclaveFirstStartRemovedMeanwhile(t *testing.T) {
	test := newTestFirstStart(t)
	test.reading = func() {
		id := test.listed().EnclaveId
		if err := test.remove(id); !errors.Is(err, ErrEnclaveLaunchPending) {
			t.Fatal("the removal of an enclave whose machine comes up", err)
		}
		read, err := test.launch.store.Read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := test.launch.store.Remove(t.Context(), read); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := test.start(testFirstSpec); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatal("the start of a removed enclave", err)
	}
	if card := test.listed(); card != nil {
		t.Fatalf("left behind: %+v", card)
	}
}

// The card of a start under way says so before the broker has an answer, and one that the broker never took says that it
// failed once it can't be under way any more.
func TestEnclaveFirstStartCard(t *testing.T) {
	test := newTestFirstStart(t)
	test.stopsAt = testFirstStopAfterFile
	if stopped, err := test.start(testFirstSpec); !stopped {
		t.Fatal(err)
	}
	cards := []*EnclaveSummary{test.listed()}
	if cards[0].State != "unavailable" {
		t.Fatal("an unanswered card", cards[0].State)
	}
	if starts := test.launch.startCards(cards, ""); len(starts) != 0 || cards[0].State != EnclaveStartCreating {
		t.Fatal("a start of this device", len(starts), cards[0].State)
	}
	test.boot()
	settings, card := test.launch.store.settings, test.listed()
	savedMs := test.file(card.EnclaveId).Incarnations[0].StepMs
	card.giveUp(savedMs+settings.AttestingTimeout.Milliseconds()-1, settings)
	if card.State != "unavailable" {
		t.Fatal("given up too early", card.State)
	}
	card.giveUp(savedMs+settings.AttestingTimeout.Milliseconds(), settings)
	if card.State != "failed" {
		t.Fatal("still shown as unknown", card.State)
	}
	// one that the broker holds is never given up by its age
	test.does = testFirstTakes
	if _, err := test.start(EnclaveLaunchSpec{Name: card.Name, StartId: card.EnclaveId}); err == nil {
		t.Fatal("no machine shows its keys here")
	}
	for _, room := range test.rooms {
		room.State = protocol.EnclaveState_ENCLAVE_STATE_ATTESTING
	}
	held := test.listed()
	held.giveUp(savedMs+time.Hour.Milliseconds()*24, settings)
	if held.State != "attesting" {
		t.Fatal("a machine that comes up is shown as", held.State)
	}
}
