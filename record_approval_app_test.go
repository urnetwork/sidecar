//go:build !ios_extension && !sidecar_http

// MCP-M8-01: §16.6's host table for apps on the approver tests' world (record_approval_decide_test.go): an app in local
// mode signs others' requests by device and its own by presence; a remote-mode desktop app signs other sidecars' by
// device and approves its daemon's own on no word of the app's, whatever check it is given (D-SDK-9); an app host
// lists a template with deny alone; a page Worker, a quick burner and a tagged sidecar list and sign nothing on any
// host; an installed approver log stands in for the record's. Then the phone's approval part on a fake leaser: it
// leases each approval log, raises approval_pending once for each request newly waiting, renews a lease at its age and
// reads a lapsed one's log again, releases nothing at Close, and on a device that is not approval-capable leases and
// raises nothing.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §16.6's host table, row by row: the channel each host signs another sidecar's request and its own on.
func TestApprovalHostChannelTable(t *testing.T) {
	device := protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE
	presence := protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE
	none := protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED
	for _, row := range []struct {
		host   ApprovalHost
		others protocol.ApprovalChannel
		own    protocol.ApprovalChannel
	}{
		{host: ApprovalHostDaemon, others: device, own: presence},
		{host: ApprovalHostAppLocal, others: device, own: presence},
		{host: ApprovalHostAppRemote, others: device, own: none},
		// a host the table does not know signs nothing
		{host: ApprovalHost(99), others: none, own: none},
	} {
		if channel := ApprovalHostChannel(row.host, false); channel != row.others {
			t.Errorf("host %d, another's request: %s", row.host, channel)
		}
		if channel := ApprovalHostChannel(row.host, true); channel != row.own {
			t.Errorf("host %d, its own request: %s", row.host, channel)
		}
	}
}

// A desktop app in remote mode signs other sidecars' requests by device after the app's confirmation. Its daemon's own
// request it approves on no word of the app's, with or without a presence check (D-SDK-9): here no policy is read, so no
// unlock approves it either (record_approval_unlock_test.go has that), and the app can only withdraw it. The same
// request on the daemon's own host takes presence.
func TestRemoteAppSignsNoOwnRequest(t *testing.T) {
	world := newTestApproverWorld(t)
	identity := world.sidecar.currentIdentity()
	own := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.7"), "")
	other := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	remote := world.approver.ForHost(ApprovalHostAppRemote)
	if remote.Host() != ApprovalHostAppRemote || world.approver.Host() != ApprovalHostDaemon {
		t.Fatalf("hosts %d and %d", remote.Host(), world.approver.Host())
	}
	items, err := remote.Pending(t.Context())
	if err != nil || len(items) != 2 {
		t.Fatalf("%d items, %v", len(items), err)
	}
	for _, item := range items {
		switch item.ApprovalId {
		case own.ApprovalId():
			if item.Render == nil || item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_UNSPECIFIED || !slices.Equal(item.Decisions, []string{SidecarDecisionDeny}) || item.Review != "" {
				t.Errorf("the daemon's own request on the app: %+v", item)
			}
		case other.ApprovalId():
			if item.Channel != protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE || !slices.Equal(item.Decisions, []string{SidecarDecisionApprove, SidecarDecisionDeny}) {
				t.Errorf("another sidecar's request on the app: %+v", item)
			}
		}
	}
	key, keyId := addTestPresenceKey(t, world.authority)
	world.authority.stateLock.Lock()
	world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.memberId.Bytes()
	world.authority.stateLock.Unlock()
	seen := []byte{}
	check := testPresenceCheck(t, key, keyId, &seen)
	for _, given := range []SidecarPresenceCheck{nil, check} {
		err := remote.Decide(t.Context(), own.ApprovalId(), testShownApproval(own), SidecarActConfirmed, given)
		if !errors.Is(err, ErrApprovalRemoteOwnRequest) || !errors.Is(err, ErrSidecarApprovalNotEligible) {
			t.Errorf("the app decided its daemon's own request: %v", err)
		}
	}
	if err := remote.Decide(t.Context(), own.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: own.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Errorf("the app withdrew its daemon's own request: %v", err)
	}
	if world.decisionCount() != 0 || len(world.log.cancels) != 1 || len(seen) != 0 {
		t.Fatalf("%d decisions and %d cancels filed, presence asked over %d bytes", world.decisionCount(), len(world.log.cancels), len(seen))
	}
	// an unconfirmed call signs nothing on the app's path either
	if err := remote.Decide(t.Context(), other.ApprovalId(), testShownApproval(other), SidecarActUnconfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("an unconfirmed decision: %v", err)
	}
	if err := remote.Decide(t.Context(), other.ApprovalId(), testShownApproval(other), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	decision := world.lastDecision()
	if decision.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE) || !decision.Binds(other) {
		t.Errorf("the app's decision: %+v", decision.Decision)
	}
	if err := decision.Verify(bridge.SignedKeyAlgSigning, identity.IdentityPublicKey); err != nil {
		t.Errorf("the app's decision does not verify under the daemon's identity key: %v", err)
	}
	// twin: the daemon's own host signs the same own request by presence
	if err := world.approver.Decide(t.Context(), own.ApprovalId(), testShownApproval(own), SidecarActConfirmed, check); err != nil {
		t.Fatal(err)
	}
	if channel := world.lastDecision().Decision.GetChannel(); channel != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) {
		t.Errorf("the daemon's own decision's channel %d", channel)
	}
}

// ur.io approves what the browser filed itself on the page it was started on, by the passkey. Another device's request
// is refused there, whoever names it: this device's key alone would answer it.
func TestOwnRequestDecisionRefusesAnothersRequest(t *testing.T) {
	world := newTestApproverWorld(t)
	identity := world.sidecar.currentIdentity()
	local := world.approver.ForHost(ApprovalHostAppLocal)
	own := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.7"), "")
	other := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	key, keyId := addTestPresenceKey(t, world.authority)
	world.authority.stateLock.Lock()
	world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.memberId.Bytes()
	world.authority.stateLock.Unlock()
	seen := []byte{}
	check := testPresenceCheck(t, key, keyId, &seen)
	for _, given := range []SidecarPresenceCheck{nil, check} {
		decision := testShownApproval(other)
		decision.OwnRequest = true
		if err := local.Decide(t.Context(), other.ApprovalId(), decision, SidecarActConfirmed, given); !errors.Is(err, ErrSidecarApprovalNotEligible) {
			t.Errorf("another device's request: %v", err)
		}
	}
	if world.decisionCount() != 0 || len(seen) != 0 {
		t.Fatalf("%d decisions filed, presence asked over %d bytes", world.decisionCount(), len(seen))
	}
	decision := testShownApproval(own)
	decision.OwnRequest = true
	if err := local.Decide(t.Context(), own.ApprovalId(), decision, SidecarActConfirmed, check); err != nil {
		t.Fatal(err)
	}
	if world.decisionCount() != 1 || len(seen) == 0 {
		t.Fatalf("%d decisions filed, presence asked over %d bytes", world.decisionCount(), len(seen))
	}
}

// An iOS or Android app in local mode signs another sidecar's request by device and its own by presence through the
// app's check over the decision's §6.9 bytes; with no check, or a check the person refused, its own request signs
// nothing.
func TestLocalAppSignsOwnByPresenceOthersByDevice(t *testing.T) {
	world := newTestApproverWorld(t)
	identity := world.sidecar.currentIdentity()
	local := world.approver.ForHost(ApprovalHostAppLocal)
	own := world.put(identity.SidecarId, testApproverDnsSet(t, "198.51.100.7"), "")
	other := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	refused := func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		return nil, errors.New("the person said no")
	}
	if err := local.Decide(t.Context(), own.ApprovalId(), testShownApproval(own), SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalOwnRequest) {
		t.Errorf("its own request with no presence signer: %v", err)
	}
	if err := local.Decide(t.Context(), own.ApprovalId(), testShownApproval(own), SidecarActConfirmed, refused); !errors.Is(err, ErrSidecarActPresence) {
		t.Errorf("its own request on a refused check: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	key, keyId := addTestPresenceKey(t, world.authority)
	world.authority.stateLock.Lock()
	world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.memberId.Bytes()
	row := proto.Clone(world.authority.liveKeys[len(world.authority.liveKeys)-1]).(*bridge.KeyRow)
	world.authority.stateLock.Unlock()
	seen := []byte{}
	if err := local.Decide(t.Context(), own.ApprovalId(), testShownApproval(own), SidecarActConfirmed, testPresenceCheck(t, key, keyId, &seen)); err != nil {
		t.Fatal(err)
	}
	decision := world.lastDecision()
	if decision.Decision.GetChannel() != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE) {
		t.Errorf("its own decision's channel %d", decision.Decision.GetChannel())
	}
	err := VerifyPresenceSigned(decision.Signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, identity.IdentityPublicKey, row)
	if err != nil {
		t.Errorf("the presence decision does not verify: %v", err)
	}
	// the check saw the act of the decision alone, the device's (D-MCP-43)
	root, err := bridge.PresenceActRoot([][sha256.Size]byte{
		bridge.SignedBytesSha256(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, decision.Signed.GetBody()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := bridge.PresenceActBytes(identity.SidecarId.Bytes(), 1, root); !bytes.Equal(seen, want) {
		t.Errorf("the check saw %x, not the decision's act of one", seen)
	}
	if err := local.Decide(t.Context(), other.ApprovalId(), testShownApproval(other), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if channel := world.lastDecision().Decision.GetChannel(); channel != uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE) {
		t.Errorf("another's decision's channel %d", channel)
	}
}

// An app's Decide carries no uses, so an app host lists a template whose request names no count, a version-1
// template's, with deny alone and refuses its approval, nothing filed, while ur approve on the daemon approves it with
// 2 or more. A version-2 template, whose request names its count, an app approves as shown
// (TestAppHostApprovesATemplateAsRequested).
func TestAppHostTemplateTakesDenyAlone(t *testing.T) {
	world := newTestApproverWorld(t)
	template, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionDnsSet), DnsName: "app.example", DnsType: "A", DnsValue: "198.51.100.7", DnsTtl: 300, Scope: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := world.put(world.requesterId, template, "")
	for _, host := range []ApprovalHost{ApprovalHostAppLocal, ApprovalHostAppRemote} {
		approver := world.approver.ForHost(host)
		items, err := approver.Pending(t.Context())
		if err != nil || len(items) != 1 || !slices.Equal(items[0].Decisions, []string{SidecarDecisionDeny}) {
			t.Fatalf("host %d lists %+v, %v", host, items, err)
		}
		for _, uses := range []uint32{0, 2} {
			err := approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex(), Uses: uses}, SidecarActConfirmed, nil)
			if !errors.Is(err, ErrSidecarApprovalDecision) {
				t.Errorf("host %d approved a template with uses %d: %v", host, uses, err)
			}
		}
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	if err := world.approver.ForHost(ApprovalHostAppLocal).Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionDeny, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	// twin: the daemon's host approves it with uses
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex(), Uses: 2}, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if uses := world.lastDecision().Decision.GetUses(); uses != 2 {
		t.Errorf("the daemon's template approval has %d uses", uses)
	}
}

// A page Worker (read_only), a quick burner (ephemeral) and a tagged sidecar list and sign nothing on any host
// (D-MCP-14); the twin, an untagged consented device, lists the request on each.
func TestNoAppHostOfANonCapableDeviceSigns(t *testing.T) {
	world := newTestApproverWorld(t)
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	identity := world.sidecar.currentIdentity()
	hosts := []ApprovalHost{ApprovalHostDaemon, ApprovalHostAppLocal, ApprovalHostAppRemote}
	for _, device := range []struct {
		name string
		set  func(admission *AclSidecar)
	}{
		{name: "a page Worker", set: func(admission *AclSidecar) {
			admission.Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
		}},
		{name: "a quick burner", set: func(admission *AclSidecar) { admission.Ephemeral = true }},
		{name: "a tagged sidecar", set: func(admission *AclSidecar) { admission.TagIds = []Id{NewId()} }},
	} {
		world.authority.stateLock.Lock()
		admission := world.authority.sidecars[identity.SidecarId]
		saved := *admission
		savedRow := proto.Clone(admission.Row).(*bridge.SidecarRow)
		device.set(admission)
		world.authority.stateLock.Unlock()
		for _, host := range hosts {
			approver := world.approver.ForHost(host)
			if items, err := approver.Pending(t.Context()); err != nil || len(items) != 0 {
				t.Errorf("%s on host %d lists %d, %v", device.name, host, len(items), err)
			}
			if err := approver.Decide(t.Context(), request.ApprovalId(), &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: request.Sha256Hex()}, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarApprovalNotEligible) {
				t.Errorf("%s on host %d decided: %v", device.name, host, err)
			}
		}
		world.authority.stateLock.Lock()
		*admission = saved
		admission.Row = savedRow
		world.authority.stateLock.Unlock()
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	for _, host := range hosts {
		if items, err := world.approver.ForHost(host).Pending(t.Context()); err != nil || len(items) != 1 {
			t.Errorf("the consented device on host %d lists %d, %v", host, len(items), err)
		}
	}
}

// An installed approver log is what Sidecar.ApprovalApprover reads, until its removal; a removal another install
// replaced removes nothing.
func TestInstalledApproverLogStandsInForTheRecord(t *testing.T) {
	world := newTestApproverWorld(t)
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	remove := world.sidecar.InstallApproverLog(world.log)
	approver, err := world.sidecar.ApprovalApprover()
	if err != nil {
		t.Fatal(err)
	}
	items, err := approver.Pending(t.Context())
	if err != nil || len(items) != 1 || items[0].ApprovalId != request.ApprovalId() {
		t.Fatalf("the installed log lists %+v, %v", items, err)
	}
	other := &testApproverLog{}
	removeOther := world.sidecar.InstallApproverLog(other)
	remove()
	if world.sidecar.installedApproverLog() != other {
		t.Fatal("a stale removal removed the newer log")
	}
	removeOther()
	if world.sidecar.installedApproverLog() != nil {
		t.Fatal("the log stayed installed")
	}
}

// A fake leaser: each lease, its callbacks and its renewals, the leases standing at evs that no process holds, and
// what a commit under a lease hints.
type testApprovalPhoneLeaser struct {
	stateLock sync.Mutex
	// the lease count each lease took, renewals included, and the callbacks live on each
	leaseCalls   map[ApprovalPhoneLease]int
	callbacks    map[ApprovalPhoneLease]map[int]func(lease ApprovalPhoneLease)
	nextCallback int
	releases     int
	// leases evs holds that no callback of this process holds, as an earlier process left them, and those dropped
	standing []ApprovalPhoneLease
	dropped  []ApprovalPhoneLease
	// refuses every lease while set
	refuse bool
}

func newTestApprovalPhoneLeaser() *testApprovalPhoneLeaser {
	return &testApprovalPhoneLeaser{
		leaseCalls: map[ApprovalPhoneLease]int{},
		callbacks:  map[ApprovalPhoneLease]map[int]func(lease ApprovalPhoneLease){},
	}
}

func (self *testApprovalPhoneLeaser) Lease(lease ApprovalPhoneLease, callback func(lease ApprovalPhoneLease)) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuse {
		return nil, errors.New("evs is unreachable")
	}
	self.leaseCalls[lease] += 1
	if self.callbacks[lease] == nil {
		self.callbacks[lease] = map[int]func(lease ApprovalPhoneLease){}
	}
	self.standing = slices.DeleteFunc(self.standing, func(standing ApprovalPhoneLease) bool { return standing == lease })
	self.nextCallback += 1
	callbackId := self.nextCallback
	self.callbacks[lease][callbackId] = callback
	var once sync.Once
	return func() {
		once.Do(func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.callbacks[lease], callbackId)
			self.releases += 1
		})
	}, nil
}

func (self *testApprovalPhoneLeaser) Standing(repoId Id) ([]ApprovalPhoneLease, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	standing := []ApprovalPhoneLease{}
	for _, lease := range self.standing {
		if lease.RepoId == repoId {
			standing = append(standing, lease)
		}
	}
	return standing, nil
}

func (self *testApprovalPhoneLeaser) Drop(lease ApprovalPhoneLease) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.standing = slices.DeleteFunc(self.standing, func(standing ApprovalPhoneLease) bool { return standing == lease })
	self.dropped = append(self.dropped, lease)
	return nil
}

// A commit under lease: each live callback, with no lock held.
func (self *testApprovalPhoneLeaser) commit(lease ApprovalPhoneLease) {
	callbacks := func() []func(lease ApprovalPhoneLease) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		callbacks := []func(lease ApprovalPhoneLease){}
		for _, callback := range self.callbacks[lease] {
			callbacks = append(callbacks, callback)
		}
		return callbacks
	}()
	for _, callback := range callbacks {
		callback(lease)
	}
}

func (self *testApprovalPhoneLeaser) counts(lease ApprovalPhoneLease) (int, int, int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leaseCalls[lease], len(self.callbacks[lease]), self.releases
}

// The approver world's vault as a phone follows it.
func testApprovalPhoneVaultLogs(world *testApproverWorld) func() ([]ApprovalPhoneLog, error) {
	return func() ([]ApprovalPhoneLog, error) {
		return []ApprovalPhoneLog{{LogId: world.vaultId, Vault: true}}, nil
	}
}

// The approver world's sidecar as a phone: the world's log installed as its approver log, its phone part bound over
// leaser, leasing the world's vault's notices, each hint counted.
func newTestApprovalPhone(t *testing.T, world *testApproverWorld, leaser *testApprovalPhoneLeaser) (*ApprovalPhone, *alarmTestEvents, *int) {
	t.Helper()
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	events := &alarmTestEvents{}
	t.Cleanup(world.sidecar.AddEventCallback(events.add))
	hints := 0
	var hintLock sync.Mutex
	phone, err := world.sidecar.BindApprovalPhone(&ApprovalPhoneArgs{
		Leaser: leaser,
		Logs:   testApprovalPhoneVaultLogs(world),
		Hinted: func() {
			hintLock.Lock()
			defer hintLock.Unlock()
			hints += 1
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(phone.Close)
	return phone, events, &hints
}

// A phone leases its vault's a/ notices at its first resync, never the vault whole; a request's notice hints it and,
// at the resync the hint cues, raises approval_pending once with the request's ids; a second resync raises nothing
// more; a second request raises once more; a request decided elsewhere leaves the pending list.
func TestPhoneLeasesItsApprovalLogAndRaisesOnce(t *testing.T) {
	world := newTestApproverWorld(t)
	leaser := newTestApprovalPhoneLeaser()
	phone, events, hints := newTestApprovalPhone(t, world, leaser)
	notices := approvalPhoneNoticeLease(world.vaultId)
	if world.sidecar.ApprovalPhone() != phone {
		t.Fatal("the sidecar does not hold its phone part")
	}
	resynced, err := phone.Resync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if resynced.LeasesTaken != 1 || !slices.Equal(resynced.Leased, []ApprovalPhoneLease{notices}) || len(resynced.Pending) != 0 || len(resynced.Raised) != 0 ||
		!slices.Equal(resynced.Due, []ApprovalPhoneLease{notices}) {
		t.Fatalf("the first resync: %+v", resynced)
	}
	if notices.Prefix != "a/" || notices.EveryRef || notices.Ref != "" {
		t.Fatalf("the notice lease: %+v", notices)
	}
	first := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	// a session push of the vault commits under no lease the phone holds
	leaser.commit(ApprovalPhoneLease{RepoId: world.vaultId, EveryRef: true})
	if *hints != 0 {
		t.Fatalf("%d hints for a push under no lease", *hints)
	}
	leaser.commit(notices)
	if *hints != 1 {
		t.Fatalf("%d hints for one notice", *hints)
	}
	resynced, err = phone.Resync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(resynced.Raised, []Id{first.ApprovalId()}) || !slices.Equal(resynced.Due, []ApprovalPhoneLease{notices}) || resynced.LeasesTaken+resynced.LeasesRenewed != 0 {
		t.Fatalf("the hinted resync: %+v", resynced)
	}
	raised := events.of(SidecarEventApprovalPending)
	if len(raised) != 1 || *raised[0].ApprovalId != first.ApprovalId() || raised[0].SidecarId == nil || *raised[0].SidecarId != world.requesterId {
		t.Fatalf("approval_pending: %+v", raised)
	}
	if resynced, err := phone.Resync(t.Context()); err != nil || len(resynced.Raised) != 0 || len(resynced.Pending) != 1 {
		t.Fatalf("a second resync: %+v, %v", resynced, err)
	}
	second := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.8"), "")
	if resynced, err := phone.Resync(t.Context()); err != nil || !slices.Equal(resynced.Raised, []Id{second.ApprovalId()}) {
		t.Fatalf("a second request: %+v, %v", resynced, err)
	}
	if count := len(events.of(SidecarEventApprovalPending)); count != 2 {
		t.Fatalf("%d approval_pending events for two requests", count)
	}
	// decided elsewhere: the log no longer lists it as waiting
	world.log.stateLock.Lock()
	world.log.pending = slices.DeleteFunc(world.log.pending, func(waiting *RecordPendingApproval) bool {
		return waiting.Request.ApprovalId() == first.ApprovalId()
	})
	world.log.stateLock.Unlock()
	if resynced, err := phone.Resync(t.Context()); err != nil || !slices.Equal(resynced.Pending, []Id{second.ApprovalId()}) || len(resynced.Raised) != 0 {
		t.Fatalf("after a decision: %+v, %v", resynced, err)
	}
}

// A lease is renewed once ApprovalPhoneLeaseRenewAge old, the new one taken before the old goes, and one held past
// ApprovalPhoneLeaseExpiry had lapsed, so its lease is due; a lease evs refused is taken at the next resync.
func TestPhoneLeaseRenewsAtItsAgeAndLapses(t *testing.T) {
	world := newTestApproverWorld(t)
	leaser := newTestApprovalPhoneLeaser()
	phone, _, _ := newTestApprovalPhone(t, world, leaser)
	notices := approvalPhoneNoticeLease(world.vaultId)
	clock := world.sidecar.clock.(*identityTestClock)
	settings := world.sidecar.settings.Mcp

	leaser.refuse = true
	if resynced, err := phone.Resync(t.Context()); err != nil || resynced.LeasesTaken != 0 || len(resynced.Leased) != 0 {
		t.Fatalf("a refused lease: %+v, %v", resynced, err)
	}
	leaser.refuse = false
	if resynced, err := phone.Resync(t.Context()); err != nil || resynced.LeasesTaken != 1 {
		t.Fatalf("the lease taken at the next resync: %+v, %v", resynced, err)
	}
	clock.advance(settings.ApprovalPhoneLeaseRenewAge - time.Minute)
	if resynced, err := phone.Resync(t.Context()); err != nil || resynced.LeasesRenewed != 0 || len(resynced.Due) != 0 {
		t.Fatalf("a young lease: %+v, %v", resynced, err)
	}
	clock.advance(time.Minute)
	resynced, err := phone.Resync(t.Context())
	if err != nil || resynced.LeasesRenewed != 1 || len(resynced.Due) != 0 {
		t.Fatalf("a lease at its renewal age: %+v, %v", resynced, err)
	}
	if calls, live, releases := leaser.counts(notices); calls != 2 || live != 1 || releases != 1 {
		t.Fatalf("leases taken %d, live %d, released %d", calls, live, releases)
	}
	clock.advance(settings.ApprovalPhoneLeaseExpiry)
	if resynced, err := phone.Resync(t.Context()); err != nil || resynced.LeasesRenewed != 1 || !slices.Equal(resynced.Due, []ApprovalPhoneLease{notices}) {
		t.Fatalf("a lapsed lease: %+v, %v", resynced, err)
	}
}

// Close releases nothing, so evs keeps the lease and a closed app is still woken; the closed part neither resyncs nor
// cues the host, and the next process's part takes the lease again.
func TestPhoneCloseReleasesNothing(t *testing.T) {
	world := newTestApproverWorld(t)
	leaser := newTestApprovalPhoneLeaser()
	phone, _, hints := newTestApprovalPhone(t, world, leaser)
	notices := approvalPhoneNoticeLease(world.vaultId)
	if _, err := phone.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	phone.Close()
	if calls, live, releases := leaser.counts(notices); calls != 1 || live != 1 || releases != 0 {
		t.Fatalf("after Close: leases taken %d, live %d, released %d", calls, live, releases)
	}
	leaser.commit(notices)
	if *hints != 0 {
		t.Errorf("a closed part cued the host %d times", *hints)
	}
	if _, err := phone.Resync(t.Context()); !errors.Is(err, ErrApprovalPhoneClosed) {
		t.Errorf("a closed part resynced: %v", err)
	}
	if world.sidecar.ApprovalPhone() != nil {
		t.Error("the sidecar still holds a closed part")
	}
	next, err := world.sidecar.BindApprovalPhone(&ApprovalPhoneArgs{Leaser: leaser, Logs: testApprovalPhoneVaultLogs(world)})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if resynced, err := next.Resync(t.Context()); err != nil || resynced.LeasesTaken != 1 {
		t.Fatalf("the next process's part: %+v, %v", resynced, err)
	}
}

// A device that is no approval-capable device of its member, a page Worker here, leases nothing and raises nothing;
// one that becomes one releases what it held.
func TestNonCapablePhoneLeasesNothing(t *testing.T) {
	world := newTestApproverWorld(t)
	leaser := newTestApprovalPhoneLeaser()
	phone, events, _ := newTestApprovalPhone(t, world, leaser)
	world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	if resynced, err := phone.Resync(t.Context()); err != nil || len(resynced.Leased) != 1 || len(resynced.Raised) != 1 {
		t.Fatalf("the consented phone: %+v, %v", resynced, err)
	}
	identity := world.sidecar.currentIdentity()
	world.authority.stateLock.Lock()
	world.authority.sidecars[identity.SidecarId].Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	world.authority.stateLock.Unlock()
	resynced, err := phone.Resync(t.Context())
	if err != nil || len(resynced.Leased) != 0 || resynced.LeasesReleased != 1 || len(resynced.Pending) != 0 || len(resynced.Raised) != 0 {
		t.Fatalf("a read_only device: %+v, %v", resynced, err)
	}
	if count := len(events.of(SidecarEventApprovalPending)); count != 1 {
		t.Errorf("%d approval_pending events", count)
	}
}

// The approver world's log over a record whose member may have no vault yet: it counts the asks for one.
type testApproverVaultLog struct {
	*testApproverLog
	asks int
}

// Counts the ask.
func (self *testApproverVaultLog) AskVault() bool {
	self.asks += 1
	return true
}

// Each resync of a phone that decides its member's requests has the vault they go to made; a device that decides none
// asks for none.
func TestPhoneAsksForTheVaultItsRequestsWaitFor(t *testing.T) {
	world := newTestApproverWorld(t)
	phone, _, _ := newTestApprovalPhone(t, world, newTestApprovalPhoneLeaser())
	log := &testApproverVaultLog{testApproverLog: world.log}
	defer world.sidecar.InstallApproverLog(log)()
	if _, err := phone.Resync(t.Context()); err != nil || log.asks != 1 {
		t.Fatalf("the consented phone asked %d times, %v", log.asks, err)
	}
	identity := world.sidecar.currentIdentity()
	func() {
		world.authority.stateLock.Lock()
		defer world.authority.stateLock.Unlock()
		world.authority.sidecars[identity.SidecarId].Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	}()
	if _, err := phone.Resync(t.Context()); err != nil || log.asks != 1 {
		t.Fatalf("a read_only device asked %d times, %v", log.asks-1, err)
	}
}

// The app of a device that joins a store may look while the store still takes over, its admission already read from the
// log, so no entry would have it look again before ApprovalPhoneResyncInterval: the end of the change does.
func TestPhoneLooksAgainOnceItsStoreTookOver(t *testing.T) {
	local := newTestSidecar(t)
	looks := make(chan struct{}, 8)
	pending := memberReplicaJoinPending
	memberReplicaJoinPending = func(sidecar *Sidecar) bool {
		if sidecar != local {
			return pending != nil && pending(sidecar)
		}
		looks <- struct{}{}
		return true
	}
	defer func() { memberReplicaJoinPending = pending }()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		local.followApprovalNotices(ctx, &MemberReplica{ctx: ctx, running: local}, &ConfigClient{callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()})
	}()
	defer func() {
		cancel()
		<-done
	}()
	testAwait(t, looks, "the app's first look")
	for range 2 {
		local.memberReplicaChanged()
		testAwait(t, looks, "a look once the replica changed")
	}
}

// A whole-vault lease an older release left standing at evs is dropped at the phone's next renew, never renewed, while
// its own notice lease standing from an earlier process is taken again; the inbox prefixes the host names are leased
// beside the notices, and the team record, a log that is no vault, whole.
func TestPhoneDropsStandingWholeLogLeaseAndLeasesInboxes(t *testing.T) {
	world := newTestApproverWorld(t)
	leaser := newTestApprovalPhoneLeaser()
	whole := ApprovalPhoneLease{RepoId: world.vaultId, EveryRef: true}
	notices := approvalPhoneNoticeLease(world.vaultId)
	leaser.standing = []ApprovalPhoneLease{whole, notices}
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	teamRecordId := NewId()
	inbox := ApprovalPhoneLease{RepoId: NewId(), Prefix: "inbox/"}
	phone, err := world.sidecar.BindApprovalPhone(&ApprovalPhoneArgs{
		Leaser: leaser,
		Logs: func() ([]ApprovalPhoneLog, error) {
			return []ApprovalPhoneLog{{LogId: world.vaultId, Vault: true}, {LogId: teamRecordId}}, nil
		},
		Inboxes: func() ([]ApprovalPhoneLease, error) { return []ApprovalPhoneLease{inbox}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer phone.Close()
	resynced, err := phone.Resync(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	team := ApprovalPhoneLease{RepoId: teamRecordId, EveryRef: true}
	want := slices.SortedFunc(slices.Values([]ApprovalPhoneLease{notices, team, inbox}), approvalPhoneLeaseCmp)
	if resynced.LeasesTaken != 3 || resynced.LeasesDropped != 1 || !slices.Equal(resynced.Leased, want) {
		t.Fatalf("the first resync: %+v", resynced)
	}
	if !slices.Equal(leaser.dropped, []ApprovalPhoneLease{whole}) || leaser.leaseCalls[whole] != 0 {
		t.Fatalf("dropped %+v, the whole lease taken %d times", leaser.dropped, leaser.leaseCalls[whole])
	}
	if resynced, err := phone.Resync(t.Context()); err != nil || resynced.LeasesDropped != 0 || resynced.LeasesTaken != 0 {
		t.Fatalf("a second resync: %+v, %v", resynced, err)
	}
}
