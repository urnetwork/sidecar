//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The first-list permission is scoped to the desktop and member, with stale, harness and unconfirmed acts refused.
func TestListenersDesktopConfirmationDoesNotTravelWithThePerson(t *testing.T) {
	store := testListenersLabelsStore(t)
	scope := listenersDesktopScope{networkId: testNetworkId, sidecarId: evsTestId("confirmed desktop"), memberId: evsTestId("member")}
	first, err := openListenersDesktopConfirmation(store, scope)
	if err != nil {
		t.Fatal(err)
	}
	old := sha256.Sum256([]byte("the previously shown desktop list"))
	current := sha256.Sum256([]byte("the current desktop list"))
	if err := first.confirm(old, current, SidecarActConfirmed, false); !errors.Is(err, errListenersDesktopConfirmation) {
		t.Fatalf("the first list was not bound to what the person saw: %v", err)
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := first.confirm(current, current, origin, false); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("first confirmation from origin %d: %v", origin, err)
		}
	}
	if err := first.confirm(current, current, SidecarActConfirmed, true); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("harness process confirmed the first list: %v", err)
	}
	if held, err := first.held(); err != nil || held {
		t.Fatalf("a refused act wrote a durable permission: %t, %v", held, err)
	}
	if err := first.confirm(current, current, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	reopened, err := openListenersDesktopConfirmation(store, scope)
	if err != nil {
		t.Fatal(err)
	}
	if held, err := reopened.held(); err != nil || !held {
		t.Fatalf("same desktop did not retain its permission: %t, %v", held, err)
	}
	for _, other := range []listenersDesktopScope{
		{networkId: scope.networkId, sidecarId: evsTestId("another desktop"), memberId: scope.memberId},
		{networkId: scope.networkId, sidecarId: scope.sidecarId, memberId: evsTestId("another member")},
		{networkId: evsTestId("another network"), sidecarId: scope.sidecarId, memberId: scope.memberId},
	} {
		check, err := openListenersDesktopConfirmation(store, other)
		if err != nil {
			t.Fatal(err)
		}
		if held, err := check.held(); err != nil || held {
			t.Fatalf("another desktop, member or network did not have a clean independent slot: %t, %v", held, err)
		}
		if err := check.confirm(current, current, SidecarActConfirmed, false); err != nil {
			t.Fatalf("a distinct scope could not independently confirm: %v", err)
		}
		if held, err := check.held(); err != nil || !held {
			t.Fatalf("the distinct scope lost its own confirmation: %t, %v", held, err)
		}
	}
	if held, err := reopened.held(); err != nil || !held {
		t.Fatalf("other network, member or device acts clobbered the first confirmation: %t, %v", held, err)
	}
}

// The host hook in isolation. No listener or transport dials a socket.
type listenersDesktopTestHook struct {
	stateLock   sync.Mutex
	listed      []ListenersListedPort
	generation  uint64
	changed     chan struct{}
	removeErr   error
	removeCount int
}

// The hook's whole set, only after the publisher's successful native write.
func (self *listenersDesktopTestHook) SetListed(listed *ListenersListedSet, generation uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if generation < self.generation {
		return nil
	}
	self.listed, self.generation = listed.Ports(), generation
	select {
	case self.changed <- struct{}{}:
	default:
	}
	return nil
}

// Immediate local withdrawal does no network I/O.
func (self *listenersDesktopTestHook) Remove(ports []ListenersListedPort) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeCount++
	if self.removeErr != nil {
		return self.removeErr
	}
	self.listed = slices.DeleteFunc(self.listed, func(port ListenersListedPort) bool {
		return slices.Contains(ports, port)
	})
	return nil
}

// The physical hook's current installed ports and generation, independent of any publisher's memory.
func (self *listenersDesktopTestHook) ListedPorts() ([]ListenersListedPort, uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.listed), self.generation
}

// Changes only what the physical removal will answer, under the hook's lock.
func (self *listenersDesktopTestHook) refuseRemoval(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.removeErr = err
}

// Counts even failed physical removal attempts.
func (self *listenersDesktopTestHook) removals() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.removeCount
}

// An independent read of the physical port set.
func (self *listenersDesktopTestHook) ports() []ListenersListedPort {
	ports, _ := self.ListedPorts()
	return ports
}

// Only synthetic socket-table observations are passed to the native list builder.
func listenersDesktopTestDump(at time.Time, ports ...uint16) *ListenersInputs {
	dump := &ListenersDump{At: at}
	for _, port := range ports {
		dump.Sockets = append(dump.Sockets, &ListenersSocket{
			Protocol: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP,
			Port:     port, Bind: netip.IPv4Unspecified(), Owner: ListenersOwnerProgram, Program: "node",
		})
	}
	return &ListenersInputs{Dump: dump}
}

// The member-vault fixture reads admission from the same authority that supplies the EVS publisher's scope.
type listenersDesktopTestAuthority struct {
	view      GkmAuthView
	networkId Id
	memberId  Id
	vaultId   Id
}

// The signed repository writer and disclosure reader share this network.
func (self *listenersDesktopTestAuthority) listenersDisclosureNetworkId() Id {
	return self.networkId
}

// The exact sidecars and members that share the fixture's signed EVS admission state.
func (self *listenersDesktopTestAuthority) Member(sidecarId Id) (Id, bool) {
	row := self.view.SidecarRow(sidecarId)
	return configRowMember(row)
}

// The member's one harness config vault.
func (self *listenersDesktopTestAuthority) Vault(memberId Id) (Id, bool) {
	return self.vaultId, memberId == self.memberId
}

// The member's devices, never a different member's or a read-only device.
func (self *listenersDesktopTestAuthority) ConfigWriter(sidecarId Id, memberId Id) bool {
	member, ok := self.Member(sidecarId)
	return ok && member == memberId && self.ApprovalCapable(sidecarId)
}

// No device of the fixture is ever removed.
func (self *listenersDesktopTestAuthority) FormerConfigWriter(sidecarId Id, memberId Id, authPosition uint64) bool {
	return false
}

// No device of the fixture is ever removed.
func (self *listenersDesktopTestAuthority) Removed(sidecarId Id) bool {
	return false
}

// Whether the fixture's admitted member can confirm an acknowledgment.
func (self *listenersDesktopTestAuthority) ApprovalCapable(sidecarId Id) bool {
	row := self.view.SidecarRow(sidecarId)
	return gkmRowStanding(row) && gkmRowMemberDevice(row) && !gkmRowReadOnly(row)
}

// No browser stands in this fixture, so no presence key is asked for.
func (self *listenersDesktopTestAuthority) Browser(sidecarId Id) bool {
	return false
}

func (self *listenersDesktopTestAuthority) PresenceKey(keyId []byte, sidecarId Id, memberId Id, at time.Time) *bridge.KeyRow {
	return nil
}

func (self *listenersDesktopTestAuthority) NetworkId() Id {
	return self.networkId
}

// Every device of the fixture is its member's own.
func (self *listenersDesktopTestAuthority) Unconsented(sidecarId Id, memberId Id) bool {
	return false
}

// A network identifier on a separate synthetic member-config authority, for an otherwise valid foreign ACK.
type listenersDesktopTestForeignAuthority struct {
	MemberHarnessConfigAuthority
	networkId Id
}

// The foreign member configuration's network.
func (self *listenersDesktopTestForeignAuthority) listenersDisclosureNetworkId() Id {
	return self.networkId
}

// The normal disclosure component over a local synthetic authenticated vault, not a substitute gate.
type listenersDesktopTestDisclosure struct {
	source    *testDisclosureSource
	registry  *ComputeDisclosureRegistry
	clock     *harnessTestClock
	acks      *ComputeDisclosureAcks
	authority *listenersDesktopTestAuthority
	vault     *testMemberConfigVault
}

// The real acknowledgment read from this exact sidecar/authority and its local synthetic vault transport.
func (self *listenersDesktopTestDisclosure) acksOf(
	t *testing.T, sidecarId Id, authority MemberHarnessConfigAuthority, vaultId Id, vault MemberHarnessConfigVault,
) *ComputeDisclosureAcks {
	t.Helper()
	store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self:      func() (Id, error) { return sidecarId, nil },
		Authority: func() (MemberHarnessConfigAuthority, error) { return authority, nil },
		Vault: func(repoId Id) MemberHarnessConfigVault {
			if repoId != vaultId {
				return nil
			}
			return vault
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	acks, err := NewComputeDisclosureAcks(&ComputeDisclosureAcksArgs{
		Store: func() (*MemberHarnessConfig, error) { return store, nil }, Registry: self.registry, Clock: self.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	return acks
}

// The same clock and registry for the acknowledgment the phone writes and each desktop reads.
func (self *listenersDesktopTestDisclosure) checkOf(t *testing.T, acks *ComputeDisclosureAcks) *ComputeDisclosureCheck {
	t.Helper()
	check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{Registry: self.registry, Acks: acks, Now: self.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return check
}

// The ordinary EVS signer and independent reader supplied by the dedicated repo's local signed test world.
func listenersDesktopTestWorld(t *testing.T) (*evsTestWriter, Id, *listenersDesktopTestDisclosure, listenersDesktopPublisherArgs) {
	t.Helper()
	writer, readerId := newListenersRepoEvsWriter(t)
	writerId := writer.world.signer.sidecarId
	phoneId, memberId := evsTestId("listeners same member phone"), evsTestId("listeners desktop member")
	writer.world.config.rows[writerId].MemberId = memberId.Bytes()
	writer.world.config.rows[phoneId] = &bridge.SidecarRow{SidecarId: phoneId.Bytes(), MemberId: memberId.Bytes(), AdmittedAt: 1}
	writer.server.know(ListenersFilePath(writerId))
	authority := &listenersDesktopTestAuthority{
		view: writer.world.config, networkId: writer.test.client.NetworkId(), memberId: memberId, vaultId: evsTestId("same member vault"),
	}
	disclosures := &listenersDesktopTestDisclosure{
		source: &testDisclosureSource{policy: testDisclosurePolicy(t)}, clock: newHarnessTestClock(),
		authority: authority, vault: &testMemberConfigVault{writer: phoneId},
	}
	disclosures.registry = newTestDisclosureRegistry(t, disclosures.source)
	if notice := disclosures.source.policy.Disclosure(listenersPublishDisclosureId); notice == nil || notice.Version != 1 {
		t.Fatal("the fixture requires the authored listeners notice")
	}
	disclosures.acks = disclosures.acksOf(t, phoneId, authority, authority.vaultId, disclosures.vault)
	desktopAcks := disclosures.acksOf(t, writerId, authority, authority.vaultId, disclosures.vault)
	return writer, readerId, disclosures, listenersDesktopPublisherArgs{
		repo: writer.repo, store: testListenersLabelsStore(t), disclosures: disclosures.checkOf(t, desktopAcks),
		policy: func(view GkmAuthView, id Id) (bool, error) {
			return view.SidecarRow(id) != nil, nil
		},
		hook: &listenersDesktopTestHook{changed: make(chan struct{}, 1)}, clock: disclosures.clock,
		config: DefaultListenersSettings(),
	}
}

// Reads with a separate admitted reader and checks the authenticated current, versionless own-slot provenance.
func listenersDesktopTestRead(t *testing.T, writer *evsTestWriter, readerId Id) *protocol.ListenersFile {
	t.Helper()
	reader := writer.world.reader(t, readerId)
	reader.client.EnableFormat2Reader()
	var contents bytes.Buffer
	writerId := writer.world.signer.sidecarId
	info, err := reader.client.Repo(writer.world.repoId).ReadHead(t.Context(), &EvsReadArgs{
		Path: ListenersFilePath(writerId), Fresh: true,
	}, &contents)
	if err != nil || info == nil || info.SignerSidecarId != writerId || info.PushId == (Id{}) ||
		info.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_VERSIONLESS) {
		t.Fatalf("the independent reader did not verify the latest signed inventory: %+v, %v", info, err)
	}
	file, err := ParseListenersFile(contents.Bytes(), writerId, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// No inventory leaks before both acts. A socket's disappearance withdraws the hook and discovery immediately,
// then an ordinary versionless write replaces the file. Consent withdrawal leaves only the signed withheld status.
func TestListenersDesktopPublisherKeepsConsentAndWithdraws(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	pub, err := newListenersDesktopPublisher(args)
	if err != nil {
		t.Fatal(err)
	}
	hook := args.hook.(*listenersDesktopTestHook)
	config := args.config
	step := func() {
		t.Helper()
		if _, err := pub.step(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	var lastPorts []uint16
	observe := func(ports ...uint16) {
		t.Helper()
		inputs := listenersDesktopTestDump(disclosure.clock.Now(), ports...)
		if err := pub.observe(inputs, false); err != nil {
			t.Fatal(err)
		}
		lastPorts = slices.Clone(ports)
	}
	afterInterval := func() {
		t.Helper()
		step()
		disclosure.clock.Advance(max(config.PublishDelay, config.PublishMinInterval))
		observe(lastPorts...)
		step()
		step()
	}
	withheld := func(reason protocol.ListenersWithheld) {
		t.Helper()
		file := listenersDesktopTestRead(t, writer, readerId)
		if file.GetWithheld() != reason || len(file.GetEntries()) != 0 || len(hook.ports()) != 0 ||
			len(pub.discoveryEntries()) != 0 {
			t.Fatalf("withheld state %s exposed an inventory or a live port: %v", reason, file)
		}
	}
	observe(3000)
	_, preview, err := pub.preview()
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.confirm(t.Context(), preview, SidecarActConfirmed, false); !errors.Is(err, ErrDisclosureRequired) {
		t.Fatalf("first confirmation accepted before personal consent: %v", err)
	}
	afterInterval()
	withheld(protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE)
	if err := disclosure.acks.Ack(t.Context(), testDisclosureConfirmed(listenersPublishDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	afterInterval()
	withheld(protocol.ListenersWithheld_LISTENERS_WITHHELD_DEVICE)
	observe(3000, 3001)
	if err := pub.confirm(t.Context(), preview, SidecarActConfirmed, false); !errors.Is(err, errListenersDesktopConfirmation) {
		t.Fatalf("changed inventory accepted the old preview: %v", err)
	}
	observe(3000)
	_, preview, err = pub.preview()
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.confirm(t.Context(), preview, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	// The next publisher takes the same durable desktop record. It receives discovery, not another confirmation.
	pub, err = newListenersDesktopPublisher(args)
	if err != nil {
		t.Fatal(err)
	}
	observe(3000)
	afterInterval()
	file := listenersDesktopTestRead(t, writer, readerId)
	if entries := file.GetEntries(); len(entries) != 1 || entries[0].GetPort() != 3000 ||
		entries[0].GetDesc() != "node" || len(hook.ports()) != 1 || len(pub.discoveryEntries()) != 1 {
		t.Fatalf("the durable permission did not lead to the native signed list: %v", file)
	}
	if err := pub.observe(nil, false); !errors.Is(err, ErrListenersNoDiscovery) || len(hook.ports()) != 1 {
		t.Fatal("a cut socket dump was mistaken for an empty one")
	}
	before, _ := writer.server.sentCounts()
	observe()
	stale := listenersDesktopTestDump(disclosure.clock.Now().Add(-config.PollInterval), 3000)
	if err := pub.observe(stale, false); err != nil {
		t.Fatal(err)
	}
	if after, _ := writer.server.sentCounts(); after != before || len(hook.ports()) != 0 || len(pub.discoveryEntries()) != 0 {
		t.Fatal("socket stop did not withdraw local reach and DNS before the next storage write")
	}
	afterInterval()
	file = listenersDesktopTestRead(t, writer, readerId)
	if file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_UNSPECIFIED || len(file.GetEntries()) != 0 {
		t.Fatalf("socket stop did not overwrite the current signed slot: %v", file)
	}

	observe(3000)
	afterInterval()
	testDisclosureSetVersion(disclosure.source.policy, listenersPublishDisclosureId, 2, disclosure.clock.Now(), 0)
	disclosure.source.policy = testDisclosurePolicyCopy(disclosure.source.policy)
	if err := pub.authorityChanged(); err != nil {
		t.Fatal(err)
	}
	if len(hook.ports()) != 0 || len(pub.discoveryEntries()) != 0 {
		t.Fatal("consent withdrawal waited for the store to write before closing reach")
	}
	step()
	withheld(protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE)
}

// A normal discovery event starts the automatic timer and the actor's own native publish, without a manual write.
func TestListenersDesktopPublisherPublishesFromItsOwnClock(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	pub, err := newListenersDesktopPublisher(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := disclosure.acks.Ack(t.Context(), testDisclosureConfirmed(listenersPublishDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	if err := pub.observe(listenersDesktopTestDump(disclosure.clock.Now(), 3000), false); err != nil {
		t.Fatal(err)
	}
	_, preview, err := pub.preview()
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.confirm(t.Context(), preview, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), args.config.DumpTimeout)
	done, failed := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(done)
		pub.run(ctx, func(err error) {
			select {
			case failed <- err:
			default:
			}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	if err := disclosure.clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatalf("the native publisher did not schedule its first list: %v", err)
	}
	if pushes, _ := writer.server.sentCounts(); pushes != 0 {
		t.Fatal("the first observation did not wait for publication cadence")
	}
	disclosure.clock.Advance(args.config.PublishDelay)
	select {
	case <-args.hook.(*listenersDesktopTestHook).changed:
	case err := <-failed:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatalf("the actor did not publish and then activate: %v", ctx.Err())
	}
	file := listenersDesktopTestRead(t, writer, readerId)
	if entries := file.GetEntries(); len(entries) != 1 || entries[0].GetPort() != 3000 {
		t.Fatalf("the automatic write could not be verified by the other device: %v", file)
	}
}

// Drives a real consent and first-list act, then advances the deterministic publisher deadlines for one active port.
func listenersDesktopTestPublish(
	t *testing.T, disclosure *listenersDesktopTestDisclosure, args listenersDesktopPublisherArgs, ports ...uint16,
) *listenersDesktopPublisher {
	t.Helper()
	if len(ports) == 0 {
		ports = []uint16{3000}
	}
	if err := disclosure.acks.Ack(t.Context(), testDisclosureConfirmed(listenersPublishDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	pub, err := newListenersDesktopPublisher(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.observe(listenersDesktopTestDump(disclosure.clock.Now(), ports...), false); err != nil {
		t.Fatal(err)
	}
	_, preview, err := pub.preview()
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.confirm(t.Context(), preview, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, pub)
	disclosure.clock.Advance(args.config.PublishDelay)
	listenersDesktopTestStep(t, pub)
	listenersDesktopTestStep(t, pub)
	if len(pub.discoveryEntries()) != len(ports) {
		t.Fatal("the device with the same authority did not install its signed ports")
	}
	return pub
}

// One scheduled reconciliation, never a test-local write to the listeners slot.
func listenersDesktopTestStep(t *testing.T, pub *listenersDesktopPublisher) {
	t.Helper()
	if _, err := pub.step(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A normal covered checker from another network, member or device is not the publisher's permission. The
// phone-written acknowledgment succeeds through the correctly scoped desktop reader of the same vault.
func TestListenersDesktopPublisherRejectsForeignConsent(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	listenersDesktopTestPublish(t, disclosure, args)
	writerId := writer.world.signer.sidecarId
	authority := disclosure.authority
	foreignNetwork := *authority
	foreignNetwork.networkId = evsTestId("different network")
	foreign := newTestMemberConfigWorld(t)
	foreign.authority.members[writerId] = foreign.member
	foreignAuthority := &listenersDesktopTestForeignAuthority{MemberHarnessConfigAuthority: foreign.authority, networkId: authority.networkId}
	foreignPhone := disclosure.acksOf(t, foreign.phone, foreignAuthority, foreign.vaultId, foreign.vault)
	if err := foreignPhone.Ack(t.Context(), testDisclosureConfirmed(listenersPublishDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	for _, control := range []struct {
		name string
		acks *ComputeDisclosureAcks
	}{
		{name: "different network", acks: disclosure.acksOf(t, writerId, &foreignNetwork, authority.vaultId, disclosure.vault)},
		{name: "different member", acks: disclosure.acksOf(t, writerId, foreignAuthority, foreign.vaultId, foreign.vault)},
		{name: "another device's checker", acks: disclosure.acks},
	} {
		held := args
		held.hook = &listenersDesktopTestHook{changed: make(chan struct{}, 1)}
		held.disclosures = disclosure.checkOf(t, control.acks)
		verdict, err := held.disclosures.Check(t.Context(), listenersPublishDisclosureId)
		if err != nil || verdict == nil || !verdict.Covered || verdict.Scope != ComputeDisclosureScopePerson {
			t.Fatalf("control %s was not covered in its own scope: %v", control.name, err)
		}
		pub, err := newListenersDesktopPublisher(held)
		if err != nil {
			t.Fatal(err)
		}
		if err := pub.observe(listenersDesktopTestDump(disclosure.clock.Now(), 3000), false); err != nil {
			t.Fatal(err)
		}
		if _, covered, _, err := pub.permit(t.Context()); err != nil || covered {
			t.Fatalf("the desktop borrowed a covered disclosure from %s: %v", control.name, err)
		}
		listenersDesktopTestStep(t, pub)
		file := listenersDesktopTestRead(t, writer, readerId)
		if file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE ||
			len(file.GetEntries()) != 0 || len(pub.discoveryEntries()) != 0 {
			t.Fatalf("a foreign result published an inventory: %s", control.name)
		}
	}
}

// A fresh worker with no successful dump still overwrites the old signed inventory upon consent or policy refusal.
func TestListenersDesktopPublisherWithdrawsBeforeFirstDump(t *testing.T) {
	for _, reason := range []protocol.ListenersWithheld{
		protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE, protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK,
	} {
		writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
		listenersDesktopTestPublish(t, disclosure, args)
		if len(listenersDesktopTestRead(t, writer, readerId).GetEntries()) != 1 {
			t.Fatal("there was no existing signed inventory to withdraw")
		}
		switch reason {
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_DISCLOSURE:
			testDisclosureSetVersion(disclosure.source.policy, listenersPublishDisclosureId, 2, disclosure.clock.Now(), 0)
			disclosure.source.policy = testDisclosurePolicyCopy(disclosure.source.policy)
		case protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK:
			args.policy = func(GkmAuthView, Id) (bool, error) { return false, nil }
		}
		args.hook = &listenersDesktopTestHook{changed: make(chan struct{}, 1)}
		restarted, err := newListenersDesktopPublisher(args)
		if err != nil {
			t.Fatal(err)
		}
		listenersDesktopTestStep(t, restarted)
		file := listenersDesktopTestRead(t, writer, readerId)
		if file.GetWithheld() != reason || len(file.GetEntries()) != 0 || len(restarted.discoveryEntries()) != 0 {
			t.Fatalf("permission %s did not replace the old signed slot before discovery", reason)
		}
	}
}

// A failing reach sink remains retriable. It must not leave a visible DNS entry or block signed withdrawal.
func TestListenersDesktopPublisherWithdrawsWhenHookFails(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	pub := listenersDesktopTestPublish(t, disclosure, args)
	hook := args.hook.(*listenersDesktopTestHook)
	blocked := errors.New("test hook could not remove the port")
	hook.refuseRemoval(blocked)
	pub.args.policy = func(GkmAuthView, Id) (bool, error) { return false, nil }
	if err := pub.authorityChanged(); !errors.Is(err, blocked) ||
		len(pub.discoveryEntries()) != 0 || len(hook.ports()) != 1 {
		t.Fatalf("the failed hook exposed a DNS entry or was not reported: %v", err)
	}
	if _, err := pub.step(t.Context()); !errors.Is(err, blocked) {
		t.Fatalf("the hook failure was not retried: %v", err)
	}
	file := listenersDesktopTestRead(t, writer, readerId)
	if file.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK ||
		len(file.GetEntries()) != 0 || len(pub.discoveryEntries()) != 0 {
		t.Fatal("hook failure blocked the signed withdrawal")
	}
	hook.refuseRemoval(nil)
	listenersDesktopTestStep(t, pub)
	if len(hook.ports()) != 0 {
		t.Fatal("the pending hook removal did not complete")
	}
}

// An unchanged refresh needs a newer, currently fresh successful dump. A stale signed inventory keeps its old age.
func TestListenersDesktopPublisherDoesNotRenewAnOldDump(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	pub := listenersDesktopTestPublish(t, disclosure, args)
	before := listenersDesktopTestRead(t, writer, readerId).GetUpdated()
	pushes, _ := writer.server.sentCounts()
	disclosure.clock.Advance(args.config.PublishRefreshInterval)
	listenersDesktopTestStep(t, pub)
	after, _ := writer.server.sentCounts()
	if after != pushes || listenersDesktopTestRead(t, writer, readerId).GetUpdated() != before {
		t.Fatal("a clock tick renewed the old signed list without a successful new dump")
	}
	if err := pub.observe(listenersDesktopTestDump(disclosure.clock.Now(), 3000), false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, pub)
	if listenersDesktopTestRead(t, writer, readerId).GetUpdated() <= before {
		t.Fatal("a fresh successful unchanged dump did not renew the signed list")
	}
	if err := pub.observe(listenersDesktopTestDump(disclosure.clock.Now()), false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, pub)
	disclosure.clock.Advance(args.config.PublishMinInterval)
	listenersDesktopTestStep(t, pub)
	empty := listenersDesktopTestRead(t, writer, readerId)
	if len(empty.GetEntries()) != 0 {
		t.Fatal("the observed empty inventory did not withdraw the signed ports")
	}
	pushes, _ = writer.server.sentCounts()
	disclosure.clock.Advance(args.config.PublishRefreshInterval)
	listenersDesktopTestStep(t, pub)
	after, _ = writer.server.sentCounts()
	if pushes != after || listenersDesktopTestRead(t, writer, readerId).GetUpdated() != empty.GetUpdated() {
		t.Fatal("a clock tick renewed even an empty signed list without a successful new dump")
	}
}

// Even a stale table must let a person take a service out of a known signed file immediately, without either
// publishing a new port or giving the unchanged entries an artificial new age.
func TestListenersDesktopPublisherHidesFromAnOldDumpWithoutRenewal(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	dumpAt := disclosure.clock.Now()
	pub := listenersDesktopTestPublish(t, disclosure, args, 3000, 3001)
	current := listenersDesktopTestRead(t, writer, readerId)
	if len(current.GetEntries()) != 2 {
		t.Fatal("the source did not publish the two-port signed control")
	}
	disclosure.clock.Advance(args.config.PollInterval + args.config.DumpTimeout)
	labels, err := OpenListenersLabels(args.store, args.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := labels.SetHidden(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 3000, true); err != nil {
		t.Fatal(err)
	}
	input := listenersDesktopTestDump(dumpAt, 3000, 3001, 3002)
	input.Labels = labels
	if err := pub.observe(input, true); err != nil {
		t.Fatal(err)
	}
	if entries := pub.discoveryEntries(); len(entries) != 1 || entries[0].Port != 3001 {
		t.Fatal("an urgent hide waited on old storage or exposed an unpublished port")
	}
	listenersDesktopTestStep(t, pub)
	narrowed := listenersDesktopTestRead(t, writer, readerId)
	if entries := narrowed.GetEntries(); len(entries) != 1 || entries[0].GetPort() != 3001 ||
		narrowed.GetUpdated() != current.GetUpdated() {
		t.Fatal("the urgent signed edit missed the hide, added an unverified service or renewed stale data")
	}
}

// Observes when the ordinary member-vault read begins.
type listenersDesktopTestWatchedVault struct {
	*testMemberConfigVault
	beforeHistory func()
}

// The same native config consumer and local test transport, with a read-order observation.
func (self *listenersDesktopTestWatchedVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	self.beforeHistory()
	return self.testMemberConfigVault.History(ctx, args)
}

// The former worker leaves a physically populated sink after a failed final Remove. Its replacement sees and
// withdraws that state on the same sink, even before a dump, and cannot accidentally re-use its generation.
func TestListenersDesktopPublisherReconcilesRetainedHookOnRestart(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	first := listenersDesktopTestPublish(t, disclosure, args)
	hook := args.hook.(*listenersDesktopTestHook)
	oldPorts, oldGeneration := hook.ListedPorts()
	if len(oldPorts) != 1 || oldPorts[0].Port != 3000 || oldGeneration == 0 {
		t.Fatal("the predecessor did not install physically reachable state")
	}

	oldCtx, cancel := context.WithTimeout(t.Context(), args.config.DumpTimeout)
	done, failures := make(chan struct{}), make(chan error, 1)
	go func() {
		defer close(done)
		first.run(oldCtx, func(err error) {
			select {
			case failures <- err:
			default:
			}
		})
	}()
	defer func() {
		cancel()
		<-done
	}()
	if err := disclosure.clock.AwaitTimers(oldCtx, 1); err != nil {
		t.Fatalf("the predecessor never began its automatic loop: %v", err)
	}
	failedRemove := errors.New("the hook temporarily refused removal")
	hook.refuseRemoval(failedRemove)
	cancel()
	<-done
	select {
	case err := <-failures:
		if !errors.Is(err, failedRemove) {
			t.Fatalf("unexpected predecessor failure: %v", err)
		}
	default:
		t.Fatal("the predecessor did not attempt physical removal during shutdown")
	}
	if len(first.discoveryEntries()) != 0 || !slices.Equal(hook.ports(), oldPorts) ||
		len(listenersDesktopTestRead(t, writer, readerId).GetEntries()) != 1 {
		t.Fatal("the retained-sink control lost the real old reach or signed file, or kept the stopped worker's DNS view")
	}

	denied := args
	denied.policy = func(GkmAuthView, Id) (bool, error) { return false, nil }
	removals := hook.removals()
	watch := &listenersDesktopTestWatchedVault{
		testMemberConfigVault: disclosure.vault,
		beforeHistory: func() {
			if hook.removals() <= removals {
				t.Error("the replacement read the vault before attempting to clear the retained hook")
			}
		},
	}
	acks := disclosure.acksOf(t, writer.world.signer.sidecarId, disclosure.authority, disclosure.authority.vaultId, watch)
	denied.disclosures = disclosure.checkOf(t, acks)
	restarted, err := newListenersDesktopPublisher(denied)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.step(t.Context()); !errors.Is(err, failedRemove) {
		t.Fatalf("the restarted worker did not attempt the previous worker's real physical removal: %v", err)
	}
	withheld := listenersDesktopTestRead(t, writer, readerId)
	if withheld.GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK || len(withheld.GetEntries()) != 0 ||
		len(restarted.discoveryEntries()) != 0 || !slices.Equal(hook.ports(), oldPorts) {
		t.Fatal("the failed sink blocked signed or DNS withdrawal, or the test did not actually retain physical reach")
	}
	hook.refuseRemoval(nil)
	listenersDesktopTestStep(t, restarted)
	ports, heldGeneration := hook.ListedPorts()
	if len(ports) != 0 || heldGeneration < oldGeneration || len(restarted.discoveryEntries()) != 0 ||
		listenersDesktopTestRead(t, writer, readerId).GetWithheld() != protocol.ListenersWithheld_LISTENERS_WITHHELD_NETWORK {
		t.Fatal("retry on the same sink did not clear the prior worker's reach while withholding the list")
	}

	restarted.args.policy = args.policy
	if err := restarted.authorityChanged(); err != nil {
		t.Fatal(err)
	}
	if err := restarted.observe(listenersDesktopTestDump(disclosure.clock.Now(), 3000), false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, restarted)
	disclosure.clock.Advance(max(args.config.PublishDelay, args.config.PublishMinInterval))
	if err := restarted.observe(listenersDesktopTestDump(disclosure.clock.Now(), 3000), false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, restarted)
	listenersDesktopTestStep(t, restarted)
	ports, nextGeneration := hook.ListedPorts()
	if !slices.Equal(ports, oldPorts) || nextGeneration <= oldGeneration || len(restarted.discoveryEntries()) != 1 ||
		len(listenersDesktopTestRead(t, writer, readerId).GetEntries()) != 1 {
		t.Fatal("newly signed reach did not activate at a generation above the retained sink")
	}
}

// An explicit type-none on a listed port withdraws its real DNS-SD contribution at once without changing the
// reach hook, writing a stale file, or closing the ordinary signed inventory entry.
func TestListenersDesktopPublisherOptOutOnlyWithdrawsBonjour(t *testing.T) {
	writer, readerId, disclosure, args := listenersDesktopTestWorld(t)
	pub, err := newListenersDesktopPublisher(args)
	if err != nil {
		t.Fatal(err)
	}
	if err := disclosure.acks.Ack(t.Context(), testDisclosureConfirmed(listenersPublishDisclosureId, 1)); err != nil {
		t.Fatal(err)
	}
	labels, err := OpenListenersLabels(args.store, args.config)
	if err != nil {
		t.Fatal(err)
	}
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	for _, port := range []uint16{3000, 3001} {
		if err := labels.SetLabel(tcp, port, &ListenersLabel{Text: "node", Type: "_http._tcp"}); err != nil {
			t.Fatal(err)
		}
	}
	inputs := listenersDesktopTestDump(disclosure.clock.Now(), 3000, 3001)
	inputs.Labels = labels
	if err := pub.observe(inputs, false); err != nil {
		t.Fatal(err)
	}
	_, preview, err := pub.preview()
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.confirm(t.Context(), preview, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, pub)
	disclosure.clock.Advance(args.config.PublishDelay)
	listenersDesktopTestStep(t, pub)
	listenersDesktopTestStep(t, pub)
	instances := func() []*protocol.DnsSdInstance {
		return bridgeDiscoveryListedInstances(pub.discoveryEntries(), []string{"_http._tcp"}, nil, protocol.DefaultDnsSdWireSettings())
	}
	if seen := instances(); len(seen) != 2 || seen[0].GetPort() != 3000 || seen[1].GetPort() != 3001 {
		t.Fatal("the native DNS-SD contribution did not contain both original announcements")
	}
	hook := args.hook.(*listenersDesktopTestHook)
	held, generation := hook.ListedPorts()
	before := listenersDesktopTestRead(t, writer, readerId)
	pushes, _ := writer.server.sentCounts()
	disclosure.clock.Advance(args.config.PublishMinInterval)
	if err := labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "node", Type: ListenersLabelTypeNone}); err != nil {
		t.Fatal(err)
	}
	if err := pub.observe(inputs, false); err != nil {
		t.Fatal(err)
	}
	if seen := instances(); len(seen) != 1 || seen[0].GetPort() != 3001 {
		t.Fatal("the stale observation retained the old Bonjour name or took down an unrelated service")
	}
	listenersDesktopTestStep(t, pub)
	disclosure.clock.Advance(args.config.PublishMinInterval)
	listenersDesktopTestStep(t, pub)
	afterPushes, _ := writer.server.sentCounts()
	stillHeld, stillGeneration := hook.ListedPorts()
	after := listenersDesktopTestRead(t, writer, readerId)
	if seen := instances(); len(seen) != 1 || seen[0].GetPort() != 3001 ||
		len(held) != 2 || !slices.Equal(held, stillHeld) || generation != stillGeneration ||
		afterPushes != pushes || len(before.GetEntries()) != 2 || len(after.GetEntries()) != 2 ||
		after.GetUpdated() != before.GetUpdated() {
		t.Fatal("a type opt-out changed ordinary reach, forged freshness or re-advertised the stale name")
	}
	fresh := listenersDesktopTestDump(disclosure.clock.Now(), 3000, 3001)
	fresh.Labels = labels
	if err := pub.observe(fresh, false); err != nil {
		t.Fatal(err)
	}
	listenersDesktopTestStep(t, pub)
	listenersDesktopTestStep(t, pub)
	if seen := instances(); len(seen) != 1 || seen[0].GetPort() != 3001 ||
		!slices.Equal(hook.ports(), held) || len(listenersDesktopTestRead(t, writer, readerId).GetEntries()) != 2 {
		t.Fatal("a fresh signed inventory reopened the opted-out Bonjour name or displaced ordinary reach")
	}
}

// Real EvsRepo values exercise the native same-client and exact-vault-id guard before any vault reading. The matched
// value reaches native History, whose fixture kind guard deliberately refuses the listener-backed stand-in.
func TestListenersDesktopPublisherChecksConcreteVaultClientAndSlot(t *testing.T) {
	writer, _, disclosure, args := listenersDesktopTestWorld(t)
	writerId := writer.world.signer.sidecarId
	client := writer.test.client
	other := newEvsTestClient(t, writer.server, newEvsTestStore(t)).client
	other.args.Identity, other.args.Config = client.args.Identity, client.args.Config
	vaultId := disclosure.authority.vaultId
	for _, control := range []struct {
		name string
		repo *EvsRepo
		want error
	}{
		{name: "matching native client and vault", repo: client.Repo(vaultId), want: ErrListenersRepoViewNotBuilt},
		{name: "different native client of the same identity", repo: other.Repo(vaultId), want: ErrDisclosureRequired},
		{name: "different native vault on the same client", repo: client.Repo(evsTestId("different actual vault")), want: ErrDisclosureRequired},
	} {
		held := args
		acks := disclosure.acksOf(t, writerId, disclosure.authority, vaultId, control.repo)
		held.disclosures = disclosure.checkOf(t, acks)
		pub, err := newListenersDesktopPublisher(held)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = pub.covering(t.Context())
		if !errors.Is(err, control.want) {
			t.Fatalf("%s crossed the wrong native vault boundary: %v", control.name, err)
		}
	}
}
