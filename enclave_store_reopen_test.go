//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// What opens the disk of a restarted enclave that holds a network's storage (enclave_store_reopen.go): a real store in a
// directory with a real log in it, and yeses signed by the devices of a synthetic network. A copied disk, an older one,
// another image and another person's machine get nothing, and a refused yes leaves the disk as it was.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The disk of an enclave that holds net's storage, in a directory of its own.
type testReopenDisk struct {
	t         *testing.T
	net       *testConfigNet
	parent    string
	directory string
	clock     Clock
}

// The disk with the log's first entryCount entries and heads, by their key.
func newTestReopenDisk(t *testing.T, net *testConfigNet, clock Clock, entryCount int, heads map[string]*protocol.EvsHead) *testReopenDisk {
	t.Helper()
	disk := &testReopenDisk{t: t, net: net, parent: t.TempDir(), directory: "store", clock: clock}
	backend, err := OpenStorageBackend(disk.fs(), disk.directory, clock, nil)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := backend.BlobStore().FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	put := func(key string, content []byte) {
		if _, err := cluster.PutIfNoneMatch(t.Context(), key, content, nil); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	for digest, rows := range net.source.rows {
		put(ConfigRowsKey(net.networkId, digest[:]), rows)
	}
	put(ConfigEntryKey(net.networkId, 0), net.signedGenesis)
	for index, entry := range net.entries[:entryCount] {
		put(ConfigEntryKey(net.networkId, uint64(index)+1), entry)
	}
	for key, head := range heads {
		put(key, testConfigMarshal(t, head))
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	return disk
}

func (self *testReopenDisk) fs() StorageFs {
	self.t.Helper()
	storageFs, err := NewStorageOsFs(self.parent)
	if err != nil {
		self.t.Fatal(err)
	}
	return storageFs
}

// The disk as a restarted enclave has it. The caller closes it.
func (self *testReopenDisk) open() (*enclaveStoreDisk, error) {
	return openEnclaveStoreDisk(self.t.Context(), self.fs(), self.directory, self.net.networkId, self.clock, func(Id) SigningKeyFetcher { return nil })
}

func (self *testReopenDisk) mustOpen() *enclaveStoreDisk {
	self.t.Helper()
	disk, err := self.open()
	if err != nil {
		self.t.Fatal(err)
	}
	return disk
}

// The log's end on the disk.
func (self *testReopenDisk) tip() *bridge.AuthPin {
	self.t.Helper()
	disk := self.mustOpen()
	defer disk.close()
	state, err := disk.state(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	return state.Pin()
}

// A network whose storage is on an enclave's disk, and that enclave's next start, which its cloud made.
type testReopenWorld struct {
	t           *testing.T
	net         *testEnclaveNet
	clock       *testCloudEnclaveClock
	enclaveId   Id
	holder      testConfigDevice
	next        testConfigDevice
	incarnation *enclaveStoreIncarnation
	repoId      Id
	refId       Id
	head        *protocol.EvsHead
	disk        *testReopenDisk
}

func newTestReopenWorld(t *testing.T) *testReopenWorld {
	t.Helper()
	net := newTestEnclaveNet(t)
	world := &testReopenWorld{t: t, net: net, enclaveId: testConfigId("the storage's enclave"), refId: testConfigId("a ref of the storage")}
	world.holder, world.next = net.incarnation("the enclave's first start"), net.incarnation("the enclave's second start")
	world.repoId = net.createRepo("a repo of the storage")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(world.holder))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(world.holder))
	world.clock = &testCloudEnclaveClock{now: time.UnixMilli(net.timeMs)}
	world.incarnation = world.incarnationOf(world.next, 2, "the evidence")
	chain := sha256.Sum256([]byte("the ref's history"))
	world.head = &protocol.EvsHead{Version: 7, Chain: chain[:]}
	world.disk = newTestReopenDisk(t, net.testConfigNet, world.clock, len(net.entries), map[string]*protocol.EvsHead{world.headKey(): world.head})
	return world
}

func (self *testReopenWorld) headKey() string {
	return storageExportHeadKeyPrefix + EvsKeyId(self.repoId) + "/" + EvsKeyId(self.refId)
}

// The admission of a start of the enclave, which may keep a disk.
func (self *testReopenWorld) admission(start testConfigDevice) *protocol.SidecarAdmit {
	admit := self.net.indexerEnclaveAdmission(start, self.enclaveId)
	admit.Capabilities = configCapabilityPersistentDisk
	return admit
}

// B of the enclave's start number, which reopens its storage.
func (self *testReopenWorld) bootstrapOf(number uint64) []byte {
	self.t.Helper()
	args := testEnclaveBootstrapVectorFields()[1].args(self.t)
	args.EnclaveId, args.NetworkId, args.SidecarId, args.Incarnation = self.enclaveId, self.net.networkId, self.net.owner.sidecarId, number
	args.BrokerUrl, args.Cloud, args.ReopensStore = "", EnclaveProviderGcp, true
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		self.t.Fatal(err)
	}
	return bootstrap
}

// The enclave's start number, enrolled as start, with evidence.
func (self *testReopenWorld) incarnationOf(start testConfigDevice, number uint64, evidence string) *enclaveStoreIncarnation {
	self.t.Helper()
	genesis := bridge.GenesisChain(self.net.signedGenesis)
	incarnation, err := newEnclaveStoreIncarnation(self.bootstrapOf(number), DefaultEnclaveFormatSettings(), genesis[:], start.sidecarId, start.publicKey(), sha256.Sum256([]byte(evidence)))
	if err != nil {
		self.t.Fatal(err)
	}
	return incarnation
}

// The statements that make start the holder in the place of earlier, signed by signer over the log's end.
func (self *testReopenWorld) statements(signer testConfigDevice, start testConfigDevice, earlier ...testConfigDevice) [][]byte {
	net, statements := self.net, [][]byte{}
	for _, each := range earlier {
		statements = append(statements, net.sign(signer, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(each, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)))
	}
	return append(statements,
		net.sign(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, self.admission(start)),
		net.sign(signer, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(start)))
}

// What signer's yes to the enclave's second start says before a test changes it.
func (self *testReopenWorld) reopen(statements [][]byte, settings []byte) *protocol.EnclaveStoreReopen {
	reopen, pin := self.incarnation.reopen(), self.net.log.State().Pin()
	statementsSha256, settingsSha256 := enclaveStoreStatementsSha256(statements), sha256.Sum256(settings)
	reopen.HolderSidecarId, reopen.Read, reopen.Tip = self.holder.sidecarId.Bytes(), pin, proto.CloneOf(pin)
	reopen.Heads = []*protocol.EnclaveStoreHead{{RepoId: self.repoId.Bytes(), RefId: self.refId.Bytes(), Version: self.head.GetVersion(), Chain: self.head.GetChain()}}
	reopen.StatementsSha256, reopen.SettingsSha256 = statementsSha256[:], settingsSha256[:]
	reopen.NotAfterMs = self.clock.Now().Add(enclaveStoreReopenLifetime).UnixMilli()
	return reopen
}

// reopen as the call that key signs for signerId.
func (self *testReopenWorld) call(signerId Id, key testConfigDevice, reopen *protocol.EnclaveStoreReopen, statements [][]byte, settings []byte) *protocol.EnclaveStoreOpen {
	body := testConfigMarshal(self.t, reopen)
	signed := &bridge.Signed{
		Body: body, SignerId: signerId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN),
		Signature: key.signingKey().Sign(enclaveStoreReopenPurpose, bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN, body),
	}
	if SignedCarriesSignerKey(bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN) {
		signed.PublicKey = key.publicKey()
	}
	return &protocol.EnclaveStoreOpen{SignedReopen: testConfigMarshal(self.t, signed), Statements: statements, SealedSettings: settings}
}

// The Owner's yes to the enclave's second start.
func (self *testReopenWorld) yes() *protocol.EnclaveStoreOpen {
	owner, settings := self.net.owner, []byte("sealed settings")
	statements := self.statements(owner, self.next, self.holder)
	return self.call(owner.sidecarId, owner, self.reopen(statements, settings), statements, settings)
}

// The Owner's yes opens the disk to the one start it names: the log ends the start before, admits this one and names it as
// the holder. The same yes opens it once, also after the enclave restarted again.
func TestEnclaveStoreOpensByAnOwnersYesOnce(t *testing.T) {
	world := newTestReopenWorld(t)
	owner, open := world.net.owner.sidecarId, world.yes()
	disk := world.disk.mustOpen()
	defer func() { disk.close() }()
	if _, err := disk.admits(t.Context(), owner, world.net.owner.publicKey()); err != nil {
		t.Fatal(err)
	}
	if err := disk.check(t.Context(), world.incarnation, owner, open); err != nil {
		t.Fatal(err)
	}
	if state, err := disk.state(t.Context()); err != nil || !proto.Equal(state.Pin(), world.net.log.State().Pin()) {
		t.Fatalf("the check wrote to the log: %v", err)
	}
	written, err := disk.write(t.Context(), world.incarnation, open.GetStatements())
	if err != nil {
		t.Fatal(err)
	}
	starts := written.EnclaveIncarnations(EnclaveIdTagAtom(world.enclaveId))
	if holder, named := written.StoreIndexer(); !named || holder.SidecarId != world.next.sidecarId || !slices.Equal(starts, []Id{world.next.sidecarId}) {
		t.Fatalf("the log names %+v as the holder, and the starts %v", holder, starts)
	}
	if want := world.net.n + uint64(len(open.GetStatements())); written.Pin().GetVersion() != want {
		t.Fatalf("the log ends at %d, not %d", written.Pin().GetVersion(), want)
	}
	// a call whose answer was lost writes nothing more
	again, err := disk.write(t.Context(), world.incarnation, open.GetStatements())
	if err != nil || !proto.Equal(again.Pin(), written.Pin()) {
		t.Fatalf("the statements went in twice: %v", err)
	}
	if err := disk.close(); err != nil {
		t.Fatal(err)
	}
	disk = world.disk.mustOpen()
	if err := disk.check(t.Context(), world.incarnation, owner, open); EnclaveStoreRefusalOf(err) != EnclaveStoreRefusedDone {
		t.Fatalf("the yes opened the disk again: %v", err)
	}
}

// Everything that a yes can be wrong by, each refused by its word before anything is written.
func TestEnclaveStoreRefusesAnyOtherYes(t *testing.T) {
	world := newTestReopenWorld(t)
	net, owner, settings := world.net, world.net.owner, []byte("sealed settings")
	statements := world.statements(owner, world.next, world.holder)
	beyond := &bridge.AuthPin{Version: net.n + 1, Chain: bytes.Repeat([]byte{7}, sha256.Size)}
	forked := &bridge.AuthPin{Version: net.n, Chain: bytes.Repeat([]byte{7}, sha256.Size)}
	past := net.statesAt[net.n-1].Pin()
	ownersPhone := net.device("the Owner's suspended phone", net.ownerMemberId)
	stranger := net.incarnation("another person's computer")
	type attempt struct {
		signerId            Id
		key                 testConfigDevice
		reopen              *protocol.EnclaveStoreReopen
		statements, carried [][]byte
		settings            []byte
	}
	another := func(change func(reopen *protocol.EnclaveStoreReopen)) func(*attempt) {
		return func(attempt *attempt) { change(attempt.reopen) }
	}
	// a yes signed over statements of a test's own
	over := func(statements ...[]byte) func(*attempt) {
		return func(attempt *attempt) {
			attempt.reopen, attempt.carried = world.reopen(statements, settings), statements
		}
	}
	for _, each := range []struct {
		name, want string
		change     func(attempt *attempt)
	}{
		// a copy of the disk, or the disk itself, on any other machine, start or image
		{name: "another machine", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.SidecarId = stranger.sidecarId.Bytes() })},
		{name: "another machine's key", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			key := bridge.SigningKeyHash(stranger.publicKey())
			reopen.IdentityKeySha256 = key[:]
		})},
		{name: "another image", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.EvidenceSha256 = bytes.Repeat([]byte{1}, sha256.Size)
		})},
		{name: "another start's B", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.BootstrapSha256 = bytes.Repeat([]byte{1}, sha256.Size)
		})},
		{name: "another start", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Incarnation += 1 })},
		{name: "another enclave", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.EnclaveId = NewEnclaveId().Bytes() })},
		{name: "another network", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.NetworkId = NewId().Bytes() })},
		{name: "another genesis", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.GenesisSha256 = bytes.Repeat([]byte{1}, sha256.Size)
		})},
		{name: "another holder before", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.HolderSidecarId = world.next.sidecarId.Bytes()
		})},
		{name: "another field", want: EnclaveStoreRefusedOther, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 1})
		})},

		// an older disk
		{name: "read further", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Read = beyond })},
		{name: "read another way", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Read = forked })},
		{name: "the end is further", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Tip = beyond })},
		{name: "another end", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Tip = forked })},
		{name: "a ref read further", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Heads[0].Version += 1 })},
		{name: "a ref read another way", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.Heads[0].Chain = bytes.Repeat([]byte{7}, sha256.Size)
		})},
		{name: "a ref that the disk lacks", want: EnclaveStoreRefusedOlder, change: another(func(reopen *protocol.EnclaveStoreReopen) {
			reopen.Heads = append(reopen.Heads, &protocol.EnclaveStoreHead{
				RepoId: world.repoId.Bytes(), RefId: NewId().Bytes(), Version: 1, Chain: bytes.Repeat([]byte{7}, sha256.Size),
			})
		})},

		// used, or ended
		{name: "signed on an earlier end", want: EnclaveStoreRefusedDone, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.Read, reopen.Tip = past, past })},
		{name: "ended", want: EnclaveStoreRefusedLate, change: another(func(reopen *protocol.EnclaveStoreReopen) { reopen.NotAfterMs = world.clock.Now().UnixMilli() })},

		// not the Owner's
		{name: "signed by a member", want: EnclaveStoreRefusedSigner, change: func(attempt *attempt) {
			attempt.signerId, attempt.key = net.sponsorDevice.sidecarId, net.sponsorDevice
		}},
		{name: "signed by the enclave", want: EnclaveStoreRefusedSigner, change: func(attempt *attempt) {
			attempt.signerId, attempt.key = world.holder.sidecarId, world.holder
		}},
		{name: "signed by a stranger", want: EnclaveStoreRefusedSigner, change: func(attempt *attempt) { attempt.signerId, attempt.key = stranger.sidecarId, stranger }},
		{name: "another's signature under the Owner's name", want: EnclaveStoreRefusedSigner, change: func(attempt *attempt) { attempt.key = net.sponsorDevice }},
		{name: "a device that was never let in", want: EnclaveStoreRefusedSigner, change: func(attempt *attempt) {
			attempt.signerId, attempt.key = ownersPhone.sidecarId, ownersPhone
		}},

		// something else on the person's yes
		{name: "other statements than signed", want: EnclaveStoreRefusedOther, change: func(attempt *attempt) { attempt.carried = statements[1:] }},
		{name: "other settings than signed", want: EnclaveStoreRefusedOther, change: func(attempt *attempt) { attempt.settings = []byte("others") }},
		{name: "no statements", want: EnclaveStoreRefusedOther, change: over()},
		{name: "no naming", want: EnclaveStoreRefusedOther, change: over(statements[:2]...)},
		{name: "no admission", want: EnclaveStoreRefusedOther, change: over(statements[0], statements[2])},
		{name: "a statement after the naming", want: EnclaveStoreRefusedOther, change: over(append(slices.Clone(statements), statements[0])...)},
		{name: "another computer let in", want: EnclaveStoreRefusedOther, change: over(append([][]byte{
			net.sign(owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.admission(stranger)),
		}, statements...)...)},
		{name: "another computer removed", want: EnclaveStoreRefusedOther, change: over(append([][]byte{
			net.sign(owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED)),
		}, statements...)...)},
		{name: "another holder named", want: EnclaveStoreRefusedOther, change: over(statements[0], statements[1],
			net.sign(owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(net.sponsorDevice)))},
		{name: "a member let in", want: EnclaveStoreRefusedOther, change: over(append([][]byte{
			net.sign(owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
				Header: net.header(), MemberId: NewId().Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_OWNER,
			}),
		}, statements...)...)},
	} {
		tried := &attempt{signerId: owner.sidecarId, key: owner, reopen: world.reopen(statements, settings), carried: statements, settings: settings}
		each.change(tried)
		disk := world.disk.mustOpen()
		err := disk.check(t.Context(), world.incarnation, tried.signerId, world.call(tried.signerId, tried.key, tried.reopen, tried.carried, tried.settings))
		if got := EnclaveStoreRefusalOf(err); got != each.want {
			t.Errorf("%s: refused as %q (%v), not %q", each.name, got, err, each.want)
		}
		if err := disk.close(); err != nil {
			t.Fatal(err)
		}
	}
	// the yes of one Owner's device sent by another
	disk := world.disk.mustOpen()
	if err := disk.check(t.Context(), world.incarnation, net.sponsorDevice.sidecarId, world.yes()); EnclaveStoreRefusalOf(err) != EnclaveStoreRefusedSigner {
		t.Errorf("another device sent the Owner's yes: %v", err)
	}
	if err := disk.close(); err != nil {
		t.Fatal(err)
	}
	if tip := world.disk.tip(); !proto.Equal(tip, net.log.State().Pin()) {
		t.Fatalf("a refused yes wrote to the log, which ends at %d", tip.GetVersion())
	}
}

// Who may read the disk's log at all: an Owner's device under the key that the log has for it.
func TestEnclaveStoreShowsItsLogToAnOwnersDeviceAlone(t *testing.T) {
	world := newTestReopenWorld(t)
	disk := world.disk.mustOpen()
	defer disk.close()
	owner, member := world.net.owner, world.net.sponsorDevice
	for _, each := range []struct {
		name      string
		sidecarId Id
		publicKey []byte
		admitted  bool
	}{
		{name: "the Owner's", sidecarId: owner.sidecarId, publicKey: owner.publicKey(), admitted: true},
		{name: "the Owner's under another key", sidecarId: owner.sidecarId, publicKey: member.publicKey(), admitted: false},
		{name: "a member's", sidecarId: member.sidecarId, publicKey: member.publicKey(), admitted: false},
		{name: "the enclave's own start before", sidecarId: world.holder.sidecarId, publicKey: world.holder.publicKey(), admitted: false},
		{name: "nobody's", sidecarId: world.next.sidecarId, publicKey: world.next.publicKey(), admitted: false},
	} {
		_, err := disk.admits(t.Context(), each.sidecarId, each.publicKey)
		if (err == nil) != each.admitted || err != nil && EnclaveStoreRefusalOf(err) != EnclaveStoreRefusedSigner {
			t.Errorf("%s: %v", each.name, err)
		}
	}
}

// A restricted session carries both calls, for the enclave that waits for its disk (rpc_restricted.go). Any other device tells
// nobody on one how far it has read, and has nothing to open.
func TestARestrictedPeerReadsNoDevicesStore(t *testing.T) {
	_, _, a, b := newTestRestrictedPair(t, true)
	if err := (&Sidecar{}).attachEnclaveStoreRead(&SidecarEnv{Ctx: t.Context(), Subprotocol: b.subprotocol}); err != nil {
		t.Fatal(err)
	}
	for _, each := range []struct {
		messageType protocol.MessageType
		body        proto.Message
		want        protocol.ErrorCode
	}{
		{messageType: protocol.MessageType_ENCLAVE_STORE_LOOK, body: &protocol.EnclaveStoreLook{Read: true}, want: protocol.ErrorCode_ERR_PERMISSION_DENIED},
		{messageType: protocol.MessageType_ENCLAVE_STORE_LOOK, body: &protocol.EnclaveStoreLook{}, want: protocol.ErrorCode_ERR_PERMISSION_DENIED},
		{messageType: protocol.MessageType_ENCLAVE_STORE_OPEN, body: &protocol.EnclaveStoreOpen{}, want: protocol.ErrorCode_ERR_UNIMPLEMENTED},
	} {
		_, err := a.subprotocol.Call(t.Context(), Id(b.clientId), each.messageType, testConfigMarshal(t, each.body), nil)
		if code, _ := SubprotocolErrorCode(err); code != each.want {
			t.Errorf("%s of %v: %v", each.messageType, each.body, err)
		}
	}
	if count := b.subprotocol.stats.restrictedRefusedCount.Load(); count != 0 {
		t.Errorf("the session itself refused %d of them", count)
	}
}

// A disk without a store is no storage's, and none is begun on it. A log that stands with another holder, or is on its way,
// is not opened either.
func TestEnclaveStoreBeginsNoStoreOnADisk(t *testing.T) {
	net := newTestEnclaveNet(t)
	blank := &testReopenDisk{t: t, net: net.testConfigNet, parent: t.TempDir(), directory: "store", clock: RealClock{}}
	directory := filepath.Join(blank.parent, blank.directory)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if disk, err := blank.open(); disk != nil || EnclaveStoreRefusalOf(err) != EnclaveStoreRefusedOther {
		t.Fatalf("a blank disk: %v", err)
	}
	if left, err := os.ReadDir(directory); err != nil || len(left) != 0 {
		t.Fatalf("%d files on the blank disk, %v", len(left), err)
	}

	world := newTestReopenWorld(t)
	was := enclaveStoreStandingOf
	t.Cleanup(func() { enclaveStoreStandingOf = was })
	for standing, opens := range map[string]bool{enclaveStoreStandingHolds: true, enclaveStoreStandingRestarts: true, "arriving": false, "leaving": false, "": false} {
		enclaveStoreStandingOf = func(ctx context.Context, log *ConfigSequencer, networkId Id) (string, error) {
			if log == nil || networkId != world.net.networkId {
				t.Errorf("asked for %s", networkId)
			}
			return standing, nil
		}
		disk, err := world.disk.open()
		if (err == nil) != opens || err != nil && EnclaveStoreRefusalOf(err) != EnclaveStoreRefusedMoved {
			t.Errorf("a store that is %q: %v", standing, err)
		}
		if disk != nil {
			if err := disk.close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	unread := errors.New("the move's record does not read")
	enclaveStoreStandingOf = func(context.Context, *ConfigSequencer, Id) (string, error) { return "", unread }
	if disk, err := world.disk.open(); disk != nil || !errors.Is(err, unread) {
		t.Fatalf("a store of no known standing opened: %v", err)
	}
}

// The enclave stops between any two statements. The call that goes again writes the rest, and a later start with a yes of
// its own goes on from the log as it is, whichever start it names by then.
func TestEnclaveStoreGoesOnAfterAStopBetweenItsStatements(t *testing.T) {
	for stopped := range 4 {
		world := newTestReopenWorld(t)
		owner, open := world.net.owner, world.yes()
		disk := world.disk.mustOpen()
		for _, statement := range open.GetStatements()[:stopped] {
			if _, err := disk.sequencer.AppendStatement(t.Context(), world.net.networkId, statement); err != nil {
				t.Fatal(err)
			}
		}
		if err := disk.close(); err != nil {
			t.Fatal(err)
		}

		// the same process, whose call comes again
		disk = world.disk.mustOpen()
		state, err := disk.state(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		on := world.holder.sidecarId
		if stopped == 3 {
			on = world.next.sidecarId
		}
		if prior, holds := enclaveStorePrior(state, world.enclaveId); !holds || prior != on {
			t.Fatalf("after %d statements the storage was on %s, %t", stopped, prior, holds)
		}

		// another start, over the log as the stop left it
		third := world.net.incarnation("the enclave's third start")
		for _, entry := range open.GetStatements()[:stopped] {
			world.net.push(world.net.makeEntry(bridge.AuthEntryKindStatement, entry))
		}
		earlier := []testConfigDevice{}
		for _, each := range []testConfigDevice{world.holder, world.next} {
			if slices.Contains(state.EnclaveIncarnations(EnclaveIdTagAtom(world.enclaveId)), each.sidecarId) {
				earlier = append(earlier, each)
			}
		}
		incarnation := world.incarnationOf(third, 3, "the third start's evidence")
		statements := world.statements(owner, third, earlier...)
		if err := incarnation.checkStatements(state, statements); err != nil {
			t.Fatalf("after %d statements the third start's yes: %v", stopped, err)
		}

		written, err := disk.write(t.Context(), world.incarnation, open.GetStatements())
		if err != nil {
			t.Fatalf("after %d statements: %v", stopped, err)
		}
		if holder, _ := written.StoreIndexer(); holder.SidecarId != world.next.sidecarId || written.Pin().GetVersion() != world.net.n+uint64(3-stopped) {
			t.Fatalf("after %d statements the log ends at %d with %s", stopped, written.Pin().GetVersion(), holder.SidecarId)
		}
		if err := disk.close(); err != nil {
			t.Fatal(err)
		}
	}
}

// The Owner's device takes nothing on the enclave's word: it goes on from its own log over the disk's entries.
func TestAnOwnersDeviceReadsTheDisksLogForItself(t *testing.T) {
	world := newTestReopenWorld(t)
	net := world.net
	net.admitDevice(net.owner, net.device("a phone this device hasn't heard of", net.ownerMemberId), 0)
	disk := newTestReopenDisk(t, net.testConfigNet, world.clock, len(net.entries), nil)
	opened := disk.mustOpen()
	defer opened.close()
	served := func(served *enclaveStoreDisk, change func(result *protocol.EnclaveStoreLookResult)) CloudEnclaveCall {
		return func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
			look := &protocol.EnclaveStoreLook{}
			if messageType != protocol.MessageType_ENCLAVE_STORE_LOOK || proto.Unmarshal(body, look) != nil {
				t.Fatalf("a call of %s", messageType)
			}
			result, err := served.look(ctx, look)
			if err != nil {
				return nil, err
			}
			if change != nil {
				change(result)
			}
			return testConfigMarshal(t, result), nil
		}
	}
	for _, behind := range []uint64{0, 1, 3} {
		own := net.statesAt[net.n-behind]
		state, err := readEnclaveStoreLog(t.Context(), served(opened, nil), own, testConfigLogSettings())
		if err != nil || !proto.Equal(state.Pin(), net.log.State().Pin()) {
			t.Fatalf("a device %d entries behind: %v", behind, err)
		}
		if holder, named := state.StoreIndexer(); !named || holder.SidecarId != world.holder.sidecarId {
			t.Fatalf("a device %d entries behind reads the holder %+v", behind, holder)
		}
	}

	// a disk that ends before what this device read
	older := world.disk.mustOpen()
	defer older.close()
	if _, err := readEnclaveStoreLog(t.Context(), served(older, nil), net.log.State(), testConfigLogSettings()); EnclaveStoreRefusalOf(err) != EnclaveStoreRefusedOlder {
		t.Fatalf("an older disk: %v", err)
	}
	for name, change := range map[string]func(result *protocol.EnclaveStoreLookResult){
		"an entry left out": func(result *protocol.EnclaveStoreLookResult) {
			if 3 < len(result.Entries) {
				result.Entries = slices.Delete(result.Entries, 2, 3)
			}
		},
		"an entry changed": func(result *protocol.EnclaveStoreLookResult) {
			if count := len(result.Entries); 0 < count {
				entry := &bridge.AuthEntry{}
				if proto.Unmarshal(result.Entries[count-1], entry) != nil {
					t.Fatal("an entry does not read")
				}
				entry.TimeMs += 1
				result.Entries[count-1] = testConfigMarshal(t, entry)
			}
		},
		"the base's rows changed": func(result *protocol.EnclaveStoreLookResult) {
			if 0 < len(result.Rows) {
				result.Rows[0] ^= 1
			}
		},
		"no entries": func(result *protocol.EnclaveStoreLookResult) { result.Entries, result.More = nil, false },
		"more, and nothing": func(result *protocol.EnclaveStoreLookResult) {
			result.Entries, result.Rows, result.More = nil, nil, true
		},
	} {
		_, err := readEnclaveStoreLog(t.Context(), served(opened, change), net.log.State(), testConfigLogSettings())
		if refusal := EnclaveStoreRefusalOf(err); refusal != EnclaveStoreRefusedOther && refusal != EnclaveStoreRefusedOlder {
			t.Errorf("%s: %v", name, err)
		}
	}
}
