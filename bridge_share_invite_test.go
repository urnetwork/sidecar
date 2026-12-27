//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The server's share rows in memory, as POST /acl/invite, POST /acl/accept-invite and GET and DELETE
// /network/bridge/share/<id> keep them: an invite stored by its code's hash, a claim that names the claiming network, a
// completion stored once, a row gone at either side's end.
type testBridgeShareServer struct {
	stateLock sync.Mutex
	// the network a call comes from
	caller Id
	rows   map[Id]*BridgeShareRow
	codes  map[[sha256.Size]byte]Id
	// each completion's bytes as posted, answered or not
	completions [][]byte
	// answers the next completion with an error after storing nothing
	completeErr error
	// answers the next end with an error, the row staying
	endErr error
	// run as a completion arrives, before it is stored
	onComplete func()
	// run once a look was answered, before the claim that follows it
	onLook func()
	// answers every delete and list with an error, as an api out of reach does
	unreachable bool
	// how many looks were answered, and claims taken
	looks  int
	claims int
	// what a list says of a share beside its row
	paused  map[Id]BridgeSharePause
	granted map[Id]map[Id]int64
	// what each network said of a share as PUT .../statement keeps it, the sharing one's and the accepting one's
	given map[Id][]byte
	taken map[Id][]byte
	// held across a side's call, which sets caller (testBridgeShareSide)
	callLock sync.Mutex
}

func newTestBridgeShareServer(caller Id) *testBridgeShareServer {
	return &testBridgeShareServer{
		caller: caller, rows: map[Id]*BridgeShareRow{}, codes: map[[sha256.Size]byte]Id{},
		paused: map[Id]BridgeSharePause{}, granted: map[Id]map[Id]int64{}, given: map[Id][]byte{}, taken: map[Id][]byte{},
	}
}

// One network's sidecar calling a server two networks' filers share: each call runs as that network's.
type testBridgeShareSide struct {
	server *testBridgeShareServer
	caller Id
}

var _ BridgeShareApi = (*testBridgeShareSide)(nil)

// Runs call as the side's network.
func (self *testBridgeShareSide) as(call func()) {
	self.server.callLock.Lock()
	defer self.server.callLock.Unlock()
	func() {
		self.server.stateLock.Lock()
		defer self.server.stateLock.Unlock()
		self.server.caller = self.caller
	}()
	call()
}

func (self *testBridgeShareSide) InviteBridgeShare(ctx context.Context, args *BridgeShareInviteArgs) (reply *BridgeShareInviteReply, err error) {
	self.as(func() { reply, err = self.server.InviteBridgeShare(ctx, args) })
	return
}

func (self *testBridgeShareSide) LookBridgeShare(ctx context.Context, codeHash []byte) (look *BridgeShareInviteLook, err error) {
	self.as(func() { look, err = self.server.LookBridgeShare(ctx, codeHash) })
	return
}

func (self *testBridgeShareSide) ClaimBridgeShare(ctx context.Context, codeHash []byte, targetTableSha256 []byte) (row *BridgeShareRow, err error) {
	self.as(func() { row, err = self.server.ClaimBridgeShare(ctx, codeHash, targetTableSha256) })
	return
}

func (self *testBridgeShareSide) DeleteBridgeShare(ctx context.Context, shareId Id) (err error) {
	self.as(func() { err = self.server.DeleteBridgeShare(ctx, shareId) })
	return
}

func (self *testBridgeShareSide) ListBridgeShares(ctx context.Context) (listing *BridgeShareListing, err error) {
	self.as(func() { listing, err = self.server.ListBridgeShares(ctx) })
	return
}

func (self *testBridgeShareSide) StateBridgeShare(ctx context.Context, shareId Id, statement []byte) (err error) {
	self.as(func() { err = self.server.StateBridgeShare(ctx, shareId, statement) })
	return
}

func (self *testBridgeShareSide) CompleteBridgeShare(ctx context.Context, shareId Id, aliasTable []byte, version uint64, status BridgeShareAcceptStatus) (row *BridgeShareRow, err error) {
	self.as(func() { row, err = self.server.CompleteBridgeShare(ctx, shareId, aliasTable, version, status) })
	return
}

// A side's network reads only a share it is a side of, as the route answers.
func (self *testBridgeShareSide) GetBridgeShare(ctx context.Context, shareId Id) (row *BridgeShareRow, err error) {
	self.as(func() { row, err = self.server.GetBridgeShare(ctx, shareId) })
	if err == nil && row.SharingNetworkId != self.caller && row.AcceptingNetworkId != self.caller {
		return nil, errors.New("404: no such share")
	}
	return
}

func testBridgeShareRowCopy(row *BridgeShareRow) *BridgeShareRow {
	copied := *row
	copied.TargetTable, copied.AliasTable = bytes.Clone(row.TargetTable), bytes.Clone(row.AliasTable)
	return &copied
}

// Stores an invite of network's as its admin's device would post it.
func (self *testBridgeShareServer) invite(network Id, codeHash []byte, targetTable []byte) Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	shareId := testConfigId(fmt.Sprintf("share %d", len(self.rows)))
	self.rows[shareId] = &BridgeShareRow{ShareId: shareId, SharingNetworkId: network, TargetTable: bytes.Clone(targetTable), TargetTableVersion: 1}
	self.codes[[sha256.Size]byte(codeHash)] = shareId
	return shareId
}

func (self *testBridgeShareServer) InviteBridgeShare(ctx context.Context, args *BridgeShareInviteArgs) (*BridgeShareInviteReply, error) {
	if len(args.CodeHash) != sha256.Size || len(args.TargetTable) == 0 || args.UseCount < 1 {
		return nil, errors.New("400: an invite out of form")
	}
	return &BridgeShareInviteReply{ShareId: self.invite(self.caller, args.CodeHash, args.TargetTable), UseCount: args.UseCount}, nil
}

// The open invite of the code, or the share this caller claimed by it: a code unknown, spent or withdrawn is one 404.
func (self *testBridgeShareServer) coded(codeHash []byte) (*BridgeShareRow, error) {
	row := self.rows[self.codes[[sha256.Size]byte(codeHash)]]
	if row == nil || row.AcceptingNetworkId != (Id{}) && row.AcceptingNetworkId != self.caller {
		return nil, errors.New("404: no such invite")
	}
	return row, nil
}

func (self *testBridgeShareServer) LookBridgeShare(ctx context.Context, codeHash []byte) (*BridgeShareInviteLook, error) {
	look, err := func() (*BridgeShareInviteLook, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		row, err := self.coded(codeHash)
		if err != nil {
			return nil, err
		}
		self.looks += 1
		return &BridgeShareInviteLook{
			SharingNetworkId: row.SharingNetworkId, SharingNetworkName: "the other network's name",
			TargetTable: bytes.Clone(row.TargetTable), TargetTableVersion: row.TargetTableVersion, ExpireTime: time.UnixMilli(1),
		}, nil
	}()
	if err == nil && self.onLook != nil {
		self.onLook()
	}
	return look, err
}

func (self *testBridgeShareServer) ClaimBridgeShare(ctx context.Context, codeHash []byte, targetTableSha256 []byte) (*BridgeShareRow, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row, err := self.coded(codeHash)
	if err != nil {
		return nil, err
	}
	if tableSha256 := sha256.Sum256(row.TargetTable); !bytes.Equal(tableSha256[:], targetTableSha256) {
		return nil, errors.New("409: the table is another")
	}
	self.claims += 1
	row.AcceptingNetworkId = self.caller
	return testBridgeShareRowCopy(row), nil
}

func (self *testBridgeShareServer) DeleteBridgeShare(ctx context.Context, shareId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.endErr; err != nil {
		self.endErr = nil
		return err
	}
	row := self.rows[shareId]
	switch {
	case self.unreachable:
		return errors.New("the api is out of reach")
	case row == nil || row.SharingNetworkId != self.caller && row.AcceptingNetworkId != self.caller:
		return &SidecarApiError{Status: 404}
	}
	delete(self.rows, shareId)
	delete(self.given, shareId)
	delete(self.taken, shareId)
	return nil
}

// Keeps what a side says of a share, held to its form, its side and the order of the log as the route holds it.
func (self *testBridgeShareServer) StateBridgeShare(ctx context.Context, shareId Id, statement []byte) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unreachable {
		return errors.New("the api is out of reach")
	}
	row := self.rows[shareId]
	if row == nil {
		return &SidecarApiError{Status: 404}
	}
	_, read, err := bridge.ReadShareStatement(statement, nil)
	if err != nil {
		return err
	}
	kept, network := self.given, row.SharingNetworkId
	if read.GetSide() == bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN {
		kept, network = self.taken, row.AcceptingNetworkId
	}
	if network != self.caller || !bytes.Equal(read.GetNetworkId(), network.Bytes()) || !bytes.Equal(read.GetShareId(), shareId.Bytes()) ||
		!bytes.Equal(read.GetTargetTableSha256(), BridgeShareTableSha256(row.TargetTable)) || !bytes.Equal(read.GetAliasTableSha256(), BridgeShareTableSha256(row.AliasTable)) {
		return &SidecarApiError{Status: 409, Code: "share_statement_refused"}
	}
	if _, before, err := bridge.ReadShareStatement(kept[shareId], nil); err == nil && read.GetLogVersion() < before.GetLogVersion() {
		return &SidecarApiError{Status: 409, Code: "share_statement_old"}
	}
	kept[shareId] = bytes.Clone(statement)
	return nil
}

// The statement kept of a side, nil for none.
func (self *testBridgeShareServer) statement(shareId Id, side bridge.BridgeShareSide) *bridge.BridgeShareStatement {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.given
	if side == bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_TAKEN {
		kept = self.taken
	}
	_, statement, _ := bridge.ReadShareStatement(kept[shareId], nil)
	return statement
}

// The device of the other network's admin that made its invites by hand, and what its sealed tables say of it.
var testBridgeShareVoucherId = testConfigId("the other network's admin's device")

func testBridgeShareVouchers() []*bridge.BridgeShareVoucher {
	keyHash := bridge.SigningKeyHash(testConfigSigningKey("the other network's admin").PublicKey())
	return []*bridge.BridgeShareVoucher{{SidecarId: testBridgeShareVoucherId.Bytes(), IdentityKeySha256: keyHash[:]}}
}

// testBridgeShareTargets as an invite's table carries them: with the device whose word on the share is to be believed.
func testBridgeShareInviteTargets(lengths ...uint32) *bridge.BridgeShareTargets {
	targets := testBridgeShareTargets(lengths...)
	targets.Vouchers = testBridgeShareVouchers()
	return targets
}

// What that device says of the share: hosts serve it, each until its end.
func testBridgeShareGivenStatement(row *BridgeShareRow, hosts map[Id]int64) []byte {
	statement := &bridge.BridgeShareStatement{
		ShareId: row.ShareId.Bytes(), Side: bridge.BridgeShareSide_BRIDGE_SHARE_SIDE_GIVEN,
		NetworkId: row.SharingNetworkId.Bytes(), OtherNetworkId: row.AcceptingNetworkId.Bytes(),
		TargetTableSha256: BridgeShareTableSha256(row.TargetTable), AliasTableSha256: BridgeShareTableSha256(row.AliasTable),
		LogVersion: 1, Vouchers: testBridgeShareVouchers(),
	}
	hostIds := []Id{}
	for hostId := range hosts {
		hostIds = append(hostIds, hostId)
	}
	slices.SortFunc(hostIds, Id.Cmp)
	for _, hostId := range hostIds {
		statement.Devices = append(statement.Devices, &bridge.BridgeShareDevice{SidecarId: hostId.Bytes(), EndsMs: hosts[hostId]})
		statement.IssuedMs = max(statement.IssuedMs, hosts[hostId]-time.Hour.Milliseconds())
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
	if err != nil {
		panic(err)
	}
	key := testConfigSigningKey("the other network's admin")
	signature, err := key.SigningKey().Sign(bridge.SignedPurposeBridge, bridge.SignedType_SIGNED_SHARE_STATEMENT, body)
	if err != nil {
		panic(err)
	}
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body: body, SignerId: testBridgeShareVoucherId.Bytes(), Signature: signature,
		Type: uint32(bridge.SignedType_SIGNED_SHARE_STATEMENT), PublicKey: key.PublicKey(),
	})
	if err != nil {
		panic(err)
	}
	return signedBytes
}

func (self *testBridgeShareServer) ListBridgeShares(ctx context.Context) (*BridgeShareListing, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unreachable {
		return nil, errors.New("the api is out of reach")
	}
	listing := &BridgeShareListing{}
	for shareId, row := range self.rows {
		if row.SharingNetworkId != self.caller && row.AcceptingNetworkId != self.caller {
			continue
		}
		listed := &BridgeShareListed{
			ShareId: shareId, SharingNetworkId: row.SharingNetworkId, AcceptingNetworkId: row.AcceptingNetworkId, AcceptStatus: row.AcceptStatus,
			TargetTableVersion: row.TargetTableVersion, AliasTableVersion: row.AliasTableVersion, Paused: self.paused[shareId],
		}
		if row.SharingNetworkId == self.caller && row.AcceptingNetworkId == (Id{}) {
			listed.InviteExpireTime = time.UnixMilli(1)
		}
		listed.GivenStatement = bytes.Clone(self.given[shareId])
		if row.AcceptingNetworkId == self.caller {
			listed.TakenStatement = bytes.Clone(self.taken[shareId])
			if hosts := self.granted[shareId]; hosts != nil {
				listed.GivenStatement = testBridgeShareGivenStatement(row, hosts)
			}
		}
		listing.Shares = append(listing.Shares, listed)
	}
	return listing, nil
}

func (self *testBridgeShareServer) CompleteBridgeShare(ctx context.Context, shareId Id, aliasTable []byte, version uint64, status BridgeShareAcceptStatus) (*BridgeShareRow, error) {
	if self.onComplete != nil {
		self.onComplete()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.completions = append(self.completions, bytes.Clone(aliasTable))
	if err := self.completeErr; err != nil {
		self.completeErr = nil
		return nil, err
	}
	row := self.rows[shareId]
	switch {
	case row == nil || row.AcceptingNetworkId != self.caller || len(aliasTable) == 0:
		return nil, errors.New("403: no claim of this network's")
	case row.AcceptStatus != "" && !bytes.Equal(row.AliasTable, aliasTable):
		return nil, errors.New("409: the completion is stored")
	}
	row.AliasTable, row.AliasTableVersion, row.AcceptStatus = bytes.Clone(aliasTable), version, status
	return testBridgeShareRowCopy(row), nil
}

func (self *testBridgeShareServer) GetBridgeShare(ctx context.Context, shareId Id) (*BridgeShareRow, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row := self.rows[shareId]
	if row == nil {
		return nil, errors.New("404: no such share")
	}
	return testBridgeShareRowCopy(row), nil
}

func (self *testBridgeShareServer) row(shareId Id) *BridgeShareRow {
	row, _ := self.GetBridgeShare(context.Background(), shareId)
	return row
}

// Heads that run a hook as a head is read: after a view took its state and before it plans, where another accept's
// alias lands.
type testBridgeShareHeads struct {
	*testBridgeFileHeads
	stateLock  sync.Mutex
	beforeRead []func()
}

func (self *testBridgeShareHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	self.stateLock.Lock()
	var hook func()
	if 0 < len(self.beforeRead) {
		hook, self.beforeRead = self.beforeRead[0], self.beforeRead[1:]
	}
	self.stateLock.Unlock()
	if hook != nil {
		hook()
	}
	return self.testBridgeFileHeads.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// A filer world with the share acts: the world's network is one side, and the other side is made by hand under other.
type testBridgeShareWorld struct {
	*testBridgeFileWorld
	server *testBridgeShareServer
	keys   *testBridgeShareKeys
	heads  *testBridgeShareHeads
	filer  *BridgeFiler
	other  Id
}

func newTestBridgeShareWorld(t *testing.T, admin bool) *testBridgeShareWorld {
	t.Helper()
	return newTestBridgeShareWorldOf(t, admin, "network")
}

// newTestBridgeShareWorld on a network whose id networkLabel names, so two worlds stand for a share's two networks.
func newTestBridgeShareWorldOf(t *testing.T, admin bool, networkLabel string) *testBridgeShareWorld {
	t.Helper()
	world := newTestBridgeFileWorldOf(t, admin, networkLabel)
	keys := newTestBridgeShareKeys(t)
	self := &testBridgeShareWorld{
		testBridgeFileWorld: world, server: newTestBridgeShareServer(world.net.networkId), keys: keys,
		heads: &testBridgeShareHeads{testBridgeFileHeads: world.heads}, other: testConfigId("the other network"),
	}
	filer, err := NewBridgeFiler(&BridgeFilerArgs{
		Sidecar: world.sidecar, Config: testBridgeFileConfig{net: world.net}, Heads: self.heads,
		Grants:     NewAclGrantFiler(world.sidecar, world.engine),
		HeadWriter: func() BridgeHeadWriter { return world.heads },
		Records:    func() (RecordWriter, error) { return world.records, nil },
		Store:      world.store, Random: mathrand.NewChaCha8([32]byte{0x21}), Clock: world.clock, Log: NewNoopLogger(),
		Share: &BridgeShareFilerArgs{Api: self.server, Keys: keys.keyring},
	})
	if err != nil {
		t.Fatal(err)
	}
	self.filer = filer
	return self
}

// The other network's invite of targets, made by hand: its code, its seal and the share the server holds.
func (self *testBridgeShareWorld) invited(targets *bridge.BridgeShareTargets) (code []byte, seal *BridgeShareSeal, shareId Id) {
	self.t.Helper()
	if len(targets.GetVouchers()) == 0 {
		targets.Vouchers = testBridgeShareVouchers()
	}
	code = bytes.Repeat([]byte{byte(0xc0 + len(self.server.rows))}, bridgeShareCodeByteCount)
	seal, err := NewBridgeShareSeal(code, self.other, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	sealed, err := seal.Seal(BridgeShareLabelTargets, Id{}, 1, targets, mathrand.NewChaCha8([32]byte{0x22}))
	if err != nil {
		self.t.Fatal(err)
	}
	codeHash := sha256.Sum256(code)
	return code, seal, self.server.invite(self.other, codeHash[:], sealed)
}

// Another accept's alias taking the upper block at hostBits, filed by the owner's device.
func (self *testBridgeShareWorld) competitor(hostBits uint32, length uint32) {
	self.t.Helper()
	body := testBridgeShareAliasBody(fmt.Sprintf("a competing share %x", hostBits), 0, &bridge.BridgeIpv4Prefix{Address: testBridgeIpv4(100, 80, 0, 0) | hostBits, Length: length})
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_BRIDGE_ALIAS, self.net.bridgeAliasAt(body, 1))
}

// The accept a person makes: the look, and the yes to what it showed.
func testBridgeShareAccept(ctx context.Context, filer *BridgeFiler, origin *BridgeFileOrigin, code []byte) (*BridgeShareAccepted, error) {
	look, err := filer.LookInvite(ctx, origin, code)
	if err != nil {
		return nil, err
	}
	return filer.AcceptInvite(ctx, origin, code, look.Digest)
}

// The share's aliases the world's ledger holds in force, by target index.
func (self *testBridgeShareWorld) aliases(shareId Id) map[uint32]*BridgeLedgerAlias {
	return bridgeShareAliasesHeld(self.ledger(), shareId)
}

// §17.9's accept, D-BRIDGE-20: the accepting admin's device opens the target table, files one alias a target with the
// target's host and identity key at the preflight's blocks, and posts active only once its own ledger shows each in
// force: the completion carries the sealed aliases and the sealed ShareKey, and the head holds the share's first
// signer.
func TestAcceptReportsActiveOnlyWhenItsLedgerDoes(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	targets := testBridgeShareTargets(32, 28)
	code, seal, shareId := world.invited(targets)
	inForceAtCompletion := -1
	world.server.onComplete = func() { inForceAtCompletion = len(world.aliases(shareId)) }
	accepted, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.Status != BridgeShareAcceptStatusActive || accepted.ShareId != shareId || accepted.SharingNetworkId != world.other || len(accepted.Aliases) != 2 {
		t.Fatalf("the accept: %+v", accepted)
	}
	if inForceAtCompletion != 2 {
		t.Fatalf("the completion was posted with %d aliases in force", inForceAtCompletion)
	}
	held := world.aliases(shareId)
	for position, target := range targets.GetTargets() {
		alias := held[target.GetIndex()]
		if alias == nil || !bytes.Equal(alias.Body.GetHost(), target.GetHostSidecarId()) ||
			!bytes.Equal(alias.Body.GetHostIdentityPublicKey(), target.GetHostIdentityPublicKey()) ||
			!bytes.Equal(alias.Body.GetSharingNetworkId(), world.other.Bytes()) || alias.Signer != world.hostId {
			t.Fatalf("target %d's alias: %+v", position, alias)
		}
		if alias.Body.GetAliasPrefix().GetAddress()&0xffff != accepted.Aliases[position].GetAliasHostBits() || alias.Body.GetAliasPrefix().GetAddress()>>16 != testBridgeIpv4(100, 80, 0, 0)>>16 {
			t.Errorf("target %d's alias is at %x", position, alias.Body.GetAliasPrefix().GetAddress())
		}
	}
	// first fit from the bottom of the upper half: the /32 past .0, the /28 aligned after it
	if accepted.Aliases[0].GetAliasHostBits() != 0x8001 || accepted.Aliases[1].GetAliasHostBits() != 0x8010 {
		t.Errorf("the plan: %v", accepted.Aliases)
	}
	// what the sharing network reads: both seals open under K for this network, and hold what the ledger does
	row := world.server.row(shareId)
	opened, err := OpenBridgeShareRow(seal, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	sharePublicKey, err := world.keys.keyring.PublicKey(ctx, shareId)
	if err != nil {
		t.Fatal(err)
	}
	if opened.AcceptStatus != BridgeShareAcceptStatusActive || opened.AcceptingNetworkId != world.net.networkId ||
		!bytes.Equal(opened.SharePublicKey, sharePublicKey) || !proto.Equal(opened.Aliases, &bridge.BridgeShareAliases{Aliases: accepted.Aliases}) {
		t.Fatalf("what the sharing network opens: %+v", opened)
	}
	// the first signer is in the head, certified by the ShareKey for the config's generation
	head, _ := world.heads.savedHead()
	use, err := ReadBridgeShareSigner(head, shareId)
	if err != nil || use == nil || use.Generation != 1 {
		t.Fatalf("the share's signer: %v, %v", use, err)
	}
	if _, err := bridge.VerifyShareCert(use.CertSigned, &bridge.ShareCertCheck{
		ShareId: shareId.Bytes(), ShareKeySha256: testSigningKeyHash(sharePublicKey), NowMs: world.clock.Now().UnixMilli(), Generation: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if names, _ := world.filer.recordNames(bridgeFileShareAcceptPrefix); len(names) != 0 {
		t.Errorf("the completion's record stayed: %v", names)
	}
	// a second accept of the completed share files nothing and answers what stands
	posts := world.api.postCount()
	again, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code)
	if err != nil || again.Status != BridgeShareAcceptStatusActive || !bytes.Equal(again.SharePublicKey, sharePublicKey) || world.api.postCount() != posts {
		t.Fatalf("a second accept: %+v, %v", again, err)
	}

	// the release ends each alias, which drains
	released, err := world.filer.ReleaseShare(ctx, world.confirmed(), shareId)
	if err != nil || released != 2 || len(world.aliases(shareId)) != 0 || len(world.ledger().DrainingAliases()) != 2 {
		t.Fatalf("the release: %d, %v", released, err)
	}
	if _, err := world.filer.ReleaseShare(ctx, world.confirmed(), shareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("a second release: %v", err)
	}
}

// On ur daemon, which runs no general config writer, a person accepts and activates a share through the writer for
// confirmed saves alone (QD-1205), and the accepting device holds what the share's signer is renewed with.
func TestShareSavesThroughTheConfirmedWriter(t *testing.T) {
	ctx := context.Background()
	accepting := newTestBridgeShareWorld(t, true)
	accepting.filer.args.HeadWriter = func() BridgeHeadWriter { return nil }
	code, _, shareId := accepting.invited(testBridgeShareTargets(32))
	if _, err := testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), code); !errors.Is(err, ErrBridgeFileRefused) || accepting.api.postCount() != 0 {
		t.Fatalf("an accept with no writer: %v", err)
	}
	accepting.filer.args.ConfirmedHeadWriter = func() BridgeHeadWriter { return accepting.heads }
	if _, err := testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), code); err != nil {
		t.Fatal(err)
	}
	head, _ := accepting.heads.savedHead()
	first, err := ReadBridgeShareSigner(head, shareId)
	if err != nil || first == nil {
		t.Fatalf("the share's first signer: %v, %v", first, err)
	}
	// it renews through the log client's own confirmed writer, which can publish a renewal alone
	renewer, err := accepting.filer.shareRenewer(&ConfigClient{})
	if err != nil {
		t.Fatal(err)
	}
	if shares, err := renewer.args.Keyring.Shares(ctx); err != nil || len(shares) != 1 || shares[0] != shareId {
		t.Fatalf("the renewer holds the keys of %v: %v", shares, err)
	}
	if generation, err := renewer.args.Generation(ctx); err != nil || generation != first.Generation {
		t.Fatalf("the renewer certifies for generation %d, the accept for %d: %v", generation, first.Generation, err)
	}

	sharing := newTestBridgeShareWorld(t, true)
	sharing.withSharesRule()
	sharing.filer.args.HeadWriter, sharing.filer.args.ConfirmedHeadWriter = nil, func() BridgeHeadWriter { return sharing.heads }
	invite, err := sharing.filer.Invite(ctx, sharing.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
		{Host: sharing.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sharing.completed(invite, 0x8100)
	preview, err := sharing.filer.PreviewShare(ctx, sharing.confirmed(), invite.ShareId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sharing.filer.ActivateShare(ctx, sharing.confirmed(), preview, 0); err != nil {
		t.Fatal(err)
	}
	if head, _ := sharing.heads.savedHead(); len(ReadBridgeShareGrants(head)) != 1 {
		t.Fatal("the activation left no pin file")
	}
}

// An accept is a person's confirmed command on an admin's device with the invite's code: an agent's, a member's, one
// with another code, or one on a device that could not write the share's signer claims and files nothing.
func TestAcceptRefusesWhoMayNotAccept(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	code, _, shareId := world.invited(testBridgeShareTargets(32))
	if _, err := testBridgeShareAccept(ctx, world.filer, world.mcp(), code); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an agent's accept: %v", err)
	}
	if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code[:16]); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("a short code: %v", err)
	}
	if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), bytes.Repeat([]byte{0x01}, bridgeShareCodeByteCount)); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("another code: %v", err)
	}
	// a code of this share's hash that derives another key opens nothing: the server's row under a forged table
	forged := newTestBridgeShareServer(world.net.networkId)
	otherSeal, _ := NewBridgeShareSeal(bytes.Repeat([]byte{0x02}, bridgeShareCodeByteCount), world.other, nil)
	sealed, _ := otherSeal.Seal(BridgeShareLabelTargets, Id{}, 1, testBridgeShareTargets(32), mathrand.NewChaCha8([32]byte{0x24}))
	codeHash := sha256.Sum256(code)
	forged.invite(world.other, codeHash[:], sealed)
	world.filer.args.Share.Api = forged
	if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code); !errors.Is(err, ErrBridgeShareSeal) {
		t.Errorf("a table the code does not open: %v", err)
	}
	world.filer.args.Share.Api = world.server
	// no keyring
	world.filer.args.Share.Keys = nil
	if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("no keyring: %v", err)
	}
	if world.api.postCount() != 0 || world.server.row(shareId).AcceptingNetworkId != (Id{}) || len(world.server.completions) != 0 {
		t.Fatal("a refused accept claimed or filed")
	}
	member := newTestBridgeShareWorld(t, false)
	memberCode, _, _ := member.invited(testBridgeShareTargets(32))
	if _, err := testBridgeShareAccept(ctx, member.filer, member.confirmed(), memberCode); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("a member's accept: %v", err)
	}
	if member.api.postCount() != 0 {
		t.Fatal("a member's accept filed")
	}
}

// D-BRIDGE-20's refusals: a target wider than the upper /17 can never fit and is refused too_large, a table with no
// room is refused no_space, each posted with a sealed shortfall the sharing network opens, and neither files an alias
// or makes a key.
func TestAcceptPostsItsRefusalWithItsShortfall(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		targets *bridge.BridgeShareTargets
		status  BridgeShareAcceptStatus
		reason  error
		index   uint32
	}{
		{name: "a /16", targets: testBridgeShareTargets(32, 16), status: BridgeShareAcceptStatusRefusedTooLarge, reason: ErrBridgeShareTooLarge, index: 1},
		{name: "two /17s", targets: testBridgeShareTargets(17, 17), status: BridgeShareAcceptStatusRefusedNoSpace, reason: ErrBridgeShareNoSpace, index: 1},
	} {
		code, seal, shareId := world.invited(c.targets)
		_, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code)
		refusal := (*BridgeShareRefusal)(nil)
		if !errors.Is(err, ErrBridgeFileRefused) || !errors.As(err, &refusal) || !errors.Is(err, c.reason) {
			t.Fatalf("%s: %v", c.name, err)
		}
		opened, err := OpenBridgeShareRow(seal, world.server.row(shareId), nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if opened.AcceptStatus != c.status || opened.Aliases != nil || len(opened.SharePublicKey) != 0 || opened.Shortfall.GetIndex() != c.index ||
			!proto.Equal(opened.Shortfall, refusal.Shortfall) {
			t.Errorf("%s: the sharing network opens %+v", c.name, opened)
		}
		if _, err := world.keys.keyring.PublicKey(ctx, shareId); !errors.Is(err, ErrBridgeShareKeyAbsent) {
			t.Errorf("%s: a refused share made a key: %v", c.name, err)
		}
		// a refusal is final
		if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("%s: a second accept: %v", c.name, err)
		}
	}
	if world.api.postCount() != 0 {
		t.Fatalf("a refused accept filed %d statements", world.api.postCount())
	}
	if head, _ := world.heads.savedHead(); head != nil {
		t.Fatal("a refused accept wrote a head")
	}
}

// §22.7's oversized (/8, /16) and full-block shares, refused with their reason end to end (BRIDGE-M6-08; §17.9's space
// row, D-BRIDGE-20): two networks' filers over one routes' fake. The sharing network's filer invites; the accepting
// network's filer claims, opens the target table, refuses at its preflight and posts its sealed shortfall, filing and
// keying nothing; and the sharing network's approving admin is shown the refusal, the accepting network and the same
// figures, and its activation files nothing and writes no head. A full block is the accepting network's upper /17
// taken whole, by another share's alias or by the first of two /17 targets.
func TestARefusedShareShowsItsReasonToTheSharingNetwork(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		prefixes []string
		// another share's alias takes the accepting network's whole upper /17 first
		full   bool
		status BridgeShareAcceptStatus
		reason error
		index  uint32
	}{
		{name: "a /8", prefixes: []string{"10.0.0.0/8"}, status: BridgeShareAcceptStatusRefusedTooLarge, reason: ErrBridgeShareTooLarge, index: 0},
		{name: "a /16", prefixes: []string{"192.168.7.0/24", "172.16.0.0/16"}, status: BridgeShareAcceptStatusRefusedTooLarge, reason: ErrBridgeShareTooLarge, index: 1},
		{name: "a full block", prefixes: []string{"192.168.7.9/32"}, full: true, status: BridgeShareAcceptStatusRefusedNoSpace, reason: ErrBridgeShareNoSpace, index: 0},
		{name: "two /17s", prefixes: []string{"192.168.0.0/17", "192.168.128.0/17"}, status: BridgeShareAcceptStatusRefusedNoSpace, reason: ErrBridgeShareNoSpace, index: 1},
	} {
		sharing := newTestBridgeShareWorldOf(t, true, "the sharing network")
		sharing.withSharesRule()
		accepting := newTestBridgeShareWorldOf(t, true, "the accepting network")
		routes := newTestBridgeShareServer(Id{})
		sharing.filer.args.Share.Api = &testBridgeShareSide{server: routes, caller: sharing.net.networkId}
		accepting.filer.args.Share.Api = &testBridgeShareSide{server: routes, caller: accepting.net.networkId}
		if c.full {
			accepting.competitor(0x8000, 17)
		}
		requests := []*BridgeShareTargetRequest{}
		for _, prefix := range c.prefixes {
			requests = append(requests, &BridgeShareTargetRequest{Host: sharing.hostId, Prefix: netip.MustParsePrefix(prefix)})
		}
		invite, err := sharing.filer.Invite(ctx, sharing.confirmed(), &BridgeShareInviteRequest{Targets: requests})
		if err != nil {
			t.Fatalf("%s: the invite: %v", c.name, err)
		}

		postCount := accepting.api.postCount()
		_, err = testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), invite.Code)
		refusal := (*BridgeShareRefusal)(nil)
		if !errors.Is(err, ErrBridgeFileRefused) || !errors.As(err, &refusal) || !errors.Is(err, c.reason) {
			t.Fatalf("%s: the accept: %v", c.name, err)
		}
		if accepting.api.postCount() != postCount {
			t.Errorf("%s: the refused accept filed %d statements", c.name, accepting.api.postCount()-postCount)
		}
		if head, _ := accepting.heads.savedHead(); head != nil {
			t.Errorf("%s: the refused accept wrote a head", c.name)
		}
		if _, err := accepting.keys.keyring.PublicKey(ctx, invite.ShareId); !errors.Is(err, ErrBridgeShareKeyAbsent) {
			t.Errorf("%s: the refused share made a key: %v", c.name, err)
		}

		preview, err := sharing.filer.PreviewShare(ctx, sharing.confirmed(), invite.ShareId)
		if err != nil {
			t.Fatalf("%s: the preview: %v", c.name, err)
		}
		if preview.Status != c.status || preview.AcceptingNetworkId != accepting.net.networkId || preview.Aliases != nil ||
			len(preview.SharePublicKey) != 0 || preview.Shortfall.GetIndex() != c.index || !proto.Equal(preview.Shortfall, refusal.Shortfall) {
			t.Errorf("%s: the sharing network is shown %+v, the refusal %v", c.name, preview, refusal.Shortfall)
		}
		if c.full && (preview.Shortfall.GetFreeAddressCount() != 0 || preview.Shortfall.GetLargestFreeLength() != bridgeShareNoFreeLength) {
			t.Errorf("%s: a full block's figures: %v", c.name, preview.Shortfall)
		}
		if _, err := sharing.filer.ActivateShare(ctx, sharing.confirmed(), preview, 0); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("%s: the refused share's activation: %v", c.name, err)
		}
		if head, _ := sharing.heads.savedHead(); head != nil || sharing.api.postCount() != 0 {
			t.Errorf("%s: the refused share's activation filed or wrote a head", c.name)
		}
		// the refusal is final for the accepting network too
		if _, err := testBridgeShareAccept(ctx, accepting.filer, accepting.confirmed(), invite.Code); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("%s: a second accept: %v", c.name, err)
		}
	}
}

// A concurrent accept (D-BRIDGE-20): another alias takes the planned block between this accept's plan and its filing,
// so its alias is void. It plans again on the ledger as it stands and reports active with the block it holds.
func TestAcceptPlansAgainWhenItsAliasIsVoid(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	code, seal, shareId := world.invited(testBridgeShareTargets(24, 24))
	look, err := world.filer.LookInvite(ctx, world.confirmed(), code)
	if err != nil {
		t.Fatal(err)
	}
	// lands after the accept read its state and before it files: the first /24 of the upper half
	world.heads.beforeRead = []func(){func() { world.competitor(0x8000, 24) }}
	posts := world.api.postCount()
	accepted, err := world.filer.AcceptInvite(ctx, world.confirmed(), code, look.Digest)
	if err != nil {
		t.Fatal(err)
	}
	// two aliases, the release of the one that landed, and two again
	if filed := world.api.postCount() - posts; filed != 5 {
		t.Fatalf("the accept filed %d statements", filed)
	}
	if accepted.Status != BridgeShareAcceptStatusActive || len(accepted.Aliases) != 2 {
		t.Fatalf("the accept: %+v", accepted)
	}
	held := world.aliases(shareId)
	if len(held) != 2 {
		t.Fatalf("%d aliases in force", len(held))
	}
	for _, alias := range accepted.Aliases {
		if alias.GetAliasHostBits() < 0x8100 {
			t.Errorf("an alias inside the block another accept holds: %x", alias.GetAliasHostBits())
		}
		if got := held[alias.GetIndex()].Body.GetAliasPrefix().GetAddress() & 0xffff; got != alias.GetAliasHostBits() {
			t.Errorf("the table says %x and the ledger %x", alias.GetAliasHostBits(), got)
		}
	}
	opened, err := OpenBridgeShareRow(seal, world.server.row(shareId), nil)
	if err != nil || !proto.Equal(opened.Aliases, &bridge.BridgeShareAliases{Aliases: accepted.Aliases}) {
		t.Fatalf("the posted table is not the ledger's: %v", err)
	}
}

// Three plans at most: an accept whose every plan loses its block releases what landed and refuses no_space.
func TestAcceptRefusesNoSpaceAfterThreePlans(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	code, seal, shareId := world.invited(testBridgeShareTargets(24, 24))
	look, err := world.filer.LookInvite(ctx, world.confirmed(), code)
	if err != nil {
		t.Fatal(err)
	}
	// each view the accept takes is followed by another accept's alias at the block it will plan first
	next := uint32(0x8000)
	take := func() {
		world.competitor(next, 24)
		next += 0x0200
	}
	world.heads.beforeRead = []func(){take}
	world.server.onComplete = nil
	hooked := &testBridgeShareVoidingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}, world: world, take: take}
	world.filer.args.Config = hooked
	_, err = world.filer.AcceptInvite(ctx, world.confirmed(), code, look.Digest)
	refusal := (*BridgeShareRefusal)(nil)
	if !errors.As(err, &refusal) || !errors.Is(err, ErrBridgeShareNoSpace) {
		t.Fatalf("an accept that lost three plans: %v", err)
	}
	if hooked.plans != 3 {
		t.Errorf("%d plans were filed", hooked.plans)
	}
	if held := world.aliases(shareId); len(held) != 0 {
		t.Errorf("%d aliases stayed in force", len(held))
	}
	opened, err := OpenBridgeShareRow(seal, world.server.row(shareId), nil)
	if err != nil || opened.AcceptStatus != BridgeShareAcceptStatusRefusedNoSpace || opened.Shortfall == nil {
		t.Fatalf("the refusal the sharing network opens: %+v, %v", opened, err)
	}
}

// A config whose state, read right after a plan's aliases applied, is followed by another accept's alias: the next
// plan's first block is taken before it files.
type testBridgeShareVoidingConfig struct {
	testBridgeFileConfig
	world *testBridgeShareWorld
	take  func()
	plans int
}

func (self *testBridgeShareVoidingConfig) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	state, err := self.testBridgeFileConfig.WaitFor(ctx, n)
	// a wait follows each filing: count the plans by the aliases in force after it, and void the next plan's block
	if len(self.world.aliases(testConfigId("share 0"))) != 0 {
		self.plans += 1
		self.world.heads.stateLock.Lock()
		self.world.heads.beforeRead = append(self.world.heads.beforeRead, nil, self.take)
		self.world.heads.stateLock.Unlock()
	}
	return state, err
}

// A kill between the completion's post and its answer: the bytes were kept first, so the accept run again posts the
// same bytes and files no alias a second time.
func TestAcceptPostsTheSameCompletionAfterAKill(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	ctx := context.Background()
	code, _, shareId := world.invited(testBridgeShareTargets(32, 26))
	world.server.completeErr = errors.New("the answer was lost")
	if _, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code); !errors.Is(err, ErrBridgeFileUncertain) {
		t.Fatalf("an unanswered completion: %v", err)
	}
	if names, _ := world.filer.recordNames(bridgeFileShareAcceptPrefix); len(names) != 1 {
		t.Fatalf("the completion's record: %v", names)
	}
	posts := world.api.postCount()
	_, saves := world.heads.savedHead()
	accepted, err := testBridgeShareAccept(ctx, world.filer, world.confirmed(), code)
	if err != nil || accepted.Status != BridgeShareAcceptStatusActive {
		t.Fatalf("the accept run again: %+v, %v", accepted, err)
	}
	if len(world.server.completions) != 2 || !bytes.Equal(world.server.completions[0], world.server.completions[1]) {
		t.Fatal("the second completion is not the first's bytes")
	}
	if _, again := world.heads.savedHead(); world.api.postCount() != posts || again != saves {
		t.Fatal("the accept run again filed or wrote a head")
	}
	if world.server.row(shareId).AcceptStatus != BridgeShareAcceptStatusActive {
		t.Fatal("the share is not active")
	}
}

// §17.9's invite: the target table carries each host's identity key from this network's own state, sealed under the
// code's key at version 1 with the code's hash; the key is kept for the activation and the code is kept nowhere. An
// agent, a member, and a target that is no admitted sidecar are refused before anything is posted.
func TestInviteSealsItsTargetsAndKeepsItsKey(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	ctx := context.Background()
	request := &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
		{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
		{Host: world.hostId, Prefix: netip.MustParsePrefix("10.1.2.3/32"), Protocol: 6, Ports: []*bridge.BridgePortRange{{First: 443, Last: 443}}},
	}}
	invite, err := world.filer.Invite(ctx, world.confirmed(), request)
	if err != nil {
		t.Fatal(err)
	}
	if len(invite.Code) != bridgeShareCodeByteCount || bytes.Contains([]byte(fmt.Sprintf("%v %+v %#v", invite, *invite, invite)), []byte(fmt.Sprintf("%x", invite.Code[:6]))) {
		t.Fatal("the invite's code is short or prints")
	}
	row := world.server.row(invite.ShareId)
	seal, err := NewBridgeShareSeal(invite.Code, world.net.networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenBridgeShareRow(seal, row, nil)
	if err != nil {
		t.Fatal(err)
	}
	if row.TargetTableVersion != 1 || len(opened.Targets.GetTargets()) != 2 {
		t.Fatalf("the table: %+v", opened.Targets)
	}
	identityKey := world.sidecar.currentIdentity().IdentityPublicKey
	for index, target := range opened.Targets.GetTargets() {
		if target.GetIndex() != uint32(index) || !bytes.Equal(target.GetHostSidecarId(), world.hostId.Bytes()) || !bytes.Equal(target.GetHostIdentityPublicKey(), identityKey) {
			t.Errorf("target %d: %+v", index, target)
		}
	}
	codeHash := sha256.Sum256(invite.Code)
	if world.server.codes[codeHash] != invite.ShareId {
		t.Error("the invite is not stored under its code's hash")
	}
	record, err := world.filer.shareInvite(invite.ShareId)
	if err != nil || !bytes.Equal(record.TableKey, seal.TableKey()) || !bytes.Equal(record.TargetTableSha256, BridgeShareTableSha256(row.TargetTable)) {
		t.Fatalf("the invite's record: %v", err)
	}
	for name, file := range world.store.files {
		if bytes.Contains(file, invite.Code) || bytes.Contains(file, []byte(fmt.Sprintf("%x", invite.Code))) {
			t.Errorf("%s holds the code", name)
		}
	}
	shares := len(world.server.rows)
	for name, refused := range map[string]func() error{
		"an agent's invite": func() error { _, err := world.filer.Invite(ctx, world.mcp(), request); return err },
		"no target": func() error {
			_, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{})
			return err
		},
		"a target that is no sidecar of this network": func() error {
			_, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
				{Host: testConfigId("no such host"), Prefix: netip.MustParsePrefix("192.168.7.0/24")},
			}})
			return err
		},
		"an IPv6 target": func() error {
			_, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
				{Host: world.hostId, Prefix: netip.MustParsePrefix("fd00::/64")},
			}})
			return err
		},
	} {
		if err := refused(); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	member := newTestBridgeShareWorld(t, false)
	if _, err := member.filer.Invite(ctx, member.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
		{Host: member.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
	}}); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("a member's invite: %v", err)
	}
	if len(world.server.rows) != shares || len(member.server.rows) != 0 {
		t.Fatal("a refused invite was posted")
	}
}

// One address of the network's block is a target only at the device that holds it: another device's, and one nobody holds,
// are refused before anything is posted, since the device named would answer there with its own ports.
func TestInviteTakesNoOtherDevicesAddress(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	ctx := context.Background()
	own, err := world.filer.ClaimAddress(ctx, world.confirmed(), netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	laptop, err := world.filer.AssignAddress(ctx, world.confirmed(), world.laptop.sidecarId, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	free := netip.MustParseAddr("100.80.77.7")
	if own.Address == free || laptop.Address == free {
		t.Fatal("the free address was drawn")
	}
	for _, test := range []struct {
		address netip.Addr
		invites bool
	}{{address: laptop.Address}, {address: free}, {address: own.Address, invites: true}} {
		shares := len(world.server.rows)
		_, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
			{Host: world.hostId, Prefix: netip.PrefixFrom(test.address, 32)},
		}})
		posted := len(world.server.rows) - shares
		if test.invites && (err != nil || posted != 1) || !test.invites && (!errors.Is(err, ErrBridgeFileRefused) || posted != 0) {
			t.Errorf("a share of %s at the device that holds %s: %v, %d posted", test.address, own.Address, err, posted)
		}
	}
}

// A policy that could grant the hosts to no other network refuses the invite with the reason, before a code is made or
// anything is posted: the other network's admin would else accept a share that no activation can grant (§8.11). A rule
// naming one network lets an invite go out, since nobody knows yet who accepts; the activation asks for that network.
func TestAnInviteThePolicyCanGrantNobodyIsRefused(t *testing.T) {
	ctx := context.Background()
	other := testConfigId("the other network")
	named := func(rows *protocol.AclRows, rule *protocol.AclRequestRule, networkId Id) {
		atom := AclDerivedAtom(AclDerivedAtomNetwork, networkId.Bytes()).Bytes()
		rows.Atoms = append(rows.Atoms, &protocol.AclAtom{Atom: atom, NetworkIds: [][]byte{networkId.Bytes()}})
		rule.SrcAtoms = [][]byte{atom}
	}
	for _, each := range []struct {
		name    string
		change  func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule)
		invites bool
	}{
		{name: "no requests rule"},
		{name: "a rule for the network's own members", change: func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule) {
			rule.SrcAtoms = [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER).Bytes()}
		}},
		{name: "a rule that gives no dial", change: func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule) {
			rule.Actions = []uint32{uint32(protocol.AclAction_ACL_ACTION_ROUTE)}
		}},
		{name: "a rule to other devices", change: func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule) {
			rule.Targets = []*protocol.AclTarget{{SidecarId: testConfigId("another host").Bytes()}}
		}},
		{name: "a rule for this network alone", change: func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule) {
			named(rows, rule, world.net.networkId)
		}},
		{name: "a rule for any network", invites: true, change: func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule) {}},
		{name: "a rule for one other network", invites: true, change: func(world *testBridgeShareWorld, rows *protocol.AclRows, rule *protocol.AclRequestRule) {
			named(rows, rule, other)
		}},
	} {
		world := newTestBridgeShareWorld(t, true)
		if each.change != nil {
			world.withRequestsRule(func(rows *protocol.AclRows, rule *protocol.AclRequestRule) { each.change(world, rows, rule) })
		}
		invite, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
			{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
		}})
		if each.invites {
			if err != nil || len(world.server.rows) != 1 {
				t.Errorf("%s: %v, %d shares", each.name, err, len(world.server.rows))
			}
			continue
		}
		if invite != nil || !errors.Is(err, ErrBridgeFileRefused) || !errors.Is(err, ErrAclRequestNoMatch) ||
			!strings.Contains(err.Error(), "no requests rule from network:* or another network to these devices") {
			t.Errorf("%s: %v", each.name, err)
		}
		if len(world.server.rows) != 0 {
			t.Errorf("%s: the refused invite was posted", each.name)
		}
	}
}

// Adds the requests rule a share's inbound grant is asked under: any network's reach to a member's devices, which an
// admin approves; and has the world's gate approve as the owner.
func (self *testBridgeShareWorld) withSharesRule() {
	self.t.Helper()
	self.withRequestsRule(func(rows *protocol.AclRows, rule *protocol.AclRequestRule) {})
}

// withSharesRule with what change makes of the rule, and of the rows it is added to.
func (self *testBridgeShareWorld) withRequestsRule(change func(rows *protocol.AclRows, rule *protocol.AclRequestRule)) {
	self.t.Helper()
	self.net.withAclRows(func(rows *protocol.AclRows) {
		rule := &protocol.AclRequestRule{
			RuleId:        testConfigId("bridge share rule").Bytes(),
			SrcAtoms:      [][]byte{aclNetworkWildcardAtom().Bytes()},
			Targets:       []*protocol.AclTarget{aclAutogroupTarget(protocol.AclAutogroup_ACL_AUTOGROUP_MEMBER)},
			Actions:       []uint32{uint32(protocol.AclAction_ACL_ACTION_DIAL)},
			ApproverAtoms: [][]byte{AclAutogroupAtom(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN).Bytes()},
		}
		change(rows, rule)
		rows.Requests = append(rows.Requests, rule)
	})
	// the rows changed the head the base names
	self.testBridgeFileWorld.heads.reader = newTestConfigHeadReader(self.net)
	self.install()
	self.gate.approver = self.net.ownerMemberId
}

// The other network's completion of an invite of the world's, made by hand under the invite's code: aliases at blocks,
// a ShareKey, status active.
func (self *testBridgeShareWorld) completed(invite *BridgeShareInvite, blocks ...uint32) (sharePublicKey []byte) {
	self.t.Helper()
	seal, err := NewBridgeShareSeal(invite.Code, self.net.networkId, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	row := self.server.row(invite.ShareId)
	opened, err := OpenBridgeShareRow(seal, row, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	aliases := &bridge.BridgeShareAliases{}
	for index, target := range opened.Targets.GetTargets() {
		aliases.Aliases = append(aliases.Aliases, &bridge.BridgeShareAlias{Index: target.GetIndex(), AliasHostBits: blocks[index], Length: target.GetPrefix().GetLength()})
	}
	sharePublicKey = bytes.Repeat([]byte{0x5c}, bridge.SigningPublicKeySize)
	random := mathrand.NewChaCha8([32]byte{0x25})
	sealedAliases, err := seal.Seal(BridgeShareLabelAliases, self.other, 1, aliases, random)
	if err != nil {
		self.t.Fatal(err)
	}
	sealedKey, err := seal.Seal(BridgeShareLabelShareKey, self.other, 1, &bridge.BridgeShareKeyBody{SharePublicKey: sharePublicKey}, random)
	if err != nil {
		self.t.Fatal(err)
	}
	accept, _ := proto.Marshal(&bridge.BridgeShareAccept{Aliases: sealedAliases, ShareKey: sealedKey})
	self.server.stateLock.Lock()
	defer self.server.stateLock.Unlock()
	stored := self.server.rows[invite.ShareId]
	stored.AcceptingNetworkId, stored.AliasTable, stored.AliasTableVersion, stored.AcceptStatus = self.other, accept, 1, BridgeShareAcceptStatusActive
	return sharePublicKey
}

// §17.9's activation (QD-077, QD-670): the approving admin's device shows the accepting network, the targets and the
// aliases, and on that preview files the share's inbound grant through the gate and writes the pin file with the
// grant's id, the ShareKey, K, the accepting network and both tables' hashes and versions. A host opens the share
// only from tables that hash to the pins. A share that changed after it was shown is not activated.
func TestActivateWritesItsPinsWithItsGrant(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	ctx := context.Background()
	invite, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
		{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// before the other network completed, there is nothing to activate
	pending, err := world.filer.PreviewShare(ctx, world.confirmed(), invite.ShareId)
	if err != nil || pending.Status != "" || len(pending.Targets) != 1 {
		t.Fatalf("the preview of an open invite: %+v, %v", pending, err)
	}
	if _, err := world.filer.ActivateShare(ctx, world.confirmed(), pending, 0); !errors.Is(err, ErrBridgeFileRefused) {
		t.Fatalf("an activation before the accept: %v", err)
	}
	sharePublicKey := world.completed(invite, 0x8100)
	preview, err := world.filer.PreviewShare(ctx, world.confirmed(), invite.ShareId)
	if err != nil {
		t.Fatal(err)
	}
	if preview.AcceptingNetworkId != world.other || preview.Status != BridgeShareAcceptStatusActive || len(preview.Aliases) != 1 ||
		preview.Aliases[0].GetAliasHostBits() != 0x8100 || !bytes.Equal(preview.SharePublicKey, sharePublicKey) {
		t.Fatalf("the preview: %+v", preview)
	}
	if _, err := world.filer.PreviewShare(ctx, world.mcp(), invite.ShareId); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an agent's preview: %v", err)
	}
	if _, err := world.filer.ActivateShare(ctx, world.mcp(), preview, 0); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an agent's activation: %v", err)
	}
	// a preview of another ShareKey than the row's is not what was shown
	shown := *preview
	shown.SharePublicKey = bytes.Repeat([]byte{0x11}, bridge.SigningPublicKeySize)
	if _, err := world.filer.ActivateShare(ctx, world.confirmed(), &shown, 0); !errors.Is(err, ErrBridgeShareTableMismatch) {
		t.Errorf("an activation of another key than the one shown: %v", err)
	}
	if head, _ := world.heads.savedHead(); head != nil || world.api.postCount() != 0 {
		t.Fatal("a refused activation filed or wrote a head")
	}

	filing, err := world.filer.ActivateShare(ctx, world.confirmed(), preview, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(filing.GrantId) == 0 || filing.ApprovalId == (Id{}) {
		t.Fatalf("the filing: %+v", filing)
	}
	if got := world.api.postedTypes(t); len(got) != 1 || got[0] != bridge.SignedType_SIGNED_GRANT_ACTIVATE {
		t.Fatalf("the activation posted %v", got)
	}
	calls := world.gate.seen()
	if last := calls[len(calls)-1]; last.kind != SidecarActionForward {
		t.Fatalf("the gate saw a %v", last.kind)
	}
	head, saves := world.heads.savedHead()
	pins := ReadBridgeShareGrants(head)
	if len(pins) != 1 {
		t.Fatalf("%d pin files", len(pins))
	}
	pin := pins[0]
	record, _ := world.filer.shareInvite(invite.ShareId)
	row := world.server.row(invite.ShareId)
	if !bytes.Equal(pin.GetShareId(), invite.ShareId.Bytes()) || !bytes.Equal(pin.GetGrantId(), filing.GrantId) ||
		!bytes.Equal(pin.GetShareKeySha256(), testSigningKeyHash(sharePublicKey)) || !bytes.Equal(pin.GetTableKey(), record.TableKey) ||
		!bytes.Equal(pin.GetAcceptingNetworkId(), world.other.Bytes()) ||
		!bytes.Equal(pin.GetTargetTableSha256(), BridgeShareTableSha256(row.TargetTable)) ||
		!bytes.Equal(pin.GetAliasTableSha256(), BridgeShareTableSha256(row.AliasTable)) ||
		pin.GetTargetTableVersion() != 1 || pin.GetAliasTableVersion() != 1 {
		t.Fatalf("the pin file: %+v", pin)
	}
	// a host compiles from the pinned tables alone
	opened, err := OpenBridgeShareTables(pin, world.net.networkId, row, nil, nil)
	if err != nil || len(opened.Targets.GetTargets()) != 1 || opened.Aliases.GetAliases()[0].GetAliasHostBits() != 0x8100 {
		t.Fatalf("a host's opening of the pinned tables: %v", err)
	}
	// calling again, once the host's follower installed the grant's entry, finds the grant and the file and does
	// neither twice
	world.install()
	again, err := world.filer.ActivateShare(ctx, world.confirmed(), preview, 0)
	if _, after := world.heads.savedHead(); err != nil || !bytes.Equal(again.GrantId, filing.GrantId) || after != saves || world.api.postCount() != 1 {
		t.Fatalf("a second activation: %v", err)
	}
	// a device that holds no invite for the share activates nothing
	other := newTestBridgeShareWorld(t, true)
	other.filer.args.Share.Api = world.server
	if _, err := other.filer.ActivateShare(ctx, other.confirmed(), preview, 0); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("an activation with no invite: %v", err)
	}

	// the revocation ends the grant its pin names
	revoked, err := world.filer.RevokeShare(ctx, world.confirmed(), invite.ShareId)
	if err != nil || !bytes.Equal(revoked.GrantId, filing.GrantId) {
		t.Fatalf("the revocation: %v", err)
	}
	if got := world.api.postedTypes(t); len(got) != 2 || got[1] != bridge.SignedType_SIGNED_GRANT_REVOKE {
		t.Fatalf("the revocation posted %v", got)
	}
	if _, err := world.filer.RevokeShare(ctx, world.confirmed(), testConfigId("no such share")); !errors.Is(err, ErrBridgeFileRefused) {
		t.Errorf("a revocation of no share: %v", err)
	}
}

// A host compiles a share only from tables that hash to its pins (QD-670): a table the server changed, a table of
// another version, a row of another accepting network, and a pin of another share each open nothing.
func TestAShareCompilesOnlyFromPinnedTables(t *testing.T) {
	world := newTestBridgeShareWorld(t, true)
	world.withSharesRule()
	ctx := context.Background()
	invite, err := world.filer.Invite(ctx, world.confirmed(), &BridgeShareInviteRequest{Targets: []*BridgeShareTargetRequest{
		{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.7.0/24")},
		{Host: world.hostId, Prefix: netip.MustParsePrefix("192.168.9.9/32")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	world.completed(invite, 0x8100, 0x8001)
	preview, err := world.filer.PreviewShare(ctx, world.confirmed(), invite.ShareId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.filer.ActivateShare(ctx, world.confirmed(), preview, 0); err != nil {
		t.Fatal(err)
	}
	head, _ := world.heads.savedHead()
	pin := ReadBridgeShareGrants(head)[0]
	row := world.server.row(invite.ShareId)
	if _, err := OpenBridgeShareTables(pin, world.net.networkId, row, nil, nil); err != nil {
		t.Fatal(err)
	}
	// the accepting network, or the server, swaps the alias table after the activation: one re-sealed under K itself
	seal, _ := NewBridgeShareSealOfKey(pin.GetTableKey(), world.net.networkId, nil)
	random := mathrand.NewChaCha8([32]byte{0x26})
	moved, _ := seal.Seal(BridgeShareLabelAliases, world.other, 1, &bridge.BridgeShareAliases{Aliases: []*bridge.BridgeShareAlias{
		{Index: 0, AliasHostBits: 0x9000, Length: 24}, {Index: 1, AliasHostBits: 0x8001, Length: 32},
	}}, random)
	key, _ := seal.Seal(BridgeShareLabelShareKey, world.other, 1, &bridge.BridgeShareKeyBody{SharePublicKey: bytes.Repeat([]byte{0x66}, bridge.SigningPublicKeySize)}, random)
	swapped, _ := proto.Marshal(&bridge.BridgeShareAccept{Aliases: moved, ShareKey: key})
	for name, edit := range map[string]func(row *BridgeShareRow){
		"an alias table swapped after the activation": func(row *BridgeShareRow) { row.AliasTable = swapped },
		"a target table changed":                      func(row *BridgeShareRow) { row.TargetTable = append(bytes.Clone(row.TargetTable), 0) },
		"an alias table of another version":           func(row *BridgeShareRow) { row.AliasTableVersion = 2 },
		"a target table of another version":           func(row *BridgeShareRow) { row.TargetTableVersion = 2 },
		"another accepting network":                   func(row *BridgeShareRow) { row.AcceptingNetworkId = testConfigId("a third network") },
		"another share's row":                         func(row *BridgeShareRow) { row.ShareId = testConfigId("another share") },
		"a share no longer active":                    func(row *BridgeShareRow) { row.AcceptStatus = BridgeShareAcceptStatusRefusedNoSpace },
	} {
		edited := testBridgeShareRowCopy(row)
		edit(edited)
		if _, err := OpenBridgeShareTables(pin, world.net.networkId, edited, nil, nil); err == nil {
			t.Errorf("%s opened", name)
		}
	}
	if _, err := OpenBridgeShareTables(pin, testConfigId("a third network"), row, nil, nil); err == nil {
		t.Error("another sharing network's host opened the tables")
	}
	// the view a host compiles from keeps the row the server answered, and the pins judge it
	view, err := NewBridgeShareTableView(world.server, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := view.Refresh(ctx, []Id{invite.ShareId}); err != nil {
		t.Fatal(err)
	}
	if kept := view.Row(invite.ShareId); kept == nil || !bytes.Equal(kept.AliasTable, row.AliasTable) {
		t.Fatal("the view did not keep the share's row")
	}
	if view.Row(testConfigId("another share")) != nil || len(view.Rows()) != 1 {
		t.Fatal("the view holds a row it did not fetch")
	}
}
