//go:build !ios_extension

// What a base that says it renews a share's signer may hold (config_share_renewal.go; decisions 1434, 1438), as every
// full reader judges it on the head before it and on the log right under it.

package sidecar

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network that took a share: its aliases filed by an Admin's device and folded, and that device's keyring.
type testShareRenewalNet struct {
	*testBridgeLedgerNet
	holder  testConfigDevice
	keys    *testBridgeShareKeys
	shareId Id
	// the head of the newest base, with the share's signer of generation 3
	previous *ConfigHead
}

func newTestShareRenewalNet(t *testing.T) *testShareRenewalNet {
	t.Helper()
	net := &testShareRenewalNet{testBridgeLedgerNet: newTestBridgeLedgerNet(t), keys: newTestBridgeShareKeys(t), shareId: testConfigId("a renewed share")}
	net.holder = net.admitMemberDevice("the share's holder")
	net.administered(net.holder.memberId)
	for index, prefix := range []*bridge.BridgeIpv4Prefix{testBridgePrefix(100, 80, 200, 0, 24), testBridgePrefix(100, 80, 201, 1, 32)} {
		net.mustPost(net.holder, bridge.SignedType_SIGNED_BRIDGE_ALIAS, net.bridgeAliasAt(testBridgeShareAliasBody("a renewed share", uint32(index), prefix), 1))
	}
	if reached := net.foldLedger(net.n, nil); reached == 0 {
		t.Fatal("nothing was folded")
	}
	if _, err := net.keys.keyring.Create(context.Background(), net.shareId); err != nil {
		t.Fatal(err)
	}
	net.previous = net.with(net.heads[net.log.State().Base().GetConfigVersion()], ConfigHeadBridgeSharePath(net.shareId), net.signer(3))
	return net
}

// The Admins from now on, beside the owner.
func (self *testShareRenewalNet) administered(admins ...Id) {
	self.t.Helper()
	set := &protocol.AdminSet{Header: self.header(), Owners: [][]byte{self.ownerMemberId.Bytes()}}
	for _, admin := range admins {
		set.Admins = append(set.Admins, admin.Bytes())
	}
	self.mustPost(self.owner, bridge.SignedType_SIGNED_ADMIN_SET, set)
}

// A new signer file of the share, certified by the holder's ShareKey for generation.
func (self *testShareRenewalNet) signer(generation uint64) []byte {
	self.t.Helper()
	file, err := self.keys.keyring.Certify(context.Background(), self.shareId, generation)
	if err != nil {
		self.t.Fatal(err)
	}
	return testConfigMarshal(self.t, file)
}

func (self *testShareRenewalNet) with(head *ConfigHead, path string, data []byte) *ConfigHead {
	self.t.Helper()
	next, err := head.WithFile(path, data)
	if err != nil {
		self.t.Fatal(err)
	}
	return next
}

// The renewal of the share as its holder's writer states it over the previous head.
func (self *testShareRenewalNet) renewal() *bridge.ConfigShareRenewal {
	return &bridge.ConfigShareRenewal{ShareId: self.shareId.Bytes(), ReplacedFileSha256: self.previous.recordSha256(ConfigHeadBridgeSharePath(self.shareId))}
}

// A reader's verdict on head as a renewal signed by signer over the previous head.
func (self *testShareRenewalNet) judge(signer Id, renewal *bridge.ConfigShareRenewal, head *ConfigHead) error {
	return configCheckShareRenewal(self.log.State(), signer, renewal, head, func() (*ConfigHead, error) { return self.previous, nil })
}

// A renewal replaces the signer and nothing else, under the ShareKey the share had, by the device that took the share.
// Anything more is refused, whoever signed it and whatever they may change in a base of their own: the policy, a name,
// the block, a share given or taken, a share's first signer or one whose addresses were released.
func TestAShareRenewalChangesOneSignerAlone(t *testing.T) {
	net := newTestShareRenewalNet(t)
	path := ConfigHeadBridgeSharePath(net.shareId)
	renewed := net.with(net.previous, path, net.signer(4))
	if err := net.judge(net.holder.sidecarId, net.renewal(), renewed); err != nil {
		t.Fatalf("an honest renewal: %v", err)
	}
	if err := net.judge(net.holder.sidecarId, net.renewal(), net.with(net.previous, path, net.signer(3))); err != nil {
		t.Fatalf("an honest renewal at the same generation: %v", err)
	}
	if err := net.judge(net.owner.sidecarId, nil, net.with(renewed, ConfigHeadPolicyPath, []byte(`{}`))); err != nil {
		t.Errorf("a base that says no renewal: %v", err)
	}

	otherShare := testConfigId("another share")
	otherKeys := newTestBridgeShareKeys(t)
	stranger := func(shareId Id) []byte {
		if _, err := otherKeys.keyring.Create(context.Background(), shareId); err != nil {
			t.Fatal(err)
		}
		// the fakes' random gives every keyring one key: another draw is another key
		if err := otherKeys.keyring.Delete(context.Background(), shareId); err != nil {
			t.Fatal(err)
		}
		if _, err := otherKeys.keyring.Create(context.Background(), shareId); err != nil {
			t.Fatal(err)
		}
		file, err := otherKeys.keyring.Certify(context.Background(), shareId, 4)
		if err != nil {
			t.Fatal(err)
		}
		return testConfigMarshal(t, file)
	}
	edited := func(edit func(file *bridge.BridgeShareSigner)) []byte {
		file := &bridge.BridgeShareSigner{}
		if err := proto.Unmarshal(net.signer(4), file); err != nil {
			t.Fatal(err)
		}
		edit(file)
		return testConfigMarshal(t, file)
	}
	for name, head := range map[string]*ConfigHead{
		"another policy":               net.with(renewed, ConfigHeadPolicyPath, []byte(`{}`)),
		"another name":                 net.with(renewed, ConfigHeadNamesPath, []byte(`{}`)),
		"another address block":        net.with(renewed, ConfigHeadBridgeBlockPath, []byte("a block")),
		"a share given":                net.with(renewed, ConfigHeadBridgeShareGrantPath(otherShare), []byte("a pin")),
		"another share's signer":       net.with(renewed, ConfigHeadBridgeSharePath(otherShare), stranger(otherShare)),
		"no signer any more":           net.with(renewed, path, nil),
		"the signer as it was":         net.previous,
		"another ShareKey's signer":    net.with(net.previous, path, stranger(net.shareId)),
		"an older generation":          net.with(net.previous, path, net.signer(2)),
		"a file that is no signer":     net.with(net.previous, path, []byte("no signer")),
		"another share's file":         net.with(net.previous, path, stranger(otherShare)),
		"a cert of another generation": net.with(net.previous, path, edited(func(file *bridge.BridgeShareSigner) { file.ConfigGeneration = 5 })),
		"a cert with a changed ending": net.with(net.previous, path, edited(func(file *bridge.BridgeShareSigner) { file.ShareCert = testShareRenewalLonger(t, file.ShareCert) })),
		"a file with an unknown field": net.with(net.previous, path, append(net.signer(4), 0xfa, 0x01, 0x01, 0x00)),
		"a signer with no cert at all": net.with(net.previous, path, edited(func(file *bridge.BridgeShareSigner) { file.ShareCert = nil })),
	} {
		if err := net.judge(net.holder.sidecarId, net.renewal(), head); !errors.Is(err, ErrConfigShareRenewal) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// the head before held no signer: an accept that a person never finished, or a share that was ended
	first := *net
	first.previous = net.with(net.previous, path, nil)
	if err := first.judge(net.holder.sidecarId, net.renewal(), renewed); !errors.Is(err, ErrConfigShareRenewal) {
		t.Errorf("a share's first signer: %v", err)
	}
	for name, renewal := range map[string]*bridge.ConfigShareRenewal{
		"another file replaced": {ShareId: net.shareId.Bytes(), ReplacedFileSha256: make([]byte, 32)},
		"another share named":   {ShareId: otherShare.Bytes(), ReplacedFileSha256: net.renewal().GetReplacedFileSha256()},
		"no share named":        {ReplacedFileSha256: net.renewal().GetReplacedFileSha256()},
	} {
		if err := net.judge(net.holder.sidecarId, renewal, renewed); !errors.Is(err, ErrConfigShareRenewal) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a reader that can't read the head before says nothing about the base, and holds no fork against it
	for name, previousHead := range map[string]func() (*ConfigHead, error){
		"no reader":           nil,
		"a head out of reach": func() (*ConfigHead, error) { return nil, errors.New("offline") },
		"no head":             func() (*ConfigHead, error) { return nil, nil },
	} {
		if err := configCheckShareRenewal(net.log.State(), net.holder.sidecarId, net.renewal(), renewed, previousHead); !errors.Is(err, ErrConfigHeadUnavailable) || errors.Is(err, ErrConfigShareRenewal) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A Signed ShareCert that says it runs a year longer, its signature the old one.
func testShareRenewalLonger(t *testing.T, signedBytes []byte) []byte {
	t.Helper()
	signed, cert := &bridge.Signed{}, &bridge.ShareCert{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), cert); err != nil {
		t.Fatal(err)
	}
	cert.NotAfterMs += 365 * 24 * 60 * 60 * 1000
	signed.Body = testConfigMarshal(t, cert)
	return testConfigMarshal(t, signed)
}

// Only the device that took the share renews it, and only while its person is an admin in the log right under the base:
// another admin's device, the holder's once its person was demoted, or once the device was removed, are each refused; so
// is a share whose addresses were released, and one that two devices' aliases name.
func TestAShareRenewalIsItsHoldersWhoIsAnAdminNow(t *testing.T) {
	path := func(net *testShareRenewalNet) string { return ConfigHeadBridgeSharePath(net.shareId) }
	net := newTestShareRenewalNet(t)
	renewed := net.with(net.previous, path(net), net.signer(4))
	if err := net.judge(net.owner.sidecarId, net.renewal(), renewed); !errors.Is(err, ErrConfigShareRenewal) {
		t.Errorf("another admin's device: %v", err)
	}
	net.administered()
	if err := net.judge(net.holder.sidecarId, net.renewal(), renewed); !errors.Is(err, ErrConfigShareRenewal) {
		t.Errorf("a holder who is no admin now: %v", err)
	}
	net.administered(net.holder.memberId)
	if err := net.judge(net.holder.sidecarId, net.renewal(), renewed); err != nil {
		t.Errorf("a holder who is an admin again: %v", err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if err := net.judge(net.holder.sidecarId, net.renewal(), renewed); !errors.Is(err, ErrConfigShareRenewal) {
		t.Errorf("a holder's device that was removed: %v", err)
	}

	// a share whose addresses this network holds no more, or never held
	released := newTestShareRenewalNet(t)
	released.shareId = testConfigId("a share with no alias")
	if _, err := released.keys.keyring.Create(context.Background(), released.shareId); err != nil {
		t.Fatal(err)
	}
	released.previous = released.with(released.previous, path(released), released.signer(3))
	if err := released.judge(released.holder.sidecarId, released.renewal(), released.with(released.previous, path(released), released.signer(4))); !errors.Is(err, ErrConfigShareRenewal) {
		t.Errorf("a share with no address here: %v", err)
	}
	// two devices filed its addresses, so neither took it alone
	two := newTestShareRenewalNet(t)
	two.mustPost(two.owner, bridge.SignedType_SIGNED_BRIDGE_ALIAS, two.bridgeAliasAt(testBridgeShareAliasBody("a renewed share", 2, testBridgePrefix(100, 80, 202, 1, 32)), 1))
	two.foldLedger(two.n, nil)
	filed := map[Id]int{}
	for _, alias := range two.ledgerOf(two.log).Aliases() {
		filed[alias.Signer] += 1
	}
	if filed[two.holder.sidecarId] != 2 || filed[two.owner.sidecarId] != 1 {
		t.Fatalf("the aliases in force by device: %v", filed)
	}
	two.previous = two.with(two.heads[two.log.State().Base().GetConfigVersion()], path(two), two.signer(3))
	for _, signer := range []testConfigDevice{two.holder, two.owner} {
		if err := two.judge(signer.sidecarId, two.renewal(), two.with(two.previous, path(two), two.signer(4))); !errors.Is(err, ErrConfigShareRenewal) {
			t.Errorf("a share two devices took: %v", err)
		}
	}
}
