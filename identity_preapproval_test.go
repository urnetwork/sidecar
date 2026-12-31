//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The signing of a key's pre-approval (identity_preapproval.go).

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An Owner's device over the test network's log, whose policy names a tag that its member owns, and one nobody does; every
// Delegation asked for wraps, and every line it logs.
type testPreApprovalWorld struct {
	*testBridgeFileWorld
	ci Id
	// the head whose policy names the tag, which the log's newest base names
	head    *ConfigHead
	logger  *testApprovalLogger
	wrapped [][]byte
	wrapErr error
	// what the computer's person was asked to unlock for, and their answer, nil for an unlock
	asked     []sidecarLetIn
	unlockErr error
	// runs once the Delegation landed, as its wraps are asked for
	onWraps func()
}

// That device, an admin's where admin says so, and a policy that names the tag, saved as a device saves one.
func newTestPreApprovalWorld(t *testing.T, admin bool) *testPreApprovalWorld {
	t.Helper()
	world := &testPreApprovalWorld{testBridgeFileWorld: newTestBridgeFileWorld(t, admin), logger: &testApprovalLogger{}}
	policy := `{"tagOwners": {"tag:ci": ["autogroup:member"]}}`
	if admin {
		policy = `{"tagOwners": {"tag:ci": ["autogroup:admin"]}}`
	}
	state := world.net.log.State()
	plan, err := PlanAclSave(t.Context(), &AclSaveInput{Policy: []byte(policy), Head: testConfigHead(t, world.net), State: state, Now: world.clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	tags := &protocol.ConfigAtomTable{}
	if err := aclSaveDecode(plan.Head, ConfigHeadTagsPath, tags); err != nil || len(tags.GetAtoms()) != 1 || tags.GetAtoms()[0].GetName() != "ci" {
		t.Fatalf("the policy's roles: %v, %v", tags, err)
	}
	if world.ci, err = IdFromBytes(tags.GetAtoms()[0].GetAtomId()); err != nil {
		t.Fatal(err)
	}
	world.head = plan.Head
	world.net.writerFold(world.net.owner, plan.Head, world.net.n)
	world.sidecar.log = world.logger
	t.Cleanup(world.sidecar.InstallForwardingSetup(&ForwardingSetupSources{
		Config: testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}},
		DeliverDelegationWraps: func(ctx context.Context, delegationId []byte) error {
			world.wrapped = append(world.wrapped, bytes.Clone(delegationId))
			if world.onWraps != nil {
				world.onWraps()
			}
			return world.wrapErr
		},
	}))
	return world
}

// The arguments of a key for the tag ci, for maxUses devices and lifetime.
func (self *testPreApprovalWorld) args(maxUses int, lifetime time.Duration) *PreApprovalArgs {
	return &PreApprovalArgs{
		AuthKey:  testAuthKeyBearer(),
		TagIds:   []Id{self.ci},
		MaxUses:  maxUses,
		NotAfter: self.clock.Now().Add(lifetime),
	}
}

// Pre-approves a key as its person's confirmed act.
func (self *testPreApprovalWorld) preApprove(args *PreApprovalArgs) (string, error) {
	return self.sidecar.PreApproveAuthKey(self.unlocking(), args, SidecarActConfirmed, nil)
}

// The context of a call on a computer that asks its person to unlock.
func (self *testPreApprovalWorld) unlocking() context.Context {
	return withDeviceUnlock(self.t.Context(), func(ctx context.Context, running *Sidecar, device sidecarLetIn) error {
		self.asked = append(self.asked, device)
		return self.unlockErr
	})
}

// START-3, §7.8, §7.9: the key's bundle names the network's Genesis, a head that holds the Delegation, and the seeds of
// the Delegation's own keys; the Delegation holds exactly the key's tags, uses and expiry; its wraps are asked for; and
// a device signs its admission with the bundle, as many times as the key's uses and no more. No request holds a seed.
func TestAPreApprovalSignsExactlyTheKeysDelegation(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	args := world.args(2, time.Hour)
	if err := world.sidecar.PreApprovalRefusal(args.TagIds); err != nil {
		t.Fatal(err)
	}
	world.wrapErr = errors.New("a holder writes them later")
	text, err := world.preApprove(args)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil || authKey.Bearer() != args.AuthKey {
		t.Fatalf("the key does not parse: %v", err)
	}
	bundle, state := authKey.Bundle(), world.net.log.State()
	row := state.Delegation(bundle.DelegationId)
	if row == nil || row.GetMaxAdmits() != 2 || row.GetNotAfter() != args.NotAfter.UnixMilli() ||
		!slices.EqualFunc(row.GetTagAtoms(), [][]byte{world.ci.Bytes()}, bytes.Equal) || !slices.EqualFunc(bundle.TagIds, row.GetTagAtoms(), bytes.Equal) {
		t.Fatalf("the Delegation's row: %v", row)
	}
	readerKey, err := LoadGkmDelegationKey(bundle.DelegationReaderSeed)
	if err != nil || !bytes.Equal(row.GetReaderXwingPublicKey(), readerKey.PublicKey().Bytes()) {
		t.Errorf("the bundle's reader seed is not the Delegation's: %v", err)
	}
	if !bytes.Equal(bundle.GenesisSha256, state.genesisChain[:]) || bundle.HeadVersion < row.GetAt() ||
		bundle.HeadVersion != world.net.n || !bytes.Equal(bundle.HeadChain, world.net.chain[:]) || len(bundle.HolderSidecarId) != 0 {
		t.Errorf("the bundle's anchor: head %d, the Delegation at %d", bundle.HeadVersion, row.GetAt())
	}
	if len(world.wrapped) != 1 || !bytes.Equal(world.wrapped[0], bundle.DelegationId) {
		t.Errorf("the wraps asked for: %x", world.wrapped)
	}
	for _, secret := range [][]byte{bundle.DelegationSigningSeed, bundle.DelegationReaderSeed} {
		for _, post := range world.api.posts {
			if bytes.Contains(post, secret) {
				t.Error("a request holds one of the bundle's seeds")
			}
		}
		if bytes.Equal(secret, make([]byte, len(secret))) {
			t.Error("the bundle's seed is empty")
		}
	}
	if lines := world.logger.all(); strings.Contains(lines, text[len(args.AuthKey)+1:]) || strings.Contains(lines, args.AuthKey) {
		t.Error("a log line holds the key")
	}

	signingKey, err := bridge.NewSigningKey(bundle.DelegationSigningSeed)
	if err != nil {
		t.Fatal(err)
	}
	delegation := &testConfigDelegation{id: bundle.DelegationId, signingKey: signingKey, tagIds: []Id{world.ci}, notAfter: args.NotAfter.UnixMilli()}
	for i, want := range []bool{true, true, false} {
		agent := world.net.device("pre-approved agent "+string(rune('a'+i)), Id{})
		verdict := world.net.postByDelegation(delegation, bridge.SignedType_SIGNED_SIDECAR_ADMIT, world.net.agentAdmission(delegation, agent, false, delegation.notAfter))
		if verdict.Accepted() != want {
			t.Errorf("admission %d by the bundle's key: %v", i+1, verdict.Refusal)
		}
	}
}

// A device that may not pre-approve the key signs nothing: no tag, a tag its member does not own, a plain member's
// device, a key that has expired, one with no uses, one that carries a bundle, one that is no key; and an agent's or
// a tool's call, whatever the device.
func TestAPreApprovalRefusedSignsNothing(t *testing.T) {
	owner, member := newTestPreApprovalWorld(t, true), newTestPreApprovalWorld(t, false)
	for _, c := range []struct {
		name  string
		world *testPreApprovalWorld
		edit  func(args *PreApprovalArgs)
	}{
		{name: "no tag", world: owner, edit: func(args *PreApprovalArgs) { args.TagIds = nil }},
		{name: "a tag nobody owns", world: owner, edit: func(args *PreApprovalArgs) { args.TagIds = append(args.TagIds, testConfigId("tag nobody's")) }},
		{name: "a member's own tag", world: member, edit: func(args *PreApprovalArgs) {}},
		{name: "an expired key", world: owner, edit: func(args *PreApprovalArgs) { args.NotAfter = owner.clock.Now() }},
		{name: "no uses", world: owner, edit: func(args *PreApprovalArgs) { args.MaxUses = 0 }},
		{name: "a key with a bundle", world: owner, edit: func(args *PreApprovalArgs) { args.AuthKey += "#c3ludGhldGlj" }},
		{name: "no key", world: owner, edit: func(args *PreApprovalArgs) { args.AuthKey = "urn_synthetic" }},
	} {
		args := c.world.args(1, time.Hour)
		c.edit(args)
		text, err := c.world.preApprove(args)
		if text != "" || !errors.Is(err, ErrPreApprovalRefused) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && strings.Contains(err.Error(), args.AuthKey) {
			t.Errorf("%s: the refusal shows the key", c.name)
		}
	}
	if err := member.sidecar.PreApprovalRefusal([]Id{member.ci}); !errors.Is(err, ErrPreApprovalRefused) {
		t.Errorf("a plain member's device is asked for a key: %v", err)
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActOrigin(0)} {
		if text, err := owner.sidecar.PreApproveAuthKey(t.Context(), owner.args(1, time.Hour), origin, nil); text != "" || !errors.Is(err, ErrSidecarActMode) {
			t.Errorf("origin %v: %v", origin, err)
		}
	}
	if posts := owner.api.postCount() + member.api.postCount(); posts != 0 {
		t.Errorf("%d statements were posted", posts)
	}
}

// An Admin's device that another admin let in, and that its person never confirmed, makes no key: it could not let in a
// device by its own signature either (DESIGN-COMPUTE §16.6). It makes one once its person confirmed it, and the Admin's
// own first device does all along.
func TestADeviceItsPersonNeverConfirmedMakesNoKey(t *testing.T) {
	net := newTestConfigNet(t)
	admin, first := net.consentedMember("admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{
		Header: net.header(), Owners: [][]byte{net.ownerMemberId.Bytes()}, Admins: [][]byte{admin.Bytes()},
	})
	tagIds := []Id{testConfigId("tag ci")}
	net.withTagOwner(tagIds[0], admin)
	loaner := net.device("admin's loaner", admin)
	net.admitDevice(net.owner, loaner, 0)
	refusal := func(device testConfigDevice) error {
		return preApprovalRefusal(net.log.State(), device.sidecarId, tagIds, time.UnixMilli(net.timeMs))
	}

	if err := refusal(first); err != nil {
		t.Errorf("the admin's own device: %v", err)
	}
	if err := refusal(loaner); !errors.Is(err, ErrPreApprovalRefused) || !strings.Contains(err.Error(), "confirm this one first") {
		t.Errorf("a device that its person never confirmed makes a key: %v", err)
	}
	net.mustPost(first, bridge.SignedType_SIGNED_OWNER_CONFIRM, net.ownerConfirm(loaner))
	if err := refusal(loaner); err != nil {
		t.Errorf("once its person confirmed it: %v", err)
	}
}

// A key of api's longest life gets a Delegation inside the log's 90 days; one refused at a moved tip is signed anew, and
// one that never lands, or whose follower cannot read it back, answers no key.
func TestAPreApprovalLandsOrAnswersNoKey(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	text, err := world.preApprove(world.args(1, 90*24*time.Hour+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	latest := world.clock.Now().Add(90 * 24 * time.Hour).UnixMilli()
	if notAfter := world.net.log.State().Delegation(authKey.Bundle().DelegationId).GetNotAfter(); latest <= notAfter || notAfter < latest-time.Hour.Milliseconds() {
		t.Errorf("a full lifetime's Delegation ends at %d, against %d", notAfter, latest)
	}

	posted := world.api.postCount()
	world.api.answers = []string{"moved", "moved"}
	if text, err := world.preApprove(world.args(3, time.Hour)); text == "" || err != nil {
		t.Errorf("a Delegation past a moved tip: %v", err)
	}
	if posts := world.api.postCount() - posted; posts != 3 {
		t.Errorf("a tip that moved twice took %d posts", posts)
	}

	posted = world.api.postCount()
	world.api.answers = []string{"refused"}
	if text, err := world.preApprove(world.args(1, time.Hour)); text != "" || !errors.Is(err, ErrPreApprovalUnavailable) {
		t.Errorf("a refused Delegation: %v", err)
	}
	if posts := world.api.postCount() - posted; posts != 1 {
		t.Errorf("a refusal that is no moved tip was signed %d times", posts)
	}

	t.Cleanup(world.sidecar.InstallForwardingSetup(&ForwardingSetupSources{
		Config: testUnreadConfig{testForwardingConfig: testForwardingConfig{testBridgeFileConfig: testBridgeFileConfig{net: world.net}}},
	}))
	if text, err := world.preApprove(world.args(1, time.Hour)); text != "" || !errors.Is(err, ErrPreApprovalUnavailable) {
		t.Errorf("a Delegation nobody read back: %v", err)
	}
	world.sidecar.InstallForwardingSetup(nil)
	if text, err := world.preApprove(world.args(1, time.Hour)); text != "" || !errors.Is(err, ErrPreApprovalUnavailable) {
		t.Errorf("with no log followed: %v", err)
	}
	// a Delegation that landed and whose key was never given admits nothing: its seeds are gone
	delegations := 0
	for _, row := range world.net.log.State().Delegations() {
		if row.GetMaxAdmits() == 1 {
			delegations += 1
		}
	}
	if delegations != 2 {
		t.Errorf("%d Delegations landed", delegations)
	}
}

// Owner decision 816: on Community the key is made where the network has a store indexer, whose sidecar_id the bundle
// names. On an island, whose store no other device joins, it is refused before a key is minted or anything is signed.
func TestAPreApprovalOnCommunityNamesTheStoresHolder(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	args := world.args(1, time.Hour)
	if err := world.sidecar.PreApprovalRefusal(args.TagIds); !errors.Is(err, ErrPreApprovalRefused) {
		t.Errorf("a key asked for on an island: %v", err)
	}
	if text, err := world.preApprove(args); text != "" || !errors.Is(err, ErrPreApprovalRefused) || world.api.postCount() != 0 {
		t.Errorf("a key made on an island: %v, %d posts", err, world.api.postCount())
	}
	// the store's own log is storage_current's to reach: here the Delegation lands on api's, and the network's store is
	// known by the time the bundle is made
	holderId := testConfigId("store indexer")
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	world.onWraps = func() {
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		world.sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holderId, "", true })
	}
	text, err := world.preApprove(args)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil || !bytes.Equal(authKey.Bundle().HolderSidecarId, holderId.Bytes()) {
		t.Errorf("the bundle does not name the store's holder: %v", err)
	}
}

// An island has a holder too, the device that makes the key, and no store that another device could join: a bundle made as
// the network leaves the hosted tier names nobody, where the key's device would have looked for a network store.
func TestAPreApprovalNamesNoIslandsHolder(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	world.onWraps = func() {
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	}
	text, err := world.preApprove(world.args(1, time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if mode, holderId, _ := world.sidecar.storageModeAndHolder(); mode != StorageModeIsland || holderId == nil {
		t.Fatalf("the device's store is %s of %v", mode, holderId)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	if holder := authKey.Bundle().HolderSidecarId; len(holder) != 0 {
		t.Errorf("the bundle names %x as a store's holder", holder)
	}
}

// A follower whose log never reaches the entry it is asked for.
type testUnreadConfig struct {
	testForwardingConfig
}

// Always too late.
func (self testUnreadConfig) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	return nil, context.DeadlineExceeded
}
