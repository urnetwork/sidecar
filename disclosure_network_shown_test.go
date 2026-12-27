//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A signed member/config/policy fixture with in-process config storage and API transport.
type testNetworkDisclosureReview struct {
	t         *testing.T
	core      *Sidecar
	net       *testConfigNet
	attest    *testAttestStoreWorld
	policies  *ComputePolicyStore
	ref       *testNetworkDisclosureReviewRef
	api       *SidecarApi
	transport *scriptedApiTransport
}

// Opens a native writer with the compute feature enabled and an optional explicit ACL document.
func newTestNetworkDisclosureReview(t *testing.T, document bool) *testNetworkDisclosureReview {
	t.Helper()
	core, replica, net, _ := newTestMemberTeamScope(t)
	// The read fixture opens and commits the keychain without running Core's lifecycle.
	// Start its synthetic enrollment so the real signer can use the committed key.
	identity := core.Identity()
	if !core.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!core.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: identity.Generation}) {
		t.Fatal("the fixture could not start its unlocked enrollment")
	}
	features := &protocol.ServiceSettings{AuthFeatures: uint32(AuthFeatureComputePolicy)}
	net.source.settings[[sha256.Size]byte(testConfigHeadSha256(2))] = features
	if verdict := net.fold(net.owner, 1, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	base := net.log.State().Base()
	head, err := newTestConfigHeadReader(net).ReadConfigHead(t.Context(), base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	if document {
		head, err = head.WithFile(ConfigHeadPolicyPath, []byte("{}\n"))
		if err != nil {
			t.Fatal(err)
		}
	}
	client := replica.follower.client
	client.settings = DefaultConfigClientSettings()
	client.clock, client.log = core.clock, core.log
	client.position = NewMonitorValue(net.n)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	client.args.Projection = newTestConfigProjection(net)
	ref := &testNetworkDisclosureReviewRef{
		core: core, client: client, t: t,
		tip: ConfigHeadTip{
			Head: head, Version: base.GetConfigVersion(), Chain: [sha256.Size]byte(base.GetConfigHeadSha256()), SupportsExactHead: true,
		},
	}
	ref.versionHeads = map[uint64]*ConfigHead{ref.tip.Version: head}
	client.args.Heads = ref
	transport := &scriptedApiTransport{answer: func(request *http.Request, body []byte) (*http.Response, error) {
		publish := &sidecarConfigProjectionPublishWire{}
		if err := json.Unmarshal(body, publish); err != nil {
			t.Fatal(err)
		}
		header := &bridge.ProjectionHeader{}
		signed := &bridge.Signed{}
		if err := proto.Unmarshal(publish.SignedHeader, signed); err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(signed.GetBody(), header); err != nil {
			t.Fatal(err)
		}
		if len(publish.ConfigPushes) != 1 || !bytes.Equal(publish.ConfigPushes[0], ref.committed.SignedPush) ||
			!bytes.Equal(header.GetConfigHeadSha256(), ref.tip.Chain[:]) || header.GetConfigVersion() != ref.tip.Version {
			t.Fatal("the base did not publish the committed push")
		}
		net.source.settings[ref.tip.Chain] = features
		net.source.rows[[sha256.Size]byte(header.GetRowsSha256())] = publish.Rows
		verdict := net.push(net.makeEntry(bridge.AuthEntryKindBase, publish.SignedHeader))
		if !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
		client.position.Set(net.n)
		reply, err := json.Marshal(&sidecarConfigPinReply{N: verdict.Pin.GetVersion(), Chain: verdict.Pin.GetChain()})
		if err != nil {
			t.Fatal(err)
		}
		return syntheticResponse(request, http.StatusOK, string(reply), nil), nil
	}}
	api := newTestSidecarApi(t, transport)
	api.SetByJwt(testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q}`, identity.NetworkId.String(), identity.ClientId.String())))
	writer := newConfigWriter(client.ctx, &ConfigWriterArgs{
		SidecarId: net.owner.sidecarId, Client: client, Heads: ref, Publisher: api,
		Sign: func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
			return core.Sign(purpose, signedType, body, nil)
		},
	})
	client.confirmedAclWriter = writer
	t.Cleanup(writer.Close)

	attest := newTestAttestStoreWorld(t)
	policies := attest.open(t, 3)
	registry, err := NewComputeDisclosureRegistry(&ComputeDisclosureRegistryArgs{Source: &computeDisclosureSidecarSource{sidecar: core}})
	if err != nil {
		t.Fatal(err)
	}
	network := newComputeNetworkDisclosures(&computeNetworkDisclosuresArgs{
		registry: core.ComputeDisclosureRegistry, settings: registry.Settings(), now: core.clock.Now,
		read: func() (computeNetworkDisclosureState, []AclComputeDisclosure, error) {
			state := &computeNetworkDisclosureConfig{state: client.State()}
			block, err := testNetworkDisclosureBlock(ref.tip.Head, document)
			if err != nil || block == nil {
				return state, nil, err
			}
			return state, block.Disclosures, nil
		},
	})
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: policies}, nil
		}, nil),
		newSidecarComputeRegistration(computeDisclosureComponentName, func(*Sidecar) (*computeDisclosureComponent, error) {
			return &computeDisclosureComponent{registry: registry}, nil
		}, nil),
		newSidecarComputeRegistration(computeNetworkDisclosureComponentName, func(*Sidecar) (*computeNetworkDisclosureComponent, error) {
			return &computeNetworkDisclosureComponent{disclosures: network}, nil
		}, nil),
	}))
	return &testNetworkDisclosureReview{t: t, core: core, net: net, attest: attest, policies: policies, ref: ref, api: api, transport: transport}
}

// Returns one exact display from the signed policy of the opening enrollment.
func (self *testNetworkDisclosureReview) open(id string, locale string) (*ComputeNetworkDisclosureReview, ComputeDisclosureShown) {
	self.t.Helper()
	identity := self.core.Identity()
	policyVersion := self.policies.Newest().Version
	review, list, err := self.core.CaptureNetworkDisclosureReview(self.t.Context(), identity.NetworkId, self.net.ownerMemberId,
		identity.Generation, locale)
	if err != nil || list.PolicyVersion != policyVersion {
		self.t.Fatalf("opening the verified review: %v", err)
	}
	for _, view := range list.Disclosures {
		if view.Id == id {
			return review, ComputeDisclosureShown{Id: id, Version: view.Version, Revision: view.Revision, Locale: view.Locale}
		}
	}
	self.t.Fatalf("the review did not render %s", id)
	return nil, ComputeDisclosureShown{}
}

// Presents version four on this device, independently of the network's exact config head.
func (self *testNetworkDisclosureReview) showVersionFour() {
	self.t.Helper()
	document, _ := self.attest.policy(self.t, 4)
	before := []byte("\"id\": \"inference:directtest\",\n      \"version\": 2,")
	after := []byte("\"id\": \"inference:directtest\",\n      \"version\": 4,")
	changed := bytes.Replace(document, before, after, 1)
	if bytes.Equal(document, changed) {
		self.t.Fatal("the fixture did not find the disclosure to advance")
	}
	signed := testAttestSign(self.t, self.attest.keys.release, ComputePolicyNamespace, changed)
	if _, err := self.policies.Offer(changed, signed); err != nil {
		self.t.Fatal(err)
	}
}

// Seeds a disclosure statement in one of the two head layouts. Its signature can be spoiled
// to show that an unverified higher version does not block an authorized replacement.
func (self *testNetworkDisclosureReview) headWithAcknowledgment(shown ComputeDisclosureShown, document, accepted bool) *ConfigHead {
	self.t.Helper()
	identity := self.core.Identity()
	body := testConfigMarshal(self.t, &protocol.DisclosureAck{
		NetworkId: identity.NetworkId.Bytes(), DisclosureId: shown.Id, Version: shown.Version,
		Revision: shown.Revision, Locale: shown.Locale, MemberId: self.net.ownerMemberId.Bytes(),
		SidecarId: identity.SidecarId.Bytes(), AuthPin: self.net.log.Pin(),
	})
	signed, err := self.core.Sign(ComputeDisclosureAckPurpose, bridge.SignedType_SIGNED_DISCLOSURE_ACK, body, nil)
	if err != nil {
		self.t.Fatal(err)
	}
	if !accepted {
		signed.Signature[0] ^= 1
	}
	statement, err := encodeComputeDisclosureAckStatement(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	path := ConfigHeadComputePath
	if document {
		path = ConfigHeadPolicyPath
	}
	head := self.ref.tip.Head
	source, err := SetComputeBlockDisclosure(head.File(path), shown.Id, statement)
	if err != nil {
		self.t.Fatal(err)
	}
	next, err := head.WithFile(path, source)
	if err != nil {
		self.t.Fatal(err)
	}
	return next
}

// The compute block that head holds in either head layout, nil for none.
func testNetworkDisclosureBlock(head *ConfigHead, document bool) (*AclComputeBlock, error) {
	if document {
		policy, err := ParseAclPolicy(head.File(ConfigHeadPolicyPath))
		if err != nil {
			return nil, err
		}
		return policy.Compute, nil
	}
	source := head.File(ConfigHeadComputePath)
	if len(source) == 0 {
		return nil, nil
	}
	return ParseAclComputeRecord(source)
}

// Verifies the recorded acknowledgment against the same reader used for ordinary disclosure entries.
func (self *testNetworkDisclosureReview) assertRecorded(shown ComputeDisclosureShown, document bool) {
	self.t.Helper()
	block, err := testNetworkDisclosureBlock(self.ref.tip.Head, document)
	if err != nil || block == nil || len(block.Disclosures) != 1 {
		self.t.Fatalf("the expected config block did not hold the acknowledgment: %v", err)
	}
	entry := computeNetworkDisclosureJudge(&computeNetworkDisclosureConfig{state: self.net.log.State()}, block.Disclosures[0], DefaultComputeDisclosureSettings())
	if !entry.Taken || entry.MemberId != self.net.ownerMemberId || entry.SidecarId != self.net.owner.sidecarId ||
		entry.Id != shown.Id || entry.Version != shown.Version || entry.Revision != shown.Revision || entry.Locale != shown.Locale {
		self.t.Fatalf("the verified acknowledgment does not match the confirmation: %+v", entry)
	}
}

// A config ref that emulates preparing and admitting the exact native guarded push in process.
type testNetworkDisclosureReviewRef struct {
	t      *testing.T
	core   *Sidecar
	client *ConfigClient
	tip    ConfigHeadTip
	// the heads this ref has held, by version
	versionHeads map[uint64]*ConfigHead
	beforeSend   func()
	committed    *ConfigHeadPush
	// each committed push, oldest first
	pushes   [][]byte
	prepared int
}

// The reference changes only when a guarded commit is admitted.
func (self *testNetworkDisclosureReviewRef) CurrentConfigHead(context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error) {
	return self.tip.Head, self.tip.Version, self.tip.Chain, nil
}

// Legacy callers use the same ref with no guard.
func (self *testNetworkDisclosureReviewRef) PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error) {
	return self.prepareConfigHeadChecked(ctx, head, version, nil, nil)
}

// Signs the verified head's exact extension, retaining the guard for the commit's send.
func (self *testNetworkDisclosureReviewRef) prepareConfigHeadChecked(_ context.Context, head *ConfigHead, version uint64,
	guard *evsFileWriteGuard, admitted func()) (*ConfigHeadPush, error) {
	self.prepared++
	state, identity := self.client.State(), self.core.Identity()
	repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		self.t.Fatal(err)
	}
	body := testConfigMarshal(self.t, &protocol.EvsPush{BaseVersion: version, BaseChain: self.tip.Chain[:]})
	sign := func() (*bridge.Signed, error) {
		return self.core.Sign(evsPushPurpose, bridge.SignedType_SIGNED_EVS_PUSH, body, nil)
	}
	var signed *bridge.Signed
	if guard == nil {
		signed, err = sign()
	} else {
		signed, err = guard.sign(&EvsPushPlan{
			RepoId: repoId, SignerSidecarId: identity.SidecarId, ClientId: identity.ClientId, Auth: state.Pin(),
		}, sign)
	}
	if err != nil {
		return nil, err
	}
	signedPush := testConfigMarshal(self.t, signed)
	return &ConfigHeadPush{
		Head: head, Version: version + 1, Chain: sha256.Sum256(signedPush), SignedPush: signedPush,
		deliver: func(context.Context, Id, Id) error {
			if self.beforeSend != nil {
				self.beforeSend()
			}
			if guard != nil {
				if err := guard.beforeSend(&EvsStatement{Signed: signed}); err != nil {
					return err
				}
			}
			if admitted != nil {
				admitted()
			}
			return nil
		},
	}, nil
}

// Exposes a prepared head only after its send succeeds.
func (self *testNetworkDisclosureReviewRef) CommitConfigHead(ctx context.Context, push *ConfigHeadPush) error {
	if err := push.deliver(ctx, Id{}, Id{}); err != nil {
		return err
	}
	if !push.extends(self.tip.Version, self.tip.Chain) {
		return ErrConfigHeadConflict
	}
	self.committed, self.pushes = push, append(self.pushes, push.SignedPush)
	self.tip.Head, self.tip.Version, self.tip.Chain = push.Head, push.Version, push.Chain
	self.versionHeads[push.Version] = push.Head
	return nil
}

// The head of a version that this ref has held.
func (self *testNetworkDisclosureReviewRef) ReadConfigHead(_ context.Context, version uint64, _ []byte) (*ConfigHead, error) {
	head := self.versionHeads[version]
	if head == nil {
		return nil, ErrConfigHeadUnavailable
	}
	return head, nil
}

// Returns the pushes no base has carried yet: one, or more where a base before did not land.
func (self *testNetworkDisclosureReviewRef) ConfigHeadPushes(_ context.Context, after, through uint64) ([][]byte, error) {
	if self.committed == nil || through <= after || uint64(len(self.pushes)) < through-after || self.committed.Version != through {
		self.t.Fatal("the writer did not ask for its exact committed pushes")
	}
	return self.pushes[uint64(len(self.pushes))-(through-after):], nil
}

// The exact displayed locale and owning signer survive the block-only save and verified BASE advance.
func TestNetworkDisclosureReviewRecordsExactText(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:local", "de-AT")
	if shown.Locale != "de" || shown.Version != 1 {
		t.Fatalf("the displayed text was %+v", shown)
	}
	pin, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true })
	if err != nil || pin.GetVersion() != world.net.n || world.transport.requestCount() != 1 {
		t.Fatalf("the confirmation was %v, %v", pin, err)
	}
	world.assertRecorded(shown, false)
	if err := review.Current(t.Context()); !errors.Is(err, ErrNetworkDisclosureRefused) {
		t.Fatalf("the old review remained current across its own successful save: %v", err)
	}
}

// An explicit ACL document takes the same confirmed statement without creating a block-only record.
func TestNetworkDisclosureReviewRecordsInDocument(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, true)
	review, shown := world.open("inference:directtest", "en")
	if shown.Revision != 1 {
		t.Fatalf("the displayed text was %+v", shown)
	}
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	world.assertRecorded(shown, true)
	if world.ref.tip.Head.HasFile(ConfigHeadComputePath) {
		t.Fatal("the confirmed document gained a separate compute record")
	}
}

// Older revisions, and another valid translation of the same version, require a new showing.
func TestNetworkDisclosureReviewRefusesStaleText(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, olderRevision := world.open("inference:directtest", "en")
	olderRevision.Revision--
	if _, err := review.AckShown(t.Context(), olderRevision, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the older revision returned %v", err)
	}
	review, otherLocale := world.open("inference:local", "de")
	otherLocale.Locale = "en"
	if _, err := review.AckShown(t.Context(), otherLocale, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the locale not displayed returned %v", err)
	}
	if world.ref.prepared != 0 || world.transport.requestCount() != 0 {
		t.Fatal("a stale review attempted to write")
	}
}

// A newer signed policy invalidates the view even when its disclosure tuple was carried forward.
func TestNetworkDisclosureReviewRefusesChangedPolicy(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:directtest", "en")
	if _, err := world.policies.Offer(world.attest.policy(t, 4)); err != nil {
		t.Fatal(err)
	}
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the replaced policy returned %v", err)
	}
	if world.ref.prepared != 0 || world.transport.requestCount() != 0 {
		t.Fatal("the stale policy attempted to write")
	}
}

// A device that displays the old text cannot sign over a verified newer block-only acknowledgment.
func TestNetworkDisclosureReviewRefusesOlderThanRecordedAck(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	world.showVersionFour()
	newer := ComputeDisclosureShown{Id: "inference:directtest", Version: 5, Locale: "en"}
	world.ref.tip.Head = world.headWithAcknowledgment(newer, false, true)
	world.refuseDowngrade(newer, false)
}

// A newer acknowledgment in a pending ACL document also prevents signing the older text.
func TestNetworkDisclosureReviewRefusesOlderThanPendingDocumentAck(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, true)
	world.showVersionFour()
	newer := ComputeDisclosureShown{Id: "inference:directtest", Version: 5, Locale: "en"}
	world.ref.tip.Head = world.headWithAcknowledgment(newer, true, true)
	world.ref.tip.Version++
	world.ref.tip.Chain = sha256.Sum256([]byte("pending acknowledgment in ACL document"))
	world.refuseDowngrade(newer, true)
}

// A revision in the same version must not replace the newer recorded text.
func TestNetworkDisclosureReviewRefusesOlderRecordedRevision(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	world.showVersionFour()
	newer := ComputeDisclosureShown{Id: "inference:directtest", Version: 4, Revision: 2, Locale: "en"}
	world.ref.tip.Head = world.headWithAcknowledgment(newer, false, true)
	world.refuseDowngrade(newer, false)
}

// Confirms that the refusal takes place before even the acknowledgment signature is made.
func (self *testNetworkDisclosureReview) refuseDowngrade(newer ComputeDisclosureShown, document bool) {
	self.t.Helper()
	review, shown := self.open(newer.Id, "en")
	if shown.Version != 4 {
		self.t.Fatalf("the older displayed text version was %d", shown.Version)
	}
	review.actor.sign = func([]byte) (*bridge.Signed, error) {
		self.t.Fatal("a downgrade reached the acknowledgment signer")
		return nil, ErrDisclosureChanged
	}
	if pin, err := review.AckShown(self.t.Context(), shown, SidecarActConfirmed, func() bool { return true }); pin != nil || !errors.Is(err, ErrDisclosureChanged) {
		self.t.Fatalf("confirmation of an older text returned %v, %v", pin, err)
	}
	if self.ref.prepared != 0 || self.ref.committed != nil || self.transport.requestCount() != 0 {
		self.t.Fatal("the downgrade reached the config writer")
	}
	self.assertRecorded(newer, document)
}

// A forged higher version cannot prevent this Owner from recording the verified local text.
func TestNetworkDisclosureReviewReplacesUnverifiedNewerAck(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	world.showVersionFour()
	newer := ComputeDisclosureShown{Id: "inference:directtest", Version: 5, Locale: "en"}
	world.ref.tip.Head = world.headWithAcknowledgment(newer, false, false)
	review, shown := world.open(newer.Id, "en")
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	world.assertRecorded(shown, false)
}

// A newer acknowledgment may commit to the ref after the review opens and before BASE follows it.
func TestNetworkDisclosureReviewRefusesNewerAckCommittedBeforeSigning(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	world.showVersionFour()
	newer := ComputeDisclosureShown{Id: "inference:directtest", Version: 5, Locale: "en"}
	review, shown := world.open(newer.Id, "en")
	if shown.Version != 4 {
		t.Fatalf("the older displayed text version was %d", shown.Version)
	}
	base := world.net.log.State().Base()
	world.ref.tip.Head = world.headWithAcknowledgment(newer, false, true)
	world.ref.tip.Version++
	world.ref.tip.Chain = sha256.Sum256([]byte("newer acknowledgment commits before confirmation"))
	if err := review.Current(t.Context()); err != nil {
		t.Fatalf("the review's enrollment and BASE must still look current: %v", err)
	}
	acknowledgmentSignatures := 0
	sign := review.actor.sign
	review.actor.sign = func(body []byte) (*bridge.Signed, error) {
		acknowledgmentSignatures++
		return sign(body)
	}
	pin, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true })
	if acknowledgmentSignatures != 0 {
		t.Errorf("the stale acknowledgment reached its signer %d times", acknowledgmentSignatures)
	}
	if pin != nil || !errors.Is(err, ErrDisclosureChanged) {
		t.Errorf("confirmation on a moved ref returned %v, %v", pin, err)
	}
	if world.ref.prepared != 0 || world.ref.committed != nil || world.transport.requestCount() != 0 || world.net.log.State().Base() != base {
		t.Fatal("the stale acknowledgment prepared an edit or changed the verified BASE")
	}
	world.assertRecorded(newer, false)
}

// The signed exact-head comparison preserves an acknowledgment that wins the ref while an earlier push starts.
func TestNetworkDisclosureReviewKeepsNewerAckCommittedAtPush(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	world.showVersionFour()
	newer := ComputeDisclosureShown{Id: "inference:directtest", Version: 5, Locale: "en"}
	review, shown := world.open(newer.Id, "en")
	rival := world.headWithAcknowledgment(newer, false, true)
	world.ref.beforeSend = func() {
		world.ref.tip.Head = rival
		world.ref.tip.Version++
		world.ref.tip.Chain = sha256.Sum256([]byte("newer acknowledgment wins the ref"))
	}
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrNetworkDisclosureUnconfirmed) {
		t.Fatalf("the concurrent exact commit returned %v", err)
	}
	if world.ref.prepared != 1 || world.ref.committed != nil || world.transport.requestCount() != 0 {
		t.Fatal("the old acknowledgment overrode the ref")
	}
	world.assertRecorded(newer, false)
}

// Losing the committed enrollment at the EVS admission edge cannot record the signed edit.
func TestNetworkDisclosureReviewRefusesLockBeforePush(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:directtest", "en")
	world.ref.beforeSend = world.core.instance.Lock
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrNetworkDisclosureRefused) {
		t.Fatalf("the enrollment lock returned %v", err)
	}
	if state, _ := world.core.instance.State(); state != SidecarInstanceLocked {
		t.Fatal("the write did not reach the lock at EVS admission")
	}
	if world.ref.prepared != 1 || world.ref.committed != nil || world.transport.requestCount() != 0 {
		t.Fatal("an edit from the locked enrollment reached the config ref or API")
	}
}

// A preexisting config API binding mismatch prevents a ref push as well as its base.
func TestNetworkDisclosureReviewRefusesReplacedConfigCredential(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:directtest", "en")
	world.api.SetByJwt(testClientJwt(fmt.Sprintf(`{"network_id":%q,"client_id":%q}`, world.net.networkId.String(), testConfigId("another client").String())))
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrNetworkDisclosureRefused) {
		t.Fatalf("the different config API credential returned %v", err)
	}
	if world.ref.prepared != 0 || world.ref.committed != nil || world.transport.requestCount() != 0 {
		t.Fatal("the config writer acted with the replacement client's credential")
	}
}

// The native send independently checks the selected bearer, even if the earlier scope check passed.
func TestNetworkDisclosureBaseRefusesSelectedCredential(t *testing.T) {
	transport := answerWith(http.StatusOK, "{}")
	api := newTestSidecarApi(t, transport)
	publisher := &networkDisclosureBasePublisher{
		ConfigBasePublisher: api,
		identity:            &SidecarIdentity{NetworkId: testConfigId("network"), ClientId: testConfigId("enrolled client")},
		check:               func() error { return nil },
		admitted:            func() { t.Fatal("a request with the wrong bearer was admitted") },
	}
	base := &ConfigBasePublish{SignedHeader: []byte("synthetic signed base"), Rows: []byte("synthetic rows")}
	if _, err := publisher.PublishConfigBase(t.Context(), base); !errors.Is(err, ErrNetworkDisclosureRefused) {
		t.Fatalf("the mismatched selected credential returned %v", err)
	}
	if transport.requestCount() != 0 {
		t.Fatal("the request used the wrong bearer")
	}
}

// An unanswered BASE send is uncertain even when no new ref edit was needed to publish it.
func TestNetworkDisclosureReviewReportsUnansweredPendingBase(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	world.transport.answer = func(*http.Request, []byte) (*http.Response, error) {
		return nil, errors.New("lost base response")
	}
	for range 2 {
		review, shown := world.open("inference:directtest", "en")
		if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); !errors.Is(err, ErrNetworkDisclosureUnconfirmed) {
			t.Fatalf("the unanswered publication returned %v", err)
		}
	}
	if world.ref.prepared != 1 || world.transport.requestCount() != 2 {
		t.Fatal("retrying the exact pending acknowledgment prepared another ref edit")
	}
}

// A well-formed but earlier API pin cannot establish success for the new config head.
func TestNetworkDisclosureReviewRefusesUnrelatedBaseReceipt(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:directtest", "en")
	earlier := world.net.log.Pin()
	world.transport.answer = func(request *http.Request, _ []byte) (*http.Response, error) {
		reply, err := json.Marshal(&sidecarConfigPinReply{N: earlier.GetVersion(), Chain: earlier.GetChain()})
		if err != nil {
			t.Fatal(err)
		}
		return syntheticResponse(request, http.StatusOK, string(reply), nil), nil
	}
	if pin, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); pin != nil || !errors.Is(err, ErrNetworkDisclosureUnconfirmed) {
		t.Fatalf("the unrelated receipt returned %v, %v", pin, err)
	}
	if world.ref.committed == nil || world.transport.requestCount() != 1 {
		t.Fatal("the test did not reach base publication with a committed ref")
	}
}

// The read-only list holds the texts that the review opens, and says what was acknowledged since.
func TestNetworkDisclosureListShowsWhatTheReviewShows(t *testing.T) {
	world := newTestNetworkDisclosureReview(t, false)
	review, shown := world.open("inference:local", "de-AT")
	read := func() *ComputeDisclosureView {
		t.Helper()
		list, err := world.core.NetworkDisclosureList(t.Context(), "de-AT")
		if err != nil {
			t.Fatal(err)
		}
		for _, view := range list.Disclosures {
			if view.Id == shown.Id {
				return view
			}
		}
		t.Fatalf("the list does not hold %s", shown.Id)
		return nil
	}
	if view := read(); view.Version != shown.Version || view.Revision != shown.Revision || view.Locale != shown.Locale || view.Summary == "" || view.Network != nil {
		t.Fatalf("before the acknowledgment the list holds %+v", view)
	}
	if _, err := review.AckShown(t.Context(), shown, SidecarActConfirmed, func() bool { return true }); err != nil {
		t.Fatal(err)
	}
	if view := read(); view.Network == nil || !view.Network.Taken || view.Network.MemberId != world.net.ownerMemberId {
		t.Fatalf("after the acknowledgment the list holds %+v", view)
	}
}

// The network's disclosures are an Owner's and an Admin's to read: another member's device and a revoked one get none.
func TestNetworkDisclosureListIsForOwnersAndAdmins(t *testing.T) {
	net := newTestConfigNet(t)
	_, laptop := net.consentedMember("m")
	phone := net.admitAdmin("the list's")
	tablet := net.device("admin tablet", phone.memberId)
	net.admitDevice(net.owner, tablet, 0)
	net.mustPost(phone, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(tablet, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	state := net.log.State()
	for _, test := range []struct {
		name      string
		sidecarId Id
		reads     bool
	}{
		{name: "the owner's device", sidecarId: net.owner.sidecarId, reads: true},
		{name: "an admin's device", sidecarId: phone.sidecarId, reads: true},
		{name: "an admin's revoked device", sidecarId: tablet.sidecarId},
		{name: "another member's device", sidecarId: laptop.sidecarId},
		{name: "a device that is not admitted", sidecarId: testConfigId("nobody")},
	} {
		if err := networkDisclosureReader(state, test.sidecarId); (err == nil) != test.reads || (err != nil && !errors.Is(err, ErrNetworkDisclosureRefused)) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
}
