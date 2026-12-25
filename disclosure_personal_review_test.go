//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testPersonalDisclosureWorld struct {
	core     *Sidecar
	net      *testConfigNet
	memberId Id
	vault    *evsTestWorld
	server   *evsTestPushServer
	attest   *testAttestStoreWorld
	policy   *ComputePolicyStore
	epoch    uint64
}

func newTestPersonalDisclosureWorld(t *testing.T) *testPersonalDisclosureWorld {
	t.Helper()
	net := newTestConfigNet(t)
	memberId, device := net.consentedMember("personal disclosure member")
	vault := newEvsTestWorld(t)
	net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	state := net.log.State()
	pin := state.Pin()
	vault.signer = &evsTestSigner{sidecarId: device.sidecarId, privateKey: device.key}
	vault.authVersion, vault.authChain = pin.GetVersion(), pin.GetChain()
	vault.config.repo = state.Repo(vault.repoId)
	vault.config.identityKeys = map[Id][]byte{device.sidecarId: state.IdentityKey(device.sidecarId)}
	vault.config.writers, vault.config.readers = []Id{device.sidecarId}, []Id{device.sidecarId}
	vault.push(
		&evsTestChange{path: "harness", children: []string{"config.json"}},
		&evsTestChange{path: MemberHarnessConfigPath, content: []byte("{\"version\":1}")},
	)

	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, memberId, device)
	// The replica fixture commits an identity without running the lifecycle. Start it for the real vault signer.
	if !core.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) ||
		!core.applyTransition(sidecarTransition{to: SidecarStateOffline, generation: core.Identity().Generation}) {
		t.Fatal("the fixture could not start its unlocked enrollment")
	}
	follower := replica.follower
	client := follower.client
	client.cancel()
	follower.sidecar, follower.log = core, core.log
	follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
	client.ctx, client.cancel = context.WithCancel(follower.ctx)
	server := newEvsTestPushServer(t, vault)
	server.know(MemberHarnessConfigPath)
	reader := vault.reader(t, device.sidecarId).client
	reader.args.NetworkId = net.networkId
	reader.args.Identity = replica.activeIdentity
	reader.args.Config = func() GkmAuthView { return client.State() }
	reader.args.Sign = core.Sign
	reader.args.Gkm = newEvsTestWriteGkm()
	reader.http.transport = wrapSidecarApiTransport(&evsTestTransport{handler: server})
	replica.evs = reader

	attest := newTestAttestStoreWorld(t)
	policy := attest.open(t, 0)
	gate, err := NewComputePolicyGate(&ComputePolicyGateArgs{Store: policy, Verifier: attest.verifier, Settings: DefaultAttestSettings()})
	if err != nil {
		t.Fatal(err)
	}
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(sidecarModelsComponentName, newSidecarModels, nil),
		newSidecarComputeRegistration(computeDisclosureComponentName, newComputeDisclosureComponent, nil),
		newSidecarComputeRegistration(computeAttestComponentName, func(*Sidecar) (*ComputeAttest, error) {
			return &ComputeAttest{store: policy, gate: gate}, nil
		}, nil),
	}))
	world := &testPersonalDisclosureWorld{
		core: core, net: net, memberId: memberId, vault: vault, server: server, attest: attest, policy: policy,
	}
	world.offer(t, 3, func(*ComputePolicyDisclosure) {})
	return world
}

func (self *testPersonalDisclosureWorld) offer(t *testing.T, version int, edit func(*ComputePolicyDisclosure)) {
	t.Helper()
	if _, err := self.policy.Offer(self.attest.policyWithLocalDisclosure(t, version, edit)); err != nil {
		t.Fatal(err)
	}
}

func (self *testPersonalDisclosureWorld) args(locale string) *ComputePersonalDisclosureReviewArgs {
	epoch := self.epoch
	return &ComputePersonalDisclosureReviewArgs{
		NetworkId: self.net.networkId, MemberId: self.memberId, Generation: self.core.Identity().Generation, Locale: locale,
		WithSignIn: func(use func() error) error {
			if self.epoch != epoch {
				return ErrMemberTeamScopeRefused
			}
			if use != nil {
				return use()
			}
			return nil
		},
	}
}

func (self *testPersonalDisclosureWorld) open(t *testing.T, locale string) (*ComputePersonalDisclosureReview, ComputeDisclosureShown) {
	t.Helper()
	review, view := self.openView(t, locale, "inference:local")
	if view.Scope != ComputeDisclosureScopePerson {
		t.Fatal("the ordinary member did not receive their personal disclosure")
	}
	return review, testShownFromView(view)
}

func (self *testPersonalDisclosureWorld) openView(t *testing.T, locale string, id string) (*ComputePersonalDisclosureReview, *ComputeDisclosureView) {
	t.Helper()
	review, list, err := self.core.OpenPersonalComputeDisclosureReview(t.Context(), self.args(locale))
	if err != nil {
		t.Fatal(err)
	}
	for _, view := range list.Disclosures {
		if view.Id == id {
			return review, view
		}
	}
	t.Fatalf("the signed fixture did not show %s", id)
	return nil, nil
}

func TestPersonalDisclosureReviewKeepsCoverageUnknownAfterALostAcknowledgmentReply(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	review, initial := world.openView(t, "en", "inference:directtest")
	if !initial.Asks || initial.Scope != ComputeDisclosureScopePerson || initial.Acknowledged != 0 || initial.Covered {
		t.Fatal("the verified empty acknowledgment should let the member acknowledge the required text")
	}
	client := world.core.MemberReplica().Evs()
	transport := client.http.transport
	defer func() { client.http.transport = transport }()
	lostReply := errors.New("synthetic acknowledgment reply lost")
	vaultUnavailable := errors.New("synthetic vault read unavailable")
	lost := false
	client.http.transport = wrapSidecarApiTransport(evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		if !strings.HasSuffix(request.URL.Path, "/push") {
			if lost {
				return nil, vaultUnavailable
			}
			return transport.RoundTrip(request)
		}
		response, err := transport.RoundTrip(request)
		if err != nil || response.StatusCode != http.StatusOK {
			return response, err
		}
		response.Body.Close()
		lost = true
		return nil, lostReply
	}))
	base, _ := world.vault.head()
	shown := testShownFromView(initial)
	if err := review.AckShown(t.Context(), shown, SidecarActConfirmed); !errors.Is(err, lostReply) {
		t.Fatalf("the committed acknowledgment did not lose its reply: %v", err)
	}
	if head, _ := world.vault.head(); head != base+1 {
		t.Fatalf("the uncertain save moved the vault head from %d to %d", base, head)
	}

	_, unknown := world.openView(t, "en", shown.Id)
	wire, err := json.Marshal(unknown)
	if err != nil {
		t.Fatal(err)
	}
	if unknown.Scope != "" || unknown.Acknowledged != 0 || unknown.Covered || strings.Contains(string(wire), `"scope":`) {
		t.Fatalf("the failed reconciliation read reported known coverage: %s", wire)
	}

	client.http.transport = transport
	_, recovered := world.openView(t, "en", shown.Id)
	if recovered.Scope != ComputeDisclosureScopePerson || recovered.Acknowledged != shown.Version || !recovered.Covered {
		t.Fatal("the vault read after recovery did not confirm the committed acknowledgment")
	}
}

func TestPersonalDisclosureReviewDistinguishesVerifiedAndUnreadableConfig(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	for _, test := range []struct {
		name         string
		config       string
		scope        ComputeDisclosureScope
		acknowledged uint32
		covered      bool
	}{
		{name: "absent key", config: `{"version":1,"compute":{}}`, scope: ComputeDisclosureScopePerson},
		{name: "verified older version", config: `{"version":1,"compute":{"disclosures":{"inference:directtest":1}}}`,
			scope: ComputeDisclosureScopePerson, acknowledged: 1},
		{name: "unreadable file", config: `{"version":2}`},
		{name: "malformed compute", config: `{"version":1,"compute":false}`},
		{name: "ambiguous compute", config: `{"version":1,"compute":{"disclosures":{},"disclosures":{}}}`},
		{name: "malformed disclosures", config: `{"version":1,"compute":{"disclosures":[]}}`},
		{name: "malformed version", config: `{"version":1,"compute":{"disclosures":{"inference:directtest":"2"}}}`},
		{name: "missing version in partial read", config: `{"version":1,"compute":{"disclosures":{"inference:local":"1"}}}`},
		{name: "older version in partial read", config: `{"version":1,"compute":{"disclosures":{"inference:local":"1","inference:directtest":1}}}`},
		{name: "current version in partial read", config: `{"version":1,"compute":{"disclosures":{"inference:local":"1","inference:directtest":2}}}`,
			scope: ComputeDisclosureScopePerson, acknowledged: 2, covered: true},
	} {
		world.vault.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(test.config)})
		_, view := world.openView(t, "en", "inference:directtest")
		if view.Scope != test.scope || view.Acknowledged != test.acknowledged || view.Covered != test.covered {
			t.Errorf("%s: scope %q, acknowledgment %d, covered %t", test.name, view.Scope, view.Acknowledged, view.Covered)
		}
	}

	world.vault.push(&evsTestChange{path: MemberHarnessConfigPath})
	_, absent := world.openView(t, "en", "inference:directtest")
	if absent.Scope != ComputeDisclosureScopePerson || absent.Acknowledged != 0 || absent.Covered {
		t.Fatal("the verified removal should show no acknowledgment")
	}

	replica := world.core.MemberReplica()
	evs := replica.evs
	replica.evs = nil
	defer func() { replica.evs = evs }()
	_, unknown := world.openView(t, "en", "inference:directtest")
	if unknown.Scope != "" || unknown.Acknowledged != 0 || unknown.Covered {
		t.Fatal("a review without a vault client reported known coverage")
	}
}

func TestPersonalDisclosureReviewAcknowledgesTheOrdinaryMembersExactText(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	ctx := t.Context()
	args := world.args("de-DE")
	args.MemberId = world.net.ownerMemberId
	if review, list, err := world.core.OpenPersonalComputeDisclosureReview(ctx, args); review != nil || list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another signed member opened the review: %v", err)
	}
	args = world.args("de-DE")
	args.Generation++
	if review, list, err := world.core.OpenPersonalComputeDisclosureReview(ctx, args); review != nil || list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another enrollment generation opened the review: %v", err)
	}
	review, shown := world.open(t, "de-DE")
	if shown.Locale != "de" {
		t.Fatalf("the requested locale did not choose the signed translation: %s", shown.Locale)
	}
	_, english := world.open(t, "en")
	if err := review.OpenShown(ctx, english, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("another review's locale opened this text: %v", err)
	}
	if err := review.AckShown(ctx, english, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("another review's locale acknowledged this text: %v", err)
	}
	world.offer(t, 4, func(*ComputePolicyDisclosure) {})
	if err := review.OpenShown(ctx, shown, SidecarActConfirmed); err != nil {
		t.Fatalf("the unchanged translated text did not open under an unrelated policy version: %v", err)
	}
	if err := review.AckShown(ctx, shown, SidecarActConfirmed); err != nil {
		t.Fatalf("the ordinary member could not acknowledge their exact text: %v", err)
	}
	config, err := review.store.readAt(ctx, review.place)
	if err != nil || readComputeDisclosureAcks(config).Versions[shown.Id] != shown.Version || len(world.server.postedStatements) != 1 {
		t.Fatalf("the member's vault did not record the version: %v", err)
	}
}

func TestPersonalDisclosureReviewReopensAfterSameDeviceClientRotation(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	ctx := t.Context()
	old, shown := world.open(t, "en")
	core := world.core
	replica := core.MemberReplica()
	identity := core.Identity()
	secrets := core.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace)
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		t.Fatal(err)
	}
	defer record.keys.erase()
	keys := &sidecarIdentityKeys{
		identitySeed: record.keys.identitySeed, clientKeySeed: testConfigDeviceKey("replacement disclosure client").Seed(),
	}
	defer keys.erase()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: identity.NetworkId, SidecarId: identity.SidecarId, ClientId: NewId(),
		Generation: identity.Generation + 1, IssuedAt: core.clock.Now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	next, err := persistSidecarIdentity(secrets, keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	row, ok := core.networkRecordOf(identity.NetworkId)
	if !ok {
		t.Fatal("the fixture lost its original network row")
	}
	row.ClientId, row.Generation, row.Child = next.ClientId, next.Generation, true
	if err := core.instance.RecordNetwork(row); err != nil {
		t.Fatal(err)
	}
	core.generationRefused(identity.Generation)
	core.generation.cancel()
	core.generation = nil
	if err := core.adoptIdentity(secrets); err != nil {
		t.Fatal(err)
	}
	reused, err := core.OpenMemberReplica(ctx)
	if err != nil || reused != replica || reused.identity.Generation != identity.Generation ||
		!connectionStatusIdentityMatches(reused.activeIdentity(), next) {
		t.Fatalf("the original replica did not adopt the new active client: %v", err)
	}
	if err := old.OpenShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("the original client could still mark the text opened: %v", err)
	}
	if err := old.AckShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("the original client could still acknowledge the text: %v", err)
	}
	if len(world.server.postedStatements) != 0 {
		t.Fatal("the ended client submitted an acknowledgment")
	}
	fresh, current := world.open(t, "en")
	if err := fresh.AckShown(ctx, current, SidecarActConfirmed); err != nil {
		t.Fatalf("the new client could not acknowledge the current text: %v", err)
	}
	if len(world.server.postedStatements) != 1 {
		t.Fatal("the new client did not make one write")
	}
	statement, err := ParseEvsStatement(world.server.postedStatements[0])
	if err != nil || Id(statement.Push.GetClientId()) != next.ClientId {
		t.Fatalf("the acknowledgment did not use the new client: %v", err)
	}
}

func TestPersonalDisclosureReviewRefusesARevisedOrRemovedTranslation(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	ctx := t.Context()
	review, shown := world.open(t, "de")
	world.offer(t, 4, func(disclosure *ComputePolicyDisclosure) {
		disclosure.Revision++
		disclosure.Locales = disclosure.Locales[:1]
	})
	if err := review.OpenShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("opening the removed translation: %v", err)
	}
	if err := review.AckShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("acknowledging the removed translation: %v", err)
	}
	if len(world.server.postedStatements) != 0 {
		t.Fatal("the stale text submitted a vault write")
	}
}

func TestPersonalDisclosureReviewRefusesAChangedProviderLabel(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	ctx := t.Context()
	review, list, err := world.core.OpenPersonalComputeDisclosureReview(ctx, world.args("en"))
	if err != nil {
		t.Fatal(err)
	}
	var shown ComputeDisclosureShown
	for _, view := range list.Disclosures {
		if view.Id == "inference:teetest" && view.Label == ComputeLabelAp {
			shown = testShownFromView(view)
		}
	}
	if shown.Id == "" {
		t.Fatal("the signed fixture did not show the provider's label")
	}

	var policy map[string]json.RawMessage
	if err := json.Unmarshal(testAttestPolicyVersion(t, 4), &policy); err != nil {
		t.Fatal(err)
	}
	var providers []map[string]json.RawMessage
	if err := json.Unmarshal(policy["providers"], &providers); err != nil {
		t.Fatal(err)
	}
	for _, provider := range providers {
		if string(provider["id"]) == `"teetest"` {
			provider["label"] = json.RawMessage(`"A1"`)
		}
	}
	policy["providers"], err = json.Marshal(providers)
	if err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := world.policy.Offer(document, testAttestSign(t, world.attest.keys.release, ComputePolicyNamespace, document))
	if err != nil {
		t.Fatal(err)
	}
	if provider := signed.Provider("teetest"); provider == nil || provider.Label != ComputeLabelA1 {
		t.Fatal("the signed fixture did not update the provider label")
	}
	if err := review.OpenShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the older header still opened: %v", err)
	}
	if err := review.AckShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the older header still acknowledged: %v", err)
	}
}

func TestPersonalDisclosureReviewRefusesWhenTheKnownPolicyHasNotArrived(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	ctx := t.Context()
	review, shown := world.open(t, "en")
	if err := world.policy.noteVersionSeen(4); err != nil {
		t.Fatal(err)
	}
	if err := review.OpenShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the obsolete policy still allowed opening: %v", err)
	}
	if err := review.AckShown(ctx, shown, SidecarActConfirmed); !errors.Is(err, ErrDisclosureChanged) {
		t.Fatalf("the obsolete policy still allowed acknowledging: %v", err)
	}
}

func TestPersonalDisclosureAckStopsAtTheGuardAfterEVSTokenRenewal(t *testing.T) {
	world := newTestPersonalDisclosureWorld(t)
	review, shown := world.open(t, "en")
	client := world.core.MemberReplica().evs
	world.server.pushRefusals = []*evsTestRefusal{{
		status: http.StatusUnauthorized,
		reply:  &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED},
	}}
	token := client.http.serviceToken
	client.http.serviceToken = func(ctx context.Context, resource string, scopes []string) (string, error) {
		if len(world.server.postedStatements) == 1 {
			world.epoch += 2
		}
		return token(ctx, resource, scopes)
	}
	base, _ := world.vault.head()
	if err := review.AckShown(t.Context(), shown, SidecarActConfirmed); !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("the restored member passed the renewal guard: %v", err)
	}
	if head, _ := world.vault.head(); head != base || len(world.server.postedStatements) != 1 {
		t.Fatal("the old acknowledgment sent a second request or changed the vault")
	}
}
