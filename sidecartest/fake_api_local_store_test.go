// The fake api's local store's network (SetLocalStore), Community's (D-ACL-26, D-TEAM-38, owner decision 816), as
// server's storage-community-api answers it: the log's routes answer 409 local_store and read or append nothing, the
// exchange takes §7.8's Community rule, enrollment answers no no_genesis, and remove-client's signed path is taken on
// such a network alone, removing the subject's clients and their children at once.

package sidecartest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §7.8's Community rule: sockets, dns, certs, mail and compute tokens to a sidecar's client with no scope, no member
// and proj_v 0; evs and gkm refused, any scope refused, and a forwarding client and a client bound to no sidecar
// refused, as server's exchangeCommunityGrant refuses them; the source decides again once the log is api's.
func TestFakeApiLocalStoreExchangeTakesTheCommunityRule(t *testing.T) {
	fixture := newFakeApiExchangeFixture(t)
	fixture.api.SetLocalStore(fixture.networkId, true)
	for _, audience := range []string{"sockets", "dns", "certs", "mail", "compute"} {
		result := fixture.exchange(fixture.api.ServiceOrigin(audience))
		if result.Scope != "" || result.ExpiresIn != 15*60 {
			t.Errorf("%s's answer: %+v", audience, result)
		}
		principal, err := fixture.api.Authenticator().Authenticate(fixture.ctx, audience, result.AccessToken)
		if err != nil {
			t.Fatalf("%s: %v", audience, err)
		}
		if principal.ClientId != connect.Id(fixture.clientId) || principal.SidecarId == nil ||
			*principal.SidecarId != connect.Id(fixture.sidecarId) || principal.MemberId != nil || len(principal.Scopes) != 0 ||
			principal.ProjVersion != 0 {
			t.Errorf("%s's principal: %+v", audience, principal)
		}
	}
	for _, audience := range []string{"evs", "gkm"} {
		fixture.refused(audience, fixture.form(fixture.api.ServiceOrigin(audience)), []string{fixture.proof()}, "invalid_target")
	}
	scopes := []string{"repo:" + configLogSuiteId().String() + ":r", "recovery:" + configLogSuiteId().String(), "directory"}
	for _, scope := range scopes {
		fixture.refused(scope, fixture.form(fixture.api.ServiceOrigin("sockets"), scope), []string{fixture.proof()}, "invalid_scope")
	}

	// a client of the network bound to no sidecar, and the sidecar's forwarding client, each with its key bound
	unbound := newFakeApiExchangeFixtureOn(t, fixture.ctx, fixture.clock, fixture.api)
	unbound.networkId = fixture.networkId
	unbound.token = fixture.api.ClientToken(fixture.networkId, unbound.clientId, sidecar.Id{})
	unbound.refused("a client bound to no sidecar", unbound.form(fixture.api.ServiceOrigin("sockets")), []string{unbound.proof()}, "invalid_grant")
	forwarding := newFakeApiExchangeFixtureOn(t, fixture.ctx, fixture.clock, fixture.api)
	forwarding.networkId = fixture.networkId
	forwarding.token = fixture.api.mintClientToken(&fakeApiClient{
		networkId:      fixture.networkId,
		clientId:       forwarding.clientId,
		sidecarId:      fixture.sidecarId,
		deviceId:       sidecar.NewId(),
		sessionId:      sidecar.NewId(),
		strictExp:      true,
		forwardOnly:    true,
		sourceClientId: fixture.clientId,
		createTime:     fixture.clock.Now(),
	})
	forwarding.refused("a forwarding client", forwarding.form(fixture.api.ServiceOrigin("sockets")), []string{forwarding.proof()}, "invalid_scope")

	// api's log again, as an upgrade's adoption makes it: no source is installed, so evs is issued with no scope
	fixture.api.SetLocalStore(fixture.networkId, false)
	fixture.exchange(fixture.api.ServiceOrigin("evs"))
}

// Support's token on a local store's network (number 1552 of the release's record), as server's
// exchangeCommunityFeedback issues it: a member's device every scope in its member's thread, a tagged client send and
// its own items in the owner's, no scope but support's, and none for an ephemeral device, a forwarding client or one
// bound to no sidecar.
func TestFakeApiLocalStoreIssuesSupportsToken(t *testing.T) {
	base := newFakeApiExchangeFixture(t)
	base.api.SetLocalStore(base.networkId, true)
	ownerId := configLogSuiteId()
	base.api.SetPersonalOwner(base.networkId, ownerId)
	all := []string{"feedback:send", "feedback:auto", "feedback:read:own", "feedback:read:member"}
	origin := base.api.ServiceOrigin("feedback")
	client := func(edit func(client *fakeApiClient)) *fakeApiExchangeFixture {
		fixture := newFakeApiExchangeFixtureOn(t, base.ctx, base.clock, base.api)
		client := &fakeApiClient{
			networkId: base.networkId, clientId: fixture.clientId, sidecarId: fixture.sidecarId, deviceId: sidecar.NewId(),
			sessionId: sidecar.NewId(), strictExp: true, createTime: base.clock.Now(),
		}
		edit(client)
		fixture.networkId, fixture.token = base.networkId, base.api.mintClientToken(client)
		return fixture
	}
	for _, c := range []struct {
		name   string
		edit   func(client *fakeApiClient)
		scopes []string
	}{
		{name: "a member's device", edit: func(client *fakeApiClient) {}, scopes: all},
		{name: "a tagged client", edit: func(client *fakeApiClient) { client.tagged, client.ephemeral = true, true }, scopes: []string{"feedback:send", "feedback:read:own"}},
	} {
		fixture := client(c.edit)
		result := fixture.exchange(origin, all...)
		principal, err := base.api.Authenticator().Authenticate(base.ctx, "feedback", result.AccessToken)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if result.Scope != strings.Join(c.scopes, " ") || !slices.Equal(principal.Scopes, c.scopes) || principal.ProjVersion != 0 ||
			principal.MemberId == nil || *principal.MemberId != connect.Id(ownerId) {
			t.Errorf("%s: %+v, %+v", c.name, result, principal)
		}
		fixture.refused(c.name+" with no scope", fixture.form(origin), []string{fixture.proof()}, "invalid_scope")
		fixture.refused(c.name+" with a repo's", fixture.form(origin, "repo:"+configLogSuiteId().String()+":r"), []string{fixture.proof()}, "invalid_scope")
	}
	for name, edit := range map[string]func(client *fakeApiClient){
		"an ephemeral device":          func(client *fakeApiClient) { client.ephemeral = true },
		"a forwarding client":          func(client *fakeApiClient) { client.forwardOnly = true },
		"a client bound to no sidecar": func(client *fakeApiClient) { client.sidecarId = sidecar.Id{} },
	} {
		fixture := client(edit)
		fixture.refused(name, fixture.form(origin, all...), []string{fixture.proof()}, "invalid_grant")
	}
}

// The log's routes answer a local store's network 409 local_store, the marker AclGateApiSource reads, before anything
// is read or appended; once the log is api's again they serve.
func TestFakeApiLocalStoreLogRoutesAnswerTheMarker(t *testing.T) {
	world := newFakeApiTestWorld(t)
	networkId := configLogSuiteId()
	token := world.api.ClientToken(networkId, configLogSuiteId(), configLogSuiteId())
	world.api.SetLocalStore(networkId, true)
	routes := []struct {
		method string
		path   string
		args   any
	}{
		{method: http.MethodGet, path: "/network/config/projection?after=0"},
		{method: http.MethodPost, path: "/network/config/delta", args: &fakeApiConfigDeltaArgs{Signed: []byte("a statement")}},
		{method: http.MethodPost, path: "/network/config/projection", args: &fakeApiConfigProjectionPublishArgs{SignedHeader: []byte("a base")}},
	}
	for _, route := range routes {
		status, refusal, err := world.call(route.method, route.path, token, route.args, nil)
		if err != nil {
			t.Fatal(err)
		}
		if status != http.StatusConflict || refusal["code"] != fakeApiCodeLocalStore {
			t.Errorf("%s %s: %d %v", route.method, route.path, status, refusal)
		}
	}
	world.api.SetLocalStore(networkId, false)
	if status, refusal, err := world.call(http.MethodGet, "/network/config/projection?after=0", token, nil, nil); err != nil || status != http.StatusOK {
		t.Errorf("api's log again: %d %v %v", status, refusal, err)
	}
}

// Enrollment answers a local store's network no no_genesis: a tagged or an ephemeral key enrolls with no base 1 at api,
// which holds none of its log (D-TEAM-38), where elsewhere it waits for base 1.
func TestFakeApiLocalStoreEnrollsWithNoGenesis(t *testing.T) {
	world := newFakeApiTestWorld(t)
	networkId := configLogSuiteId()
	enroll := func(authKey string) (int, string) {
		t.Helper()
		_, clientKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		status, refusal, err := world.call(http.MethodPost, "/network/enroll", "", &fakeApiEnrollArgs{
			AuthKey:         authKey,
			ClientPublicKey: clientKey.Public().(ed25519.PublicKey),
			DeviceSpec:      "ur",
			AdminRefused:    true,
			StrictExp:       true,
		}, &fakeApiEnrollResult{})
		if err != nil {
			t.Fatal(err)
		}
		code, _ := refusal["code"].(string)
		return status, code
	}
	tagged := world.api.NewAuthKey(&FakeApiAuthKeyArgs{NetworkId: networkId, Tagged: true})
	if status, code := enroll(tagged); status != http.StatusForbidden || code != fakeApiCodeNoGenesis {
		t.Errorf("tagged before base 1 on api's log: %d %s", status, code)
	}
	world.api.SetLocalStore(networkId, true)
	if status, code := enroll(tagged); status != http.StatusOK {
		t.Errorf("tagged on a local store's network: %d %s", status, code)
	}
	ephemeral := world.api.NewAuthKey(&FakeApiAuthKeyArgs{NetworkId: networkId, Ephemeral: true})
	if status, code := enroll(ephemeral); status != http.StatusOK {
		t.Errorf("ephemeral on a local store's network: %d %s", status, code)
	}
}

// remove-client's signed path is a local store's network's alone: where the log is api's, the statement that removes
// R is refused and R stays a client, api's own log applying its revocations; on a local store's network the same bytes
// turn R's identity revoked and remove R's client and its child at once, and bytes that are no Signed are refused.
func TestFakeApiLocalStoreSignedRemovalIsCommunitys(t *testing.T) {
	ctx := context.Background()
	cluster, err := NewFakeBlobs(NewFakeClock(DefaultClockStart()), nil, nil, nil).FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	signer := NewConfigLogReplayWorld(ctx, cluster)
	// the api on the signer's clock, which its statements are signed by
	world := &fakeApiTestWorld{t: t, ctx: ctx, clock: signer.Clock(), faults: NewFaultQueue()}
	world.api = NewFakeApi(ctx, signer.Clock(), world.faults, nil, cluster, nil)
	networkId := signer.NetworkId()
	_, ownerToken := world.api.AddSidecarClient(networkId, signer.OwnerSidecarId(), signer.OwnerIdentityPublicKey())
	r := sidecar.NewId()
	rClientId, rToken := world.api.AddSidecarClient(networkId, r, TestSigningKey("local store r").PublicKey())
	childId := sidecar.NewId()
	childToken := world.api.ChildClientToken(networkId, childId, sidecar.Id{}, rClientId)
	removal := signer.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: signer.Header(), SidecarId: r.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	post := func(signed []byte) map[string]any {
		t.Helper()
		status, answer, err := world.call(http.MethodPost, "/network/remove-client", ownerToken, map[string]any{"signed": signed}, nil)
		if err != nil || status != http.StatusOK {
			t.Fatalf("remove-client: %d %v %v", status, answer, err)
		}
		return answer
	}

	if answer := post(removal); answer["error"] == nil || world.api.ClientRemoved(rClientId) {
		t.Fatalf("a signed removal on api's log: %v", answer)
	}
	world.api.SetLocalStore(networkId, true)
	if answer := post([]byte("no statement")); answer["error"] == nil {
		t.Errorf("bytes that are no Signed: %v", answer)
	}
	if answer := post(removal); answer["error"] != nil {
		t.Fatalf("the removal on a local store's network: %v", answer)
	}
	if !world.api.ClientRemoved(rClientId) || !world.api.ClientRemoved(childId) {
		t.Error("R's client or its child stands")
	}
	if status, _, _ := world.api.SidecarIdentity(r); status != "revoked" {
		t.Errorf("R's identity is %q", status)
	}
	for name, token := range map[string]string{"R's": rToken, "its child's": childToken} {
		if status, _, err := world.call(http.MethodGet, "/network/config/projection?after=0", token, nil, nil); err != nil || status != http.StatusUnauthorized {
			t.Errorf("%s token: %d %v", name, status, err)
		}
	}
}
