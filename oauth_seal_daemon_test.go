//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon's evs client files nothing by itself, so a connection, a plan's login, a calendar link, a saved value and a
// custom domain's account each make and delete their secret repo by the yes of the person who asked. A creation that
// nobody confirmed still files nothing there.
func TestSecretRepoIsMadeByThePersonsYesOnADaemon(t *testing.T) {
	ctx := t.Context()
	net := newTestConfigNet(t)
	laptopId := testConfigId("a laptop's daemon")
	running := newTestBridgeFileSidecar(t, net.networkId, laptopId)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	running.clock = clock
	api := &testBridgeFileApi{net: net}
	sidecarApi, err := newSidecarApi(running.settings, api, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecarApi.SetByJwt("a-synthetic-client-token-for-the-laptop")
	sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) {
		return "a-synthetic-proof", nil
	})
	running.sidecarApi = sidecarApi
	t.Cleanup(running.InstallAuthority(&testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: net}))
	testEnclaveDaemonFollow(t, running, net)
	admit := net.admission(net.device("a laptop's daemon", net.ownerMemberId), nil, false, 0, 0)
	admit.IdentityPublicKey = slices.Clone(running.currentIdentity().IdentityPublicKey)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	clock.current = time.UnixMilli(net.timeMs)

	routes := []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method)
	}), newEvsTestStore(t))
	test.client.args.FileStatement = nil
	memberId := net.ownerMemberId
	if _, err := running.createSecretRepo(ctx, test.client, EvsCreateRepoArgs{OwnerMemberId: &memberId}); !errors.Is(err, ErrEvsNoStatementPoster) || len(api.posts) != 0 || len(routes) != 0 {
		t.Fatalf("a creation nobody confirmed: %v, %d posts, routes %q", err, len(api.posts), routes)
	}
	repoId, err := running.createSecretRepo(ctx, test.client, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: true})
	if err != nil || len(api.posts) != 1 {
		t.Fatalf("the creation its person confirmed: %v, %d posts", err, len(api.posts))
	}
	row := func() *protocol.AclRepo {
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		return acl.Repo(repoId)
	}
	if repo := row(); repo.GetKind() != protocol.RepoKind_REPO_KIND_SECRET || !slices.Equal(repo.GetOwnerMemberId(), memberId.Bytes()) || deviceSealRepoDeleted(repo) {
		t.Fatalf("the log holds %v", repo)
	}
	clock.current = time.UnixMilli(net.timeMs)
	if err := running.deleteSecretRepo(ctx, test.client, repoId); err != nil || len(api.posts) != 2 || !deviceSealRepoDeleted(row()) {
		t.Fatalf("its deletion: %v, %d posts, the log holds %v", err, len(api.posts), row())
	}
	if want := []string{http.MethodPut, http.MethodPost, http.MethodDelete}; !slices.Equal(routes, want) {
		t.Errorf("evs was asked %q, want %q", routes, want)
	}
}
