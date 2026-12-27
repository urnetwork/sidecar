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

// The api of a daemon whose config client follows for itself: what it took is served to that client's next read.
type testSecretRepoApi struct {
	*testBridgeFileApi
	world *testConfigClientWorld
}

// Serves the client what the post added before the daemon hears of it.
func (self *testSecretRepoApi) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := self.testBridgeFileApi.RoundTrip(request)
	self.world.publish()
	return response, err
}

// A daemon's evs client files nothing by itself, so a connection, a plan's login, a calendar link, a saved value and a
// custom domain's account each make and delete their secret repo by the yes of the person who asked. A creation that
// nobody confirmed still files nothing there.
func TestSecretRepoIsMadeByThePersonsYesOnADaemon(t *testing.T) {
	ctx := t.Context()
	world := newTestConfigClientWorld(t)
	net := world.net
	laptopId := testConfigId("a laptop's daemon")
	running := newTestBridgeFileSidecar(t, net.networkId, laptopId)
	clock := newIdentityTestClock()
	clock.current = time.UnixMilli(net.timeMs)
	running.clock = clock
	api := &testBridgeFileApi{net: net}
	sidecarApi, err := newSidecarApi(running.settings, &testSecretRepoApi{testBridgeFileApi: api, world: world}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	sidecarApi.SetByJwt("a-synthetic-client-token-for-the-laptop")
	sidecarApi.setDpopSigner(func(method string, url string, ath string) (string, error) {
		return "a-synthetic-proof", nil
	})
	running.sidecarApi = sidecarApi
	t.Cleanup(running.InstallAuthority(&testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: net}))
	running.configFollower.Store(&SidecarConfigFollower{client: world.client(nil), state: NewMonitorValue(SidecarConfigFollowerStanding)})
	admit := net.admission(net.device("a laptop's daemon", net.ownerMemberId), nil, false, 0, 0)
	admit.IdentityPublicKey = slices.Clone(running.currentIdentity().IdentityPublicKey)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit)
	world.publish()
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

// A connection made on another of the person's devices ends on this one too: it joins the admins of the connection's secret
// repo first, and the log takes the deletion of it then.
func TestSecretRepoOfAnotherDeviceIsDeletedHere(t *testing.T) {
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {}), newEvsTestStore(t))
	admins := []*protocol.AclRepoAdminRow{{SidecarId: evsTestId("phone").Bytes()}}
	view := &evsTestRepoView{row: &protocol.AclRepo{Admins: admins}}
	test.client.args.Config = func() GkmAuthView { return view }
	if err := (&Sidecar{}).deleteSecretRepo(t.Context(), test.client, evsTestId("repo")); err != nil {
		t.Fatal(err)
	}
	if want := []bridge.SignedType{bridge.SignedType_SIGNED_REPO_ADMIN, bridge.SignedType_SIGNED_REPO_DELETE}; !slices.Equal(test.poster.filed, want) {
		t.Fatalf("the device filed %v, want %v", test.poster.filed, want)
	}
}
