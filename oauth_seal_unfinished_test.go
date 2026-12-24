//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A secret repo that a device filed before evs went away stands in the log with no placement, and every device's reads of
// it fail. The device that filed it finishes it once it stood so for RepoFinishWait: placed, its group made and
// activated, with no second RepoCreate. No other device does, and no other failure of a read starts it.
func TestDeviceSealRepoFinishedByItsCreator(t *testing.T) {
	net := newTestConfigNet(t)
	create := func(label string, kind protocol.RepoKind) Id {
		repoId := testConfigId(label)
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: kind})
		return repoId
	}
	secretId := create("filed as evs went away", protocol.RepoKind_REPO_KIND_SECRET)
	generalId := create("a general repo", protocol.RepoKind_REPO_KIND_GENERAL)
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)

	routes, away := []string{}, true
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.Path)
		if away {
			writer.WriteHeader(http.StatusForbidden)
		}
	}), newEvsTestStore(t))
	storeOn := func(sidecarId Id) *deviceSealSidecarStore {
		core := &Sidecar{clock: test.clock, identity: &SidecarIdentity{NetworkId: net.networkId, SidecarId: sidecarId}}
		core.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: config, cancel: func() {}})
		return &deviceSealSidecarStore{sidecar: core}
	}
	creator, other := storeOn(net.owner.sidecarId), storeOn(testConfigId("another device of the member"))
	unplaced := fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, &GkmError{Status: http.StatusNotFound})
	wait := DefaultDeviceSealSettings().RepoFinishWait

	for range 2 {
		for _, left := range []struct {
			what   string
			store  *deviceSealSidecarStore
			repoId Id
			err    error
		}{
			{what: "another device's", store: other, repoId: secretId, err: unplaced},
			{what: "a repo of another kind", store: creator, repoId: generalId, err: unplaced},
			{what: "a repo that no log holds", store: creator, repoId: testConfigId("no repo of the log"), err: unplaced},
			{what: "a read evs did not answer", store: creator, repoId: secretId, err: &EvsError{Status: http.StatusServiceUnavailable}},
			{what: "a delivery that is still to come", store: creator, repoId: secretId, err: ErrGkmKeyMissing},
			{what: "a read that answered", store: creator, repoId: secretId},
		} {
			if finished, err := left.store.finishRepo(t.Context(), test.client, left.repoId, left.err); finished || err != nil || len(routes) != 0 {
				t.Fatalf("%s was finished %t with %v over %v", left.what, finished, err, routes)
			}
		}
		test.clock.advance(2 * wait)
	}

	// found half made now, and finished no sooner than a creation under way could end
	if finished, err := creator.finishRepo(t.Context(), test.client, secretId, unplaced); finished || err != nil || len(routes) != 0 {
		t.Fatalf("the first read finished it %t with %v over %v", finished, err, routes)
	}
	test.clock.advance(wait - time.Second)
	if finished, err := creator.finishRepo(t.Context(), test.client, secretId, unplaced); finished || err != nil || len(routes) != 0 {
		t.Fatalf("a read before the wait was over finished it %t with %v over %v", finished, err, routes)
	}
	// evs still refuses: the read says what it failed on, and the next one tries again
	test.clock.advance(time.Second)
	if finished, err := creator.finishRepo(t.Context(), test.client, secretId, unplaced); finished || !errors.Is(err, ErrGkmKeyMissing) || len(routes) == 0 {
		t.Fatalf("a refused placement finished it %t with %v over %v", finished, err, routes)
	}
	routes, away = nil, false
	if finished, err := creator.finishRepo(t.Context(), test.client, secretId, unplaced); !finished || err != nil {
		t.Fatalf("the repo was finished %t with %v over %v", finished, err, routes)
	}
	if want := []string{"PUT", "POST"}; len(routes) != 2 || !slices.EqualFunc(routes, want, strings.HasPrefix) || !strings.HasSuffix(routes[1], "/activate") {
		t.Errorf("evs was asked %v", routes)
	}
	if created := test.gkm.created; len(created) != 1 || created[0].RepoId != secretId || created[0].OwnerMemberId == nil || *created[0].OwnerMemberId != net.ownerMemberId {
		t.Errorf("gkm made %+v", created)
	}
	if len(test.poster.filed) != 0 {
		t.Errorf("%d statements were filed for a repo the log holds", len(test.poster.filed))
	}

	// a creation of this process that evs refused after its RepoCreate was filed: no wait, for nothing is under way
	test.client.args.FileStatement = func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		body.(*protocol.RepoCreate).Header = net.header()
		net.mustPost(net.owner, kind, body)
		config.configLog.Store(net.log)
		return nil
	}
	away = true
	memberId := net.ownerMemberId
	stoppedId, err := creator.sidecar.createSecretRepo(t.Context(), test.client, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: true})
	if err == nil || stoppedId == (Id{}) {
		t.Fatalf("the refused creation answered %s, %v", stoppedId, err)
	}
	away = false
	if finished, err := creator.finishRepo(t.Context(), test.client, stoppedId, unplaced); !finished || err != nil {
		t.Fatalf("the creation that stopped was finished %t with %v", finished, err)
	}
	if created := test.gkm.created; len(created) != 2 || created[1].RepoId != stoppedId {
		t.Errorf("gkm made %+v", created)
	}
}
