//go:build !ios_extension && !sidecar_http

package sidecar

// A secret repo left between its filing and its placement (oauth_seal_unfinished.go).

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
	// what happens as evs takes a request
	during := func() {}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routes = append(routes, request.Method+" "+request.URL.Path)
		during()
		if away {
			writer.WriteHeader(http.StatusForbidden)
		}
	}), newEvsTestStore(t))
	creator := newTestDeviceSealRepoStore(test.clock, config, net.owner.sidecarId)
	other := newTestDeviceSealRepoStore(test.clock, config, testConfigId("another device of the member"))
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
	var filedId Id
	test.client.args.FileStatement = func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		filedId, _ = IdFromBytes(body.(*protocol.RepoCreate).GetRepoId())
		body.(*protocol.RepoCreate).Header = net.header()
		net.mustPost(net.owner, kind, body)
		config.configLog.Store(net.log)
		return nil
	}
	away = true
	// however long evs takes with it, a read meanwhile leaves the creation alone
	readCount := 0
	during = func() {
		for range 2 {
			if finished, err := creator.finishRepo(t.Context(), test.client, filedId, unplaced); finished || err != nil {
				t.Errorf("a read finished %s, which this process was making: %t, %v", filedId, finished, err)
			}
			readCount += 1
			test.clock.advance(2 * wait)
		}
	}
	memberId := net.ownerMemberId
	stoppedId, err := creator.sidecar.createSecretRepo(t.Context(), test.client, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: true})
	if err == nil || stoppedId == (Id{}) {
		t.Fatalf("the refused creation answered %s, %v", stoppedId, err)
	}
	if stoppedId != filedId || readCount == 0 {
		t.Errorf("%s was filed and %s answered, read %d times meanwhile", filedId, stoppedId, readCount)
	}
	away = false
	if finished, err := creator.finishRepo(t.Context(), test.client, stoppedId, unplaced); !finished || err != nil {
		t.Fatalf("the creation that stopped was finished %t with %v", finished, err)
	}
	if created := test.gkm.created; len(created) != 2 || created[1].RepoId != stoppedId {
		t.Errorf("gkm made %+v", created)
	}
}

// The repos of one device of config's network, on the state config follows.
func newTestDeviceSealRepoStore(clock Clock, config *ConfigClient, sidecarId Id) *deviceSealSidecarStore {
	core := &Sidecar{clock: clock, identity: &SidecarIdentity{NetworkId: config.args.NetworkId, SidecarId: sidecarId}}
	core.configFollower.Store(&SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: config, cancel: func() {}})
	return &deviceSealSidecarStore{sidecar: core}
}

// A phone filed a secret repo while evs was away, and was removed from the network before it placed it. Nobody makes the
// repo any more, so the member's laptop passes over it and lists what else there is. While the phone stands it may yet
// finish the repo, and no other failure of a read says that a repo holds nothing.
func TestDeviceSealRepoOfARemovedDevice(t *testing.T) {
	net := newTestConfigNet(t)
	memberId, phone := net.consentedMember("a member of two devices")
	laptop := net.device("the member's laptop", memberId)
	net.admitDevice(phone, laptop, 0)
	repoId := testConfigId("filed by the phone as evs went away")
	net.mustPost(phone, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)
	requestCount := 0
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { requestCount += 1 }), newEvsTestStore(t))
	store := newTestDeviceSealRepoStore(test.clock, config, laptop.sidecarId)
	unplaced := fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, &GkmError{Status: http.StatusNotFound})

	if finished, err := store.finishRepo(t.Context(), test.client, repoId, unplaced); finished || err != nil {
		t.Fatalf("beside a phone that may finish it, the repo answered %t, %v", finished, err)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(phone, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	config.configLog.Store(net.log)
	if finished, err := store.finishRepo(t.Context(), test.client, repoId, unplaced); finished || !connectionRepoHoldsNone(err) || !errors.Is(err, ErrGkmKeyMissing) {
		t.Errorf("once the phone was removed, the repo answered %t, %v", finished, err)
	}
	for _, readErr := range []error{
		nil,
		ErrGkmKeyMissing,
		&EvsError{Status: http.StatusServiceUnavailable},
		// what evs says of a repo that arrives in a move, too
		&EvsError{Status: http.StatusConflict, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING},
	} {
		if finished, err := store.finishRepo(t.Context(), test.client, repoId, readErr); finished || err != nil {
			t.Errorf("a read that ended with %v answered %t, %v", readErr, finished, err)
		}
	}
	if requestCount != 0 {
		t.Errorf("the laptop asked evs %d times for a repo of the phone's", requestCount)
	}
}

// An id that evs holds for another creator is never this device's to place: the reads after the refusal ask no more, and each
// says so, for the block set takes another id by that answer and may fail to keep it. The repo holds none of the member's
// records then, however the read found it half made: gkm has no placement of an id that evs never placed for this network,
// and one that read as settling held up every list of the member's connections for good.
func TestDeviceSealRepoGivenUpIsAskedForOnce(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := testConfigId("an id another creator placed")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)
	putCount := 0
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		putCount += 1
		body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED})
		writer.WriteHeader(http.StatusConflict)
		writer.Write(body)
	}), newEvsTestStore(t))
	store := newTestDeviceSealRepoStore(test.clock, config, net.owner.sidecarId)
	unplaced := fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, &GkmError{Status: http.StatusNotFound})
	for readCount := range 4 {
		finished, err := store.finishRepo(t.Context(), test.client, repoId, unplaced)
		// the first read finds it, the second asks for it
		if refused := 0 < readCount; finished || refused != IsEvsRepoPlaced(err) || refused != connectionRepoHoldsNone(err) {
			t.Errorf("read %d answered %t, %v", readCount+1, finished, err)
		}
		test.clock.advance(2 * DefaultDeviceSealSettings().RepoFinishWait)
	}
	if putCount != 1 {
		t.Errorf("evs was asked %d times for an id that another creator holds", putCount)
	}

	// refused as this device makes it, under an id drawn before
	drawnId, memberId := testConfigId("a drawn id another creator placed"), net.ownerMemberId
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: drawnId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
	config.configLog.Store(net.log)
	if err := store.sidecar.createSecretRepoAt(t.Context(), test.client, drawnId, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: true}); !IsEvsRepoPlaced(err) {
		t.Fatalf("a creation under an id that another creator holds answered %v", err)
	}
	for _, readErr := range []error{errGkmGroupUnformed, unplaced} {
		if finished, err := store.finishRepo(t.Context(), test.client, drawnId, readErr); finished || !IsEvsRepoPlaced(err) || !connectionRepoHoldsNone(err) {
			t.Errorf("a read that ended with %v after the refusal answered %t, %v", readErr, finished, err)
		}
	}
	if putCount != 2 {
		t.Errorf("evs was asked %d times for two ids that another creator holds", putCount)
	}
}

// A secret repo's id that another creator placed first (QD-927) is given up for another, as any repo's is, and the last
// refusal is the caller's with no id: none of them is this member's to finish. Each id given up is withdrawn in the log,
// where the member's other devices read it, and evs is asked to delete none: what it has there is the other creator's.
func TestDeviceSealRepoPicksAnotherIdWhenPlaced(t *testing.T) {
	for _, row := range []struct {
		placedCount int
		filedCount  int
		made        bool
	}{
		{placedCount: 1, filedCount: 2, made: true},
		{placedCount: 100, filedCount: 1 + DefaultEvsSettings().RepoPlacedRetryCount},
	} {
		putCount := 0
		test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method == http.MethodDelete {
				t.Errorf("evs was asked to delete %s", request.URL.Path)
			}
			if request.Method != http.MethodPut {
				return
			}
			putCount += 1
			if putCount <= row.placedCount {
				body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_PLACED})
				writer.WriteHeader(http.StatusConflict)
				writer.Write(body)
			}
		}), newEvsTestStore(t))
		core, memberId := &Sidecar{clock: test.clock}, NewId()
		repoId, err := core.createSecretRepo(t.Context(), test.client, EvsCreateRepoArgs{OwnerMemberId: &memberId, Confirmed: true})
		filed, withdrawn := []Id{}, []Id{}
		for _, body := range test.poster.bodies {
			if deletion, ok := body.(*protocol.RepoDelete); ok {
				withdrawnId, _ := IdFromBytes(deletion.GetRepoId())
				withdrawn = append(withdrawn, withdrawnId)
				if !deletion.GetNow() || len(deletion.GetDeletionId()) != len(Id{}) {
					t.Errorf("an id given up was withdrawn as %v", deletion)
				}
				continue
			}
			filedId, _ := IdFromBytes(body.(*protocol.RepoCreate).GetRepoId())
			filed = append(filed, filedId)
		}
		givenUp := filed
		if row.made {
			givenUp = filed[:len(filed)-1]
		}
		if !slices.Equal(withdrawn, givenUp) {
			t.Errorf("of %v, %v were withdrawn", filed, withdrawn)
		}
		if len(filed) != row.filedCount || slices.Contains(filed[1:], filed[0]) {
			t.Fatalf("with %d ids placed by another, %v were filed", row.placedCount, filed)
		}
		if row.made {
			if last := filed[len(filed)-1]; err != nil || repoId != last || len(test.gkm.created) != 1 || test.gkm.created[0].RepoId != last {
				t.Errorf("the repo made is %s of %v, with groups %+v: %v", repoId, filed, test.gkm.created, err)
			}
		} else if !IsEvsRepoPlaced(err) || repoId != (Id{}) || len(test.gkm.created) != 0 {
			t.Errorf("with every id placed by another, the creation answered %s, %v", repoId, err)
		}
	}
}
