//go:build !ios_extension && !sidecar_http

// The seal keeper's store and host over a Sidecar with a config log and an evs client.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The keeper's store over a Sidecar that follows config and reads through client.
func newTestDeviceSealClientStore(clock Clock, config *ConfigClient, sidecarId Id, client *EvsClient) *deviceSealSidecarStore {
	store := newTestDeviceSealRepoStore(clock, config, sidecarId)
	store.sidecar.leg = &sidecarConnectLeg{sidecar: store.sidecar, components: []SidecarComponent{&EvsComponent{client: client}}}
	client.args.Config = func() GkmAuthView {
		state, err := (&deviceSealSidecarHost{sidecar: store.sidecar}).state()
		if err != nil {
			return nil
		}
		return state
	}
	return store
}

// The devices a new value is sealed for come from the verified state: the member's own that stand, and none of a device
// revoked since or of another member.
func TestDeviceSealHostNamesTheMembersDevices(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("a member of three devices")
	phone, lost := net.device("the member's phone", member), net.device("the member's lost phone", member)
	net.admitDevice(laptop, phone, 0)
	net.admitDevice(laptop, lost, 0)
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	net.consentedMember("a colleague")
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)
	store := newTestDeviceSealRepoStore(newTestEnvelopeClock(), config, laptop.sidecarId)

	want := []Id{laptop.sidecarId, phone.sidecarId}
	slices.SortFunc(want, Id.Cmp)
	devices, err := (&deviceSealSidecarHost{sidecar: store.sidecar}).devices(member)
	slices.SortFunc(devices, Id.Cmp)
	if err != nil || !slices.Equal(devices, want) {
		t.Errorf("a new value is sealed for %v, want %v: %v", devices, want, err)
	}
}

// A device that was refused some entries before its removal holds the removal beside its log, whose state still counts it
// in. It holds the member's connections and logins no more all the same, and the member's other device goes on.
func TestDeviceSealHostHoldsNothingPastItsRemovalBesideTheLog(t *testing.T) {
	net := newTestConfigNet(t)
	member, laptop := net.consentedMember("a member of two devices")
	phone := net.device("the member's phone", member)
	net.admitDevice(laptop, phone, 0)
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)
	store := newTestDeviceSealRepoStore(newTestEnvelopeClock(), config, laptop.sidecarId)
	host := &deviceSealSidecarHost{sidecar: store.sidecar}
	require := func(when string, device Id, want bool) {
		t.Helper()
		if holds, err := host.consented(device, member); err != nil || holds != want {
			t.Errorf("%s the device holds the member's connections %t, want %t: %v", when, holds, want, err)
		}
	}
	requireOwn := func(when string, want bool) {
		t.Helper()
		require(when, laptop.sidecarId, want)
		if capable, err := store.sidecar.connectApprovalCapable(); err != nil || capable != want {
			t.Errorf("%s the device may use the member's logins %t, want %t: %v", when, capable, want, err)
		}
	}
	requireOwn("before its removal", true)
	config.removed.Store(&laptop.sidecarId)
	if config.State().SidecarRow(laptop.sidecarId).GetRevokedAt() != 0 {
		t.Fatal("the log's state holds the removal")
	}
	requireOwn("after its removal", false)
	require("after the other's removal", phone.sidecarId, true)
}

// Another device of the member deleted a connection's repo, which this one has not heard: evs refuses its read, and the
// store follows the log to learn why. The repo then holds no file and lists none, so the passes over the member's other
// connections go on, while a refusal that the log does not explain stays an error.
func TestDeviceSealStoreReadsARepoDeletedElsewhere(t *testing.T) {
	for name, read := range map[string]func(store *deviceSealSidecarStore, repoId Id) (int, error){
		"a file": func(store *deviceSealSidecarStore, repoId Id) (int, error) {
			file, err := store.readFile(t.Context(), repoId, "connection.json", 1<<10)
			if file != nil {
				return 1, err
			}
			return 0, err
		},
		"a directory": func(store *deviceSealSidecarStore, repoId Id) (int, error) {
			names, err := store.listFiles(t.Context(), repoId, "asks")
			return len(names), err
		},
	} {
		world := newTestConfigClientWorld(t)
		net := world.net
		create := func(label string) Id {
			repoId := testConfigId(label)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
				Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
			return repoId
		}
		deletedRepoId, standingRepoId := create("connection deleted elsewhere"), create("connection that stands")
		world.publish()
		config := world.client(nil)
		world.caughtUp(config)
		test := newEvsTestClient(t, evsRefusingHandler(t, http.StatusForbidden, &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}, nil), newEvsTestStore(t))
		test.client.args.Gkm = newEvsTestWriteGkm()
		store := newTestDeviceSealClientStore(test.clock, config, net.owner.sidecarId, test.client)

		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_DELETE, &protocol.RepoDelete{
			Header: net.header(), RepoId: deletedRepoId.Bytes(), DeletionId: NewId().Bytes(), Now: true})
		world.publish()
		if count, err := read(store, deletedRepoId); err != nil || count != 0 {
			t.Errorf("%s of the repo deleted elsewhere answered %d and %v", name, count, err)
		}
		if _, err := read(store, standingRepoId); !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE) {
			t.Errorf("%s of a repo that stands answered %v", name, err)
		}
	}
}

// A gkm without the group of a repo that evs never placed, until its group is made.
type testUnplacedRepoGkm struct {
	evsTestGkm
	err error
}

func (self *testUnplacedRepoGkm) CurrentRepoKey(ctx context.Context, repoId Id) (*EvsRepoKey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.created) == 0 {
		return nil, self.err
	}
	return evsTestRepoKey(repoId, 1), nil
}

func (self *testUnplacedRepoGkm) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	return self.CurrentRepoKey(ctx, repoId)
}

// The read itself finishes a repo that this device filed as evs went away: the keeper reads a connection's record every
// pass, and nothing else looks at a repo that stands in the log alone. The read that finished it then reads again.
func TestDeviceSealStoreFinishesTheRepoItReads(t *testing.T) {
	net := newTestConfigNet(t)
	repoId := testConfigId("filed as evs went away")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_SECRET})
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)
	made := []string{}
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPut || strings.HasSuffix(request.URL.Path, "/activate") {
			made = append(made, request.Method)
			return
		}
		body, _ := proto.Marshal(&protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT})
		writer.WriteHeader(http.StatusForbidden)
		writer.Write(body)
	}), newEvsTestStore(t))
	gkm := &testUnplacedRepoGkm{err: fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, &GkmError{Status: http.StatusNotFound})}
	test.client.args.Gkm = gkm
	store := newTestDeviceSealClientStore(test.clock, config, net.owner.sidecarId, test.client)

	if file, err := store.readFile(t.Context(), repoId, "connection.json", 1<<10); file != nil || !errors.Is(err, ErrGkmKeyMissing) || len(made) != 0 {
		t.Fatalf("the read that finds the repo half made answered %v and %v over %v", file, err, made)
	}
	test.clock.advance(DefaultDeviceSealSettings().RepoFinishWait)
	file, err := store.readFile(t.Context(), repoId, "connection.json", 1<<10)
	if !slices.Equal(made, []string{http.MethodPut, http.MethodPost}) || len(gkm.created) != 1 || gkm.created[0].RepoId != repoId {
		t.Fatalf("the read made %v and the groups %+v", made, gkm.created)
	}
	if file != nil || !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT) {
		t.Errorf("the read of the finished repo answered %v and %v", file, err)
	}
}

// Each act that files a secret repo answers with the id of one that evs did not place, since its RepoCreate stands in
// the log: the next try goes on with that repo, at once, and files no second one.
func TestSecretRepoMakersAnswerTheHalfMadeRepo(t *testing.T) {
	net := newTestConfigNet(t)
	config := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId}, cancel: func() {}}
	config.configLog.Store(net.log)
	away := true
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if away {
			writer.WriteHeader(http.StatusForbidden)
		}
	}), newEvsTestStore(t))
	var filedId Id
	filedCount := 0
	test.client.args.FileStatement = func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		filedId, _ = IdFromBytes(body.(*protocol.RepoCreate).GetRepoId())
		filedCount += 1
		body.(*protocol.RepoCreate).Header = net.header()
		net.mustPost(net.owner, kind, body)
		config.configLog.Store(net.log)
		return nil
	}
	store := newTestDeviceSealClientStore(test.clock, config, net.owner.sidecarId, test.client)
	unplaced := fmt.Errorf("%w: gkm has no placement of the repo yet: %w", ErrGkmKeyMissing, &GkmError{Status: http.StatusNotFound})
	makers := []struct {
		what string
		make func(memberId Id) (Id, error)
	}{
		{what: "a connection's", make: func(memberId Id) (Id, error) {
			return (&connectionSidecarRepos{deviceSealSidecarStore: *store}).createRepo(t.Context(), memberId, true)
		}},
		{what: "a calendar link's", make: func(memberId Id) (Id, error) {
			return (&calendarLinkSidecarRepos{deviceSealSidecarStore: *store}).createRepo(t.Context(), memberId, true)
		}},
		{what: "the redaction key's", make: func(memberId Id) (Id, error) {
			return store.sidecar.createRedactionKeyRepo(t.Context(), memberId)
		}},
	}
	for i, maker := range makers {
		away = true
		repoId, err := maker.make(net.ownerMemberId)
		if err == nil || repoId == (Id{}) || repoId != filedId || filedCount != i+1 {
			t.Errorf("%s repo that evs did not place answered %s and %v, after %d statements of which the last was %s", maker.what, repoId, err, filedCount, filedId)
			continue
		}
		away = false
		if finished, err := store.finishRepo(t.Context(), test.client, repoId, unplaced); !finished || err != nil {
			t.Errorf("%s repo was finished %t with %v", maker.what, finished, err)
		}
	}
}
