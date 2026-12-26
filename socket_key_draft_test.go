//go:build !ios_extension && !sidecar_http

package sidecar

// The socket key of a first config draft pushed again.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The first CLI device's draft keeps the first head's socket key with its push, across its store's JSON: a retry's
// head, which drew another key, gets the kept one back, a Team's from its starter files; and a draft kept before the
// bootstrap drew one gives the retry none, as the head its push sealed held none.
func TestFirstConfigDraftRestoresItsSocketKey(t *testing.T) {
	net := newTestConfigNet(t)
	wire := func() []byte {
		encoded, err := MarshalSocketKeyFile(NewSocketKeyFile())
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}
	kept := wire()
	retry, err := testConfigHead(t, net).WithFile(ConfigHeadSocketKeyPath, wire())
	if err != nil {
		t.Fatal(err)
	}
	policyFiles := map[string][]byte{}
	for _, path := range aclSaveHeadPaths {
		policyFiles[path] = nil
	}
	policyFiles[ConfigHeadPolicyPath], policyFiles[ConfigHeadSocketKeyPath] = []byte("{}"), kept
	for _, c := range []struct {
		name  string
		draft *sidecarFirstConfigDraft
		want  []byte
	}{
		{name: "a person's draft", draft: &sidecarFirstConfigDraft{SocketKey: kept, SignedPush: []byte{1}}, want: kept},
		{name: "a Team's draft", draft: &sidecarFirstConfigDraft{Team: true, PolicyFiles: policyFiles, SocketKey: kept, SignedPush: []byte{1}}, want: kept},
		{name: "a draft kept before the first key", draft: &sidecarFirstConfigDraft{SignedPush: []byte{1}}},
	} {
		record, err := json.Marshal(c.draft)
		if err != nil {
			t.Fatal(err)
		}
		draft := &sidecarFirstConfigDraft{}
		if err := json.Unmarshal(record, draft); err != nil {
			t.Fatal(err)
		}
		head, err := draft.restoreHead(retry)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !bytes.Equal(head.File(ConfigHeadSocketKeyPath), c.want) {
			t.Errorf("%s: the retry's head holds another socket key than the kept push sealed", c.name)
		}
	}
}

// A key client that drafts a config group's first generation and does nothing else.
type testFirstDraftGkm struct {
	GkmClient
}

func (self testFirstDraftGkm) DraftGroup(ctx context.Context, args *GkmCreateGroupArgs) (*EvsRepoKey, error) {
	digest := sha256.Sum256([]byte("the config group's holders"))
	key, _, err := NewGkmFirstGeneration(args.RepoId, NewId(), &GkmGenerationArgs{
		Cause: GkmCauseRequest, Auth: &bridge.AuthPin{Version: 1, Chain: digest[:]}, Time: time.UnixMilli(1), HoldersSha256: digest[:],
	})
	return key, err
}

// A config log that holds nothing and loses each base posted to it.
type testFirstLosingLog struct {
	ConfigLogClient
	bases []*ConfigBasePublish
}

func (self *testFirstLosingLog) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return &ConfigProjection{}, nil
}

func (self *testFirstLosingLog) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	self.bases = append(self.bases, base)
	return nil, errors.New("the base never reached the log")
}

// A first owner whose base 1 is lost keeps the socket key its head drew beside the push that sealed it, for the retry's
// head to hold too.
func TestFirstConfigDraftKeepsTheSocketKeyItsHeadDrew(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	device := newTestStorageSidecar(t, instance, enrollment.sidecarId)
	device.networkId = &enrollment.networkId
	record, err := loadSidecarIdentity(enrollment.secrets)
	if err != nil {
		t.Fatal(err)
	}
	device.setIdentity(enrollment.secrets, record.identity)
	if !device.applyTransition(sidecarTransition{to: SidecarStateUnenrolled}) {
		t.Fatal("no move to unenrolled")
	}
	log := &testFirstLosingLog{}
	refused := evsTestRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		t.Errorf("evs was asked %s %s", request.Method, request.URL.Path)
		return nil, errors.New("no evs here")
	})
	previous := storageIslandStoreHandle
	storageIslandStoreHandle = func(sidecar *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
		if sidecar != device {
			return unreachableStoreHandle(ref, nil)
		}
		return &StorageStoreHandle{ref: ref.clone(), evs: StorageEndpoint{Url: "https://evs.example", Transport: refused, PeerAuthenticated: true},
			log: StorageEndpoint{PeerAuthenticated: true}, logClient: log}
	}
	t.Cleanup(func() { storageIslandStoreHandle = previous })
	device.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	device.sidecarApi = newTestSidecarApi(t, answerWith(http.StatusServiceUnavailable, "{}"))
	device.sidecarApi.SetByJwt(testClientJwt(fmt.Sprintf(`{"user_id":%q}`, NewId())))
	follower := &SidecarConfigFollower{ctx: t.Context(), sidecar: device, settings: DefaultSidecarConfigFollowerSettings(), clock: device.clock,
		log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapFirstOwner: true, Gkm: testFirstDraftGkm{newGkmRefusingClient()}}}
	if err := follower.trustFirstUse(enrollment.networkId); err == nil || len(log.bases) == 0 {
		t.Fatalf("the first use posted %d bases: %v", len(log.bases), err)
	}

	encoded, err := enrollment.secrets.Get(sidecarFirstConfigDraftName)
	if err != nil {
		t.Fatal(err)
	}
	draft := &sidecarFirstConfigDraft{}
	if err := json.Unmarshal(encoded, draft); err != nil {
		t.Fatal(err)
	}
	if len(draft.SignedPush) == 0 {
		t.Fatal("the draft kept no push")
	}
	retry, err := draft.restoreHead(testConfigHead(t, newTestConfigNet(t)))
	if err != nil {
		t.Fatal(err)
	}
	if file, err := ParseSocketKeyFile(retry.File(ConfigHeadSocketKeyPath)); err != nil || len(file.GetCurrentKey()) != 32 {
		t.Errorf("the retry's head holds no socket key: %v", err)
	}
}
