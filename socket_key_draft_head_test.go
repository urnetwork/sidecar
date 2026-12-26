//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The socket key a first owner's head draws, kept through a base that is lost.

import (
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
		log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{BootstrapFirstOwner: true, Gkm: testFirstDraftGkm{GkmClient: newGkmRefusingClient()}}}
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
