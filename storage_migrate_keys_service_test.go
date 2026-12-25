//go:build !ios_extension && !sidecar_http

// The keys carry of storage_migrate_keys_gkm_test.go to the key service itself, which judges each form the mover posts.

package sidecar_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/gkmservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The state of a destination whose one device is the mover, an admin of the repo.
type migrateKeysServiceState struct {
	mover *gkmservice.GkmSidecarFacts
}

// No session is revoked.
func (self *migrateKeysServiceState) CheckRevocation(ctx context.Context, principal *sidecar.Principal) error {
	return nil
}

// The mover, whichever device is asked for.
func (self *migrateKeysServiceState) Sidecar(principal *sidecar.Principal, sidecarId sidecar.Id) (*gkmservice.GkmSidecarFacts, gkmservice.GkmAuthAnswer) {
	facts := *self.mover
	return &facts, gkmservice.GkmAuthAllowed
}

// Every scope is honored.
func (self *migrateKeysServiceState) HonorScope(principal *sidecar.Principal, repoId sidecar.Id, rights sidecar.AclEvsRights, now time.Time) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthAllowed
}

// Every read is allowed.
func (self *migrateKeysServiceState) Reads(principal *sidecar.Principal, repoId sidecar.Id, sidecarId sidecar.Id, now time.Time) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthAllowed
}

// No device waits for a key.
func (self *migrateKeysServiceState) PendingTargets(principal *sidecar.Principal, sidecarId sidecar.Id, now time.Time) ([]*gkmservice.GkmPendingTarget, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

// Allowed, with no other reader.
func (self *migrateKeysServiceState) RepoReaders(principal *sidecar.Principal, repoId sidecar.Id, now time.Time) ([]sidecar.Id, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

// Allowed, with no other writer.
func (self *migrateKeysServiceState) RepoWriters(principal *sidecar.Principal, repoId sidecar.Id, now time.Time) ([]sidecar.Id, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

// Every pin is good.
func (self *migrateKeysServiceState) CheckPin(principal *sidecar.Principal, pin *bridge.AuthPin) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthAllowed
}

// Never by a Delegation.
func (self *migrateKeysServiceState) DelegationReads(principal *sidecar.Principal, repoId sidecar.Id, delegationId []byte, now time.Time) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthDenied
}

// There is no Delegation.
func (self *migrateKeysServiceState) DelegationKey(principal *sidecar.Principal, delegationId []byte) (*gkmservice.GkmDelegationKeyFacts, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthDenied
}

// Nobody held a key late.
func (self *migrateKeysServiceState) LateHolders(principal *sidecar.Principal, repoId sidecar.Id, recipient string, now time.Time) ([]sidecar.Id, gkmservice.GkmAuthAnswer) {
	return nil, gkmservice.GkmAuthAllowed
}

// Not known to have been dropped.
func (self *migrateKeysServiceState) HoldersDropped(principal *sidecar.Principal, repoId sidecar.Id, pin *bridge.AuthPin, since time.Time, now time.Time) gkmservice.GkmAuthAnswer {
	return gkmservice.GkmAuthDenied
}

// The engine's handler as a client's transport.
type migrateKeysServiceTransport struct {
	handler http.Handler
}

// The handler's answer to request.
func (self *migrateKeysServiceTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	self.handler.ServeHTTP(recorder, request)
	return recorder.Result(), nil
}

// The mover's api to a key service under its production settings, whose repo of carry waits in the arrival of its move.
func newMigrateKeysService(t *testing.T, carry *storageMigrateKeysCarry) sidecar.GkmGroupApi {
	t.Helper()
	ctx, clock := t.Context(), carry.source.clock
	host := sidecartest.NewFakeHost(ctx, clock, nil, nil, nil)
	networkId, memberId, moverId := connect.NewId(), sidecar.NewId(), carry.mover.id
	host.Gates.OpenService(sidecar.ServiceGateGkm, networkId)
	engine, err := gkmservice.NewGkmEngine(ctx, host.ServiceHost(), gkmservice.DefaultGkmServiceSettings(), &gkmservice.GkmEngineDeps{
		AuthState: &migrateKeysServiceState{mover: &gkmservice.GkmSidecarFacts{
			IdentityPublicKey: carry.mover.signer.PublicKey(), MemberDevice: true, MemberId: &memberId,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	cluster, err := host.Blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	repoId := carry.source.repoId
	place, err := (&sidecar.EvsRepoPlace{ClusterId: cluster.ClusterId(), CreatorSidecarId: moverId}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	arrival, err := proto.Marshal(&protocol.EvsRepoObject{
		RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Format: 1, NetworkId: sidecar.Id(networkId).Bytes(),
		State:       protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING,
		MigrationId: carry.migrationId.Bytes(), MigrationSourceGenesis: carry.genesis[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	for key, body := range map[string][]byte{sidecar.EvsPlaceKey(repoId): place, gkmservice.GkmEvsRepoKey(repoId): arrival} {
		if _, err := cluster.PutIfNoneMatch(ctx, key, body, nil); err != nil {
			t.Fatal(err)
		}
	}
	api, err := sidecar.NewGkmApi(&sidecar.GkmApiArgs{
		GkmUrl:    "https://gkm.example",
		Transport: &migrateKeysServiceTransport{handler: engine.Handler()},
		ServiceToken: func(ctx context.Context, resource string, scopes []string) (string, error) {
			connectSidecarId := connect.Id(moverId)
			return host.Authenticator.Issue(&sidecar.Principal{
				NetworkId: networkId, ClientId: connect.NewId(), SidecarId: &connectSidecarId,
				Audience: gkmservice.GkmAudience, Scopes: scopes,
				IssuedAt: clock.Now(), ExpiresAt: clock.Now().Add(15 * time.Minute),
			}), nil
		},
		Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	api.SetRepoScopes([]sidecar.GkmRepoScope{{RepoId: repoId, Role: sidecar.GkmScopeRoleAdmin}})
	return api
}

// The source's key turns twice while its history is copied. The key service itself takes each form the mover posts for it,
// so a push sealed under the newest key finds its generation at the destination, and the cut-over's check passes.
func TestStorageMigrateKeysServiceTakesTheFormsOfASourceThatTurnsItsKey(t *testing.T) {
	var api sidecar.GkmGroupApi
	carry := newStorageMigrateKeysCarryTo(t, func(carry *storageMigrateKeysCarry) sidecar.GkmGroupApi {
		api = newMigrateKeysService(t, carry)
		return api
	})
	source, keys := carry.source, carry.keys
	sourceView := &migrateKeysAuthView{GkmAuthView: source.state(), genesis: carry.genesis}
	for _, device := range []*gkmFlowDevice{carry.mover, carry.reformer} {
		device.client.AuthAdvanced(sourceView)
	}
	carry.destinationView()
	if err := keys.Form(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatal(err)
	}
	for i, by := range []*gkmFlowDevice{carry.reformer, carry.mover} {
		if err := by.client.SyncRepo(source.ctx, source.repoId); err != nil {
			t.Fatal(err)
		}
		key, err := by.client.RotateRepo(source.ctx, source.repoId)
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.TestFollow(source.ctx, carry.migrationId, source.repoId); err != nil {
			t.Fatalf("the round after the source's turn to gen/%d: %v", key.Generation(), err)
		}
		forms, err := api.Forms(source.ctx, source.repoId)
		if err != nil || len(forms.GetForms()) != i+2 {
			t.Fatalf("after the source's turn to gen/%d the service holds %d forms, %v", key.Generation(), len(forms.GetForms()), err)
		}
		form := &protocol.GroupForm{}
		if err := proto.Unmarshal(forms.GetForms()[i+1].GetBody(), form); err != nil || form.GetGeneration() != key.Generation() {
			t.Fatalf("the newest form carries gen/%d, not gen/%d: %v", form.GetGeneration(), key.Generation(), err)
		}
	}
	if err := keys.TestPrepareActivation(source.ctx, carry.migrationId, source.repoId); err != nil {
		t.Fatalf("the cut-over's check: %v", err)
	}
}
