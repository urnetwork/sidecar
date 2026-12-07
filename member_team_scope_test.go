//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A committed synthetic enrollment and genuine signed config, with no provider.
func newTestMemberTeamScope(t *testing.T) (*Sidecar, *MemberReplica, *testConfigNet, *MemberTeamScope) {
	t.Helper()
	net := newTestConfigNet(t)
	core, replica, _ := newTestConnectionReplica(t, testConnectionStatusReplicaArgs{running: true}, net, net.ownerMemberId, net.owner)
	follower := replica.follower
	client := follower.client
	client.cancel()
	follower.sidecar, follower.log = core, core.log
	follower.ctx, follower.cancel = context.WithCancel(replica.ctx)
	client.ctx, client.cancel = context.WithCancel(follower.ctx)
	scope, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil || !scope.Current() {
		t.Fatalf("the enrolled member could not capture its verified state: %v", err)
	}
	return core, replica, net, scope
}

// The bound member's role comes from the signed config row.
func TestMemberTeamScopeCapturesSignedRole(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	if role, ok := scope.MemberRole(net.ownerMemberId); !ok || role != bridge.MemberRole_MEMBER_ROLE_OWNER {
		t.Fatalf("the signed owner role was %v, %t", role, ok)
	}
	other := testConfigId("unlisted team member")
	if _, ok := scope.MemberRole(other); ok {
		t.Fatal("an unlisted member acquired a signed role")
	}
	if result, err := core.CaptureMemberTeamScope(t.Context(), other); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("another member's admission was %v, %v", result, err)
	}
}

// Pin advancement retires a read even if the member's role was unchanged.
func TestMemberTeamScopeRefusesAnAdvancedHead(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	memberId, _ := net.consentedMember("new member after the read opened")
	if scope.Current() {
		t.Fatal("a cached page could publish under a later head")
	}
	current, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil || !current.Current() {
		t.Fatalf("the new head did not give the owner a new scope: %v", err)
	}
	if _, ok := current.MemberRole(memberId); !ok {
		t.Fatal("the new scope did not reflect the signed new member")
	}
}

// A locked instance, terminated generation or dead config cannot authorize a cached result.
func TestMemberTeamScopeRefusesRetiredAuthority(t *testing.T) {
	for _, test := range []struct {
		name   string
		retire func(*Sidecar, *MemberReplica)
	}{
		{name: "instance lock", retire: func(core *Sidecar, _ *MemberReplica) { core.instance.Lock() }},
		{name: "generation end", retire: func(core *Sidecar, _ *MemberReplica) { core.generationRefused(core.Identity().Generation) }},
		{name: "client close", retire: func(_ *Sidecar, replica *MemberReplica) { replica.follower.client.Close() }},
		{name: "replica close", retire: func(_ *Sidecar, replica *MemberReplica) { replica.Close() }},
		{name: "fallback fork", retire: func(_ *Sidecar, replica *MemberReplica) {
			replica.follower.client.configLog.Load().stopAtFork(&ConfigForkError{Reason: "synthetic fork"})
		}},
	} {
		core, replica, net, scope := newTestMemberTeamScope(t)
		test.retire(core, replica)
		if scope.Current() {
			t.Fatalf("%s left the old scope current", test.name)
		}
		if result, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
			t.Fatalf("%s acquired another scope: %v, %v", test.name, result, err)
		}
	}
}

// A synchronous genesis alarm invalidates the old scope before unloading its installed authority.
func TestMemberTeamScopeRefusesDuringGenesisAlarm(t *testing.T) {
	core, replica, net, scope := newTestMemberTeamScope(t)
	follower := replica.follower
	observed := false
	remove := core.AddEventCallback(func(event SidecarEvent) {
		if event.Kind == SidecarEventHeadAlarm && event.HeadAlarm == SidecarHeadAlarmFork {
			observed = true
			if follower.Client() != scope.client {
				t.Fatal("the callback ran after the original standing client was removed")
			}
			if scope.Current() {
				t.Fatal("the committed scope survived a genesis refusal during its alarm")
			}
		}
	})
	defer remove()
	follower.refuseGenesis(bridge.GenesisChain(net.signedGenesis), [32]byte{1})
	if !observed {
		t.Fatal("the synthetic mismatch produced no alarm")
	}
}

// A writer's durable boundary and loss of the enrolled binding both fence publication.
func TestMemberTeamScopePinsTheCommittedKeychainRecord(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	scope.keychain.persistLock.Lock()
	current := scope.Current()
	scope.keychain.persistLock.Unlock()
	if current || !scope.Current() {
		t.Fatal("a busy keychain writer did not suspend publication")
	}
	if err := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace).Delete(sidecarIdentityRecordName); err != nil {
		t.Fatal(err)
	}
	if scope.Current() {
		t.Fatal("a former record still authorized publication")
	}
	if result, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); result != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("the identity-less owner acquired a scope: %v, %v", result, err)
	}
}

// A fresh capture verifies the signed inner record even when its outer enrolled identity still agrees.
func TestMemberTeamScopeRequiresTheMatchingSignedBinding(t *testing.T) {
	for _, kind := range []string{"malformed binding", "crossed generation", "crossed client key"} {
		func() {
			core, _, net, scope := newTestMemberTeamScope(t)
			secrets := core.instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
			record, err := loadSidecarIdentity(secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer record.keys.erase()
			fields, err := VerifySidecarIdentityBinding(record.binding)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "malformed binding":
				record.binding = []byte{0xff}
			case "crossed generation":
				fields.Generation++
				record.binding, err = NewSidecarIdentityBinding(fields, record.keys.identitySeed, record.keys.clientKeySeed)
			case "crossed client key":
				otherSeed := record.keys.clientKeySeedCopy()
				defer clear(otherSeed)
				otherSeed[0] ^= 1
				fields.ClientPublicKey = nil
				record.binding, err = NewSidecarIdentityBinding(fields, record.keys.identitySeed, otherSeed)
			}
			if err != nil {
				t.Fatal(err)
			}
			if kind != "malformed binding" {
				if _, err := VerifySidecarIdentityBinding(record.binding); err != nil {
					t.Fatal("the crossed inner binding was not independently valid")
				}
			}
			encoded := record.encode()
			defer clear(encoded)
			if err := secrets.Put(sidecarIdentityRecordName, encoded); err != nil {
				t.Fatal(err)
			}
			committed, err := loadSidecarIdentity(secrets)
			if err != nil {
				t.Fatal(err)
			}
			defer committed.keys.erase()
			if !connectionStatusIdentityMatches(committed.identity, core.Identity()) || scope.Current() {
				t.Fatalf("%s did not replace just the original committed binding", kind)
			}
			if current, err := core.CaptureMemberTeamScope(t.Context(), net.ownerMemberId); current != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
				t.Fatalf("%s authorized a new scope: %v, %v", kind, current, err)
			}
		}()
	}
}
