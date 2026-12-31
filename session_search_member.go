//go:build !ios_extension && !sidecar_http && (!js || (wasm && sidecar_page))

package sidecar

import (
	"bytes"
	"context"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Searches the app's expected member's held history through its borrowed Harness. The JSON answer belongs to one
// committed enrollment generation, one signed authorization pin and one readable vault through delivery.
func (self *Sidecar) SearchSessionsForMember(ctx context.Context, expectedNetworkId Id, expectedMemberId Id, harness *Harness, query string) (string, error) {
	return sessionSearchOfOneState(ctx, self.settings.Session, func() (string, error) {
		return self.searchSessionsForMemberOnce(ctx, expectedNetworkId, expectedMemberId, harness, query)
	})
}

// Makes a person's search again where what they may read moved under it, up to SearchAttemptCount times in all. Nobody
// asked for that change, so the person is not told to search again for it.
func sessionSearchOfOneState[T any](ctx context.Context, settings *SessionSettings, search func() (T, error)) (T, error) {
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	for attempt := 1; ; attempt++ {
		found, err := search()
		if !errors.Is(err, errSessionSearchSnapshot) || settings.SearchAttemptCount <= attempt || ctx.Err() != nil {
			return found, err
		}
	}
}

// One search of SearchSessionsForMember, whose answer is discarded where its state moved.
func (self *Sidecar) searchSessionsForMemberOnce(ctx context.Context, expectedNetworkId Id, expectedMemberId Id, harness *Harness, query string) (string, error) {
	if expectedNetworkId == (Id{}) || expectedMemberId == (Id{}) || harness == nil {
		return "", errSessionSearchVault
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
	if err != nil || component.harness != harness {
		return "", errSessionSearchVault
	}
	admission, _ := self.sessionMemberSearchAdmission(expectedNetworkId, expectedMemberId, sessionSearchWitness{})
	if admission.generation == nil {
		return "", errSessionSearchVault
	}
	storage, err := NewSessionStorage(&SessionStorageArgs{
		Record:   admission.record,
		Settings: self.settings.Session,
		Harness:  func() *Harness { return harness },
	})
	if err != nil {
		return "", err
	}
	searchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(admission.generation.ctx, cancel)
	defer stop()

	admission.scope.files = self.sessionMemberFileSearch()
	result, witness, err := storage.searchForPerson(searchCtx, &SessionSearchFilter{Query: query}, &admission.scope)
	answer := ""
	if err == nil {
		var encoded []byte
		encoded, err = encodeMemberSessionSearch(result)
		answer = string(encoded)
	}
	testHookBarrier("session.search.member.delivery.before", "")
	current, fresh := self.sessionMemberSearchAdmission(expectedNetworkId, expectedMemberId, witness)
	if current.generation != admission.generation || current.record != admission.record ||
		current.replica != admission.replica || current.config != admission.config ||
		current.instanceChanged != admission.instanceChanged || current.scope.vault != admission.scope.vault {
		return "", errSessionSearchVault
	}
	if !fresh || !sessionSearchPinsMatch(admission.authPin, current.authPin) {
		return "", errSessionSearchSnapshot
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	return answer, err
}

// The device generation, open instance and verified vault that own one search.
type sessionMemberSearchAdmission struct {
	generation      *sidecarGeneration
	instanceChanged <-chan struct{}
	record          *SidecarRecord
	replica         *MemberReplica
	config          *ConfigClient
	authPin         *bridge.AuthPin
	scope           sessionSearchScope
}

// Checks the record's admission and any completed scan against the committed identity and its active replica.
// A pairing or replica replacement in progress refuses immediately. The scan runs outside the owner locks.
func (self *Sidecar) sessionMemberSearchAdmission(expectedNetworkId Id, expectedMemberId Id, witness sessionSearchWitness) (sessionMemberSearchAdmission, bool) {
	if self.instance == nil {
		return sessionMemberSearchAdmission{}, false
	}
	unlock, held := self.tryEnrollCheck()
	if held != nil {
		return sessionMemberSearchAdmission{}, false
	}
	defer unlock()
	state, changed := self.instance.State()
	if state != SidecarInstanceOpen {
		return sessionMemberSearchAdmission{}, false
	}
	generation := self.runningGeneration()
	if generation == nil || generation.identity == nil || generation.networkId != expectedNetworkId {
		return sessionMemberSearchAdmission{}, false
	}
	identity := generation.identity
	row, known := self.networkRecordOf(expectedNetworkId)
	if !known || row.ReplaceRequired || identity.NetworkId != expectedNetworkId || row.SidecarId != identity.SidecarId ||
		row.ClientId != identity.ClientId || (row.Generation != 0 && row.Generation != generation.generation) ||
		self.BoundGeneration() != generation.generation {
		return sessionMemberSearchAdmission{}, false
	}
	if !self.memberReplicaLock.TryRLock() {
		return sessionMemberSearchAdmission{}, false
	}
	defer self.memberReplicaLock.RUnlock()
	replica, _ := self.memberReplica.(*MemberReplica)
	if replica == nil || replica.running != self || replica.ctx == nil || replica.activeIdentity() == nil {
		return sessionMemberSearchAdmission{}, false
	}
	follower := replica.follower
	config := follower.sessionSearchClient()
	if config == nil || self.configFollower.Load() != follower || config.NetworkId() != expectedNetworkId {
		return sessionMemberSearchAdmission{}, false
	}
	configState := config.State()
	if configState == nil || configState.NetworkId() != expectedNetworkId {
		return sessionMemberSearchAdmission{}, false
	}
	record := func() *SidecarRecord {
		self.records.stateLock.Lock()
		defer self.records.stateLock.Unlock()
		if self.records.networkId == nil || *self.records.networkId != expectedNetworkId {
			return nil
		}
		return self.records.record
	}()
	if record == nil || record.writer.sidecarId != identity.SidecarId ||
		!bytes.Equal(record.writer.identityPublicKey, identity.IdentityPublicKey) {
		return sessionMemberSearchAdmission{}, false
	}
	scope, err := record.SessionReader().searchScope()
	if err != nil || scope.member != expectedMemberId {
		return sessionMemberSearchAdmission{}, false
	}
	authPin, configPin := scope.auth.Pin(), configState.Pin()
	if !sessionSearchPinsMatch(authPin, configPin) {
		return sessionMemberSearchAdmission{}, false
	}
	fresh := witness.valid(record.reader, scope)
	if replica.ctx.Err() != nil || config.State() != configState || self.configFollower.Load() != follower ||
		follower.sessionSearchClient() != config {
		return sessionMemberSearchAdmission{}, false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.networkId == nil || *self.networkId != expectedNetworkId || self.generation != generation ||
		generation.ctx.Err() != nil || generation.generation <= self.endedGeneration ||
		self.lifecycle.generation != generation.generation ||
		(self.lifecycle.state != SidecarStateOnline && self.lifecycle.state != SidecarStateOffline) {
		return sessionMemberSearchAdmission{}, false
	}
	current := self.identity
	if current == nil || current.NetworkId != expectedNetworkId || current.SidecarId != identity.SidecarId ||
		current.ClientId != identity.ClientId || current.Generation != generation.generation {
		return sessionMemberSearchAdmission{}, false
	}
	select {
	case <-changed:
		return sessionMemberSearchAdmission{}, false
	default:
		return sessionMemberSearchAdmission{
			generation: generation, instanceChanged: changed, record: record,
			replica: replica, config: config, authPin: authPin, scope: scope,
		}, fresh
	}
}

// A signed authorization view is unchanged only at the same position on the same chain.
func sessionSearchPinsMatch(a *bridge.AuthPin, b *bridge.AuthPin) bool {
	return a != nil && b != nil && a.GetVersion() == b.GetVersion() && bytes.Equal(a.GetChain(), b.GetChain())
}

// A genesis refusal retires session reads as soon as the follower records it, before it emits the alarm.
func (self *SidecarConfigFollower) sessionSearchClient() *ConfigClient {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.genesisRefused || self.state.Value() != SidecarConfigFollowerStanding || self.ctx == nil || self.ctx.Err() != nil ||
		self.client == nil || self.client.ctx == nil || self.client.ctx.Err() != nil {
		return nil
	}
	return self.client
}
