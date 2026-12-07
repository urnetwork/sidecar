//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
)

// Searches the app's expected member's held history through its borrowed Harness. The JSON answer belongs to one
// committed enrollment generation and one readable vault through delivery.
func (self *Sidecar) SearchSessionsForMember(ctx context.Context, expectedNetworkId Id, expectedMemberId Id, harness *Harness, query string) (string, error) {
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
	admission := self.sessionMemberSearchAdmission(expectedNetworkId, expectedMemberId)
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

	result, err := storage.search(searchCtx, &SessionSearchFilter{Query: query}, &admission.scope)
	answer := ""
	if err == nil {
		var encoded []byte
		encoded, err = json.Marshal(result)
		answer = string(encoded)
	}
	testHookBarrier("session.search.member.delivery.before", "")
	current := self.sessionMemberSearchAdmission(expectedNetworkId, expectedMemberId)
	if current.generation != admission.generation || current.record != admission.record ||
		current.instanceChanged != admission.instanceChanged || current.scope.vault != admission.scope.vault {
		return "", errSessionSearchVault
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
	scope           sessionSearchScope
}

// Resolves the record's own membership and vault against the running and committed app identity. A pair in progress
// refuses immediately. The scan runs outside enrollLock and stateLock.
func (self *Sidecar) sessionMemberSearchAdmission(expectedNetworkId Id, expectedMemberId Id) sessionMemberSearchAdmission {
	if self.instance == nil || !self.enrollLock.TryLock() {
		return sessionMemberSearchAdmission{}
	}
	defer self.enrollLock.Unlock()
	state, changed := self.instance.State()
	if state != SidecarInstanceOpen {
		return sessionMemberSearchAdmission{}
	}
	generation := self.runningGeneration()
	if generation == nil || generation.identity == nil || generation.networkId != expectedNetworkId {
		return sessionMemberSearchAdmission{}
	}
	identity := generation.identity
	row, known := self.networkRecordOf(expectedNetworkId)
	if !known || row.ReplaceRequired || identity.NetworkId != expectedNetworkId || row.SidecarId != identity.SidecarId ||
		row.ClientId != identity.ClientId || (row.Generation != 0 && row.Generation != generation.generation) ||
		self.BoundGeneration() != generation.generation {
		return sessionMemberSearchAdmission{}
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
		return sessionMemberSearchAdmission{}
	}
	scope, err := record.SessionReader().searchScope()
	if err != nil || scope.member != expectedMemberId {
		return sessionMemberSearchAdmission{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.networkId == nil || *self.networkId != expectedNetworkId || self.generation != generation ||
		generation.ctx.Err() != nil || generation.generation <= self.endedGeneration ||
		self.lifecycle.generation != generation.generation ||
		(self.lifecycle.state != SidecarStateOnline && self.lifecycle.state != SidecarStateOffline) {
		return sessionMemberSearchAdmission{}
	}
	current := self.identity
	if current == nil || current.NetworkId != expectedNetworkId || current.SidecarId != identity.SidecarId ||
		current.ClientId != identity.ClientId || current.Generation != generation.generation {
		return sessionMemberSearchAdmission{}
	}
	select {
	case <-changed:
		return sessionMemberSearchAdmission{}
	default:
		return sessionMemberSearchAdmission{generation: generation, instanceChanged: changed, record: record, scope: scope}
	}
}
