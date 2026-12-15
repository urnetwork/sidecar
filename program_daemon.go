//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// The local control method for saved favorites.
const DaemonMethodProgramList = "program.list"

// Selects the saved Favorites list.
type DaemonProgramListParams struct {
	Favorites bool `json:"favorites"`
}

// The Programs read registered by ur daemon on its hosted networks.
func ProgramDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	// Resolve the normal network below. With Network set, dispatch resolves and can create the session's agent id.
	return []*DaemonMethod{{Name: DaemonMethodProgramList, Handler: daemon.listProgramFavorites}}
}

// Lists the selected member's saved favorites from one verified definition view.
func (self *Daemon) listProgramFavorites(ctx context.Context, call *DaemonCall) (any, error) {
	if call.Hello == nil || call.Hello.Mode != DaemonModeControl {
		return nil, errors.New("program.list requires a local control session")
	}
	var params DaemonProgramListParams
	decoder := json.NewDecoder(bytes.NewReader(call.Params))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil || !params.Favorites {
		return nil, fmt.Errorf("%w: program.list takes favorites=true", ErrProgramInvalid)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-call.SessionDone:
		return nil, context.Canceled
	default:
	}
	networkId, err := self.ResolveNetwork(call.Hello, "")
	if err != nil {
		return nil, err
	}
	host, ok := self.programFavoriteHost(networkId)
	if !ok {
		return nil, ErrProgramVaultUnavailable
	}
	store, err := NewProgramStore(host.record, host.sidecar.settings.Program)
	if err != nil {
		return nil, err
	}
	memberVault, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	snapshot, err := store.DefinitionSnapshot(ctx)
	if err != nil {
		return nil, ErrProgramVaultUnavailable
	}
	if snapshot.Cursor.scope != memberVault {
		return nil, ErrProgramVaultUnavailable
	}
	rows := programFavoriteRows(snapshot)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case <-call.SessionDone:
		return nil, context.Canceled
	default:
	}
	if !self.programFavoritesCurrent(networkId, host, store, snapshot.Cursor) {
		return nil, ErrProgramVaultUnavailable
	}
	return rows, nil
}

// The live enrolled host and already opened record selected for one Favorites read.
type programFavoriteHost struct {
	sidecar         *Sidecar
	generation      *sidecarGeneration
	enrollment      SidecarNetworkRecord
	instanceChanged <-chan struct{}
	record          *SidecarRecord
}

// Samples one daemon-owned binding without opening a store or waiting on an enrollment operation.
func (self *Daemon) programFavoriteHost(networkId Id) (programFavoriteHost, bool) {
	if !self.stateLock.TryLock() {
		return programFavoriteHost{}, false
	}
	defer self.stateLock.Unlock()
	hosted := self.networkIdSidecars[networkId]
	if self.closed || self.ctx.Err() != nil || hosted == nil || hosted.instance == nil || !hosted.enrollLock.TryLock() {
		return programFavoriteHost{}, false
	}
	defer hosted.enrollLock.Unlock()
	instance := hosted.instance
	if !instance.operationLock.TryLock() {
		return programFavoriteHost{}, false
	}
	defer instance.operationLock.Unlock()
	state, changed := instance.State()
	row, recorded := hosted.networkRecordOf(networkId)
	if state != SidecarInstanceOpen || instance.ctx.Err() != nil || !recorded || row.ReplaceRequired {
		return programFavoriteHost{}, false
	}
	// An existing record's store can acquire the Core state lock. Take the records lock first.
	if !hosted.records.stateLock.TryLock() {
		return programFavoriteHost{}, false
	}
	defer hosted.records.stateLock.Unlock()
	if !hosted.stateLock.TryLock() {
		return programFavoriteHost{}, false
	}
	defer hosted.stateLock.Unlock()
	generation, identity := hosted.generation, hosted.identity
	if hosted.closed || hosted.ctx.Err() != nil || hosted.networkId == nil || *hosted.networkId != networkId ||
		identity == nil || identity.NetworkId != networkId || identity.Generation <= hosted.endedGeneration ||
		hosted.lifecycle.generation != identity.Generation ||
		(hosted.lifecycle.state != SidecarStateOnline && hosted.lifecycle.state != SidecarStateOffline) ||
		generation == nil || generation.sidecar != hosted || generation.ctx.Err() != nil || generation.networkId != networkId ||
		generation.generation != identity.Generation || !connectionStatusIdentityMatches(generation.identity, identity) {
		return programFavoriteHost{}, false
	}
	if row.SidecarId != identity.SidecarId || row.ClientId != identity.ClientId || row.ConnectInstanceId != generation.connectInstanceId ||
		(row.Generation != 0 && row.Generation != identity.Generation) {
		return programFavoriteHost{}, false
	}
	record := hosted.records.record
	if hosted.records.networkId == nil || *hosted.records.networkId != networkId || record == nil ||
		record.writer.sidecarId != identity.SidecarId || !bytes.Equal(record.writer.identityPublicKey, identity.IdentityPublicKey) {
		return programFavoriteHost{}, false
	}
	return programFavoriteHost{sidecar: hosted, generation: generation, enrollment: row, instanceChanged: changed, record: record}, true
}

// Rechecks the member, reader revision, and daemon binding before making the rows available to the control reply.
func (self *Daemon) programFavoritesCurrent(networkId Id, host programFavoriteHost, store *ProgramStore, cursor ProgramDefinitionCursor) bool {
	if store.record != host.record || cursor.storeId != store.definitionStoreId {
		return false
	}
	reader := host.record.Reader()
	revisionMatchesWithLock := func() bool {
		log := reader.logs[cursor.scope.vaultId]
		return log != nil && log.complete && log.searchRevision == cursor.revision
	}
	hostMatches := func() bool {
		current, ok := self.programFavoriteHost(networkId)
		return ok && current == host
	}
	if !reader.stateLock.TryLock() {
		return false
	}
	revisionMatches := revisionMatchesWithLock()
	reader.stateLock.Unlock()
	if !revisionMatches || !hostMatches() {
		return false
	}
	// Consent can change with no reader revision. Sample it after proving that view and outside the owner locks.
	if scope, err := store.readableVaultScope(); err != nil || scope != cursor.scope {
		return false
	}
	if !reader.stateLock.TryLock() {
		return false
	}
	defer reader.stateLock.Unlock()
	return revisionMatchesWithLock() && hostMatches()
}
