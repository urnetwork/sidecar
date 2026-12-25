//go:build !ios_extension && !sidecar_http

// How an appointment as an enclave's keeper ends with what it rested on (§11.7's "When a keeper stops being one"). A
// device keeps an enclave because the network's signed record has it standing as an indexer, or because its service
// manager runs its daemon. Once a person takes away what holds, by retiring the designation or by `ur
// uninstall-daemon`, nothing would restart the enclave, so its settings must not go on saying that something does. The
// device writes that itself, in the same act: Keeper goes, as `ur enclave keeper <name> off` takes it, and nothing else
// of the file changes. One that could not, as with no network, does it at its next look (daemon_enclave_keeper.go).
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One enclave whose settings name this device as its keeper.
type EnclaveKept struct {
	NetworkId Id     `json:"network_id"`
	EnclaveId Id     `json:"enclave_id"`
	Name      string `json:"name"`
}

// Whether anything still shows this device to be always on once its designations at the scopes of retired are gone: a
// designation that stays, its daemon's own unit, or that unit installed while another start of the daemon runs. An error
// where that can't be read, which a caller never takes for a no.
func (self *EnclaveKeeperSettings) stays(retired []protocol.IndexerScope) (bool, error) {
	store := self.local.store
	deviceId, err := store.args.Self()
	if err != nil {
		return false, err
	}
	state, err := self.local.state()
	if err != nil {
		return false, err
	}
	if state == nil {
		return false, ErrEnclaveSettingsUnavailable
	}
	// Indexers answers none where the access rules can't be read
	if _, err := state.Acl(); err != nil {
		return false, err
	}
	if store.settings.AlwaysOn || slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool {
		return indexer.SidecarId == deviceId && !slices.Contains(retired, indexer.Scope)
	}) {
		return true, nil
	}
	if store.settings.UnitInstalled == nil {
		return false, nil
	}
	return store.settings.UnitInstalled()
}

// The enclaves that name this device as their keeper, by name, from the member's whole directory: an error, and never
// a part of them, where it can't be read.
func (self *EnclaveKeeperSettings) kept(ctx context.Context) ([]*EnclaveKept, error) {
	store := self.local.store
	deviceId, err := store.args.Self()
	if err != nil {
		return nil, err
	}
	state, err := self.local.state()
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	kept := []*EnclaveKept{}
	if err := store.walk(ctx, func(file *EnclaveSettingsFile) error {
		if file.Keeper != nil && *file.Keeper == deviceId {
			kept = append(kept, &EnclaveKept{NetworkId: state.NetworkId(), EnclaveId: file.EnclaveId, Name: file.Name})
		}
		return nil
	}); err != nil {
		return nil, err
	}
	sortEnclavesKept(kept)
	return kept, nil
}

// By name, then by id, since two enclaves may share a name.
func sortEnclavesKept(kept []*EnclaveKept) {
	slices.SortFunc(kept, func(a *EnclaveKept, b *EnclaveKept) int {
		if order := cmp.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return bytes.Compare(a.EnclaveId[:], b.EnclaveId[:])
	})
}

// The enclaves that lose their keeper with this device's designations at the scopes of retired: those that name it,
// and none where it stays always on without them.
func (self *EnclaveKeeperSettings) keptBy(ctx context.Context, retired ...protocol.IndexerScope) ([]*EnclaveKept, error) {
	stays, err := self.stays(retired)
	if err != nil || stays {
		return nil, err
	}
	return self.kept(ctx)
}

// Ends this device's appointment for each of kept that still names it. Answers those that go on naming it, with the
// first reason, so that a write that didn't land is never told as an end. With seen, the config position this device
// was judged at, an appointment written past it stands: whoever wrote that may have read a designation this device has
// yet to. Zero ends every one, as its person asked.
func (self *EnclaveKeeperSettings) endKept(ctx context.Context, kept []*EnclaveKept, seen uint64) (left []*EnclaveKept, reason error) {
	for _, enclave := range kept {
		if err := self.endOne(ctx, enclave.EnclaveId, seen); err != nil {
			left = append(left, enclave)
			reason = cmp.Or(reason, err)
		}
	}
	return left, reason
}

// One conditional write that changes only Keeper. A step of the enclave's own may land between the read and the write,
// and is then read anew. Settings that name another device or none are left as they are.
func (self *EnclaveKeeperSettings) endOne(ctx context.Context, enclaveId Id, seen uint64) error {
	store := self.local.store
	deviceId, err := store.args.Self()
	if err != nil {
		return err
	}
	for try := 1; ; try++ {
		read, err := store.Read(ctx, enclaveId)
		if err != nil {
			return err
		}
		if read.File == nil || read.File.Keeper == nil || *read.File.Keeper != deviceId {
			return nil
		}
		if seen != 0 && seen < read.authPosition {
			return ErrEnclaveSettingsConflict
		}
		file := *read.File
		file.Keeper = nil
		_, err = store.Write(ctx, read, &file)
		if !errors.Is(err, ErrEnclaveSettingsConflict) || store.settings.KeeperEndTryCount <= try {
			return err
		}
	}
}

// Ends what rested on this device's designations at the scopes of retired, which its person just retired at pins, the
// log's positions of that act. An appointment written past them stands: a person made it on another device a moment
// later, knowing of the retirement, as after naming this device an indexer anew. The retirement stands whatever comes of
// this: an appointment that could not end is ended at the daemon's next look.
func (self *Sidecar) endRetiredEnclaveKeeping(ctx context.Context, pins []*bridge.AuthPin, retired ...protocol.IndexerScope) {
	seen := uint64(0)
	for _, pin := range pins {
		seen = max(seen, pin.GetVersion())
	}
	if seen == 0 {
		return
	}
	state, err := self.verifiedConfigState()
	if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return
	}
	settings, err := self.EnclaveKeeperSettings()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, settings.local.store.settings.KeeperEndTimeout)
	defer cancel()
	kept, err := settings.keptBy(ctx, retired...)
	if err == nil {
		_, err = settings.endKept(ctx, kept, seen)
	}
	if err != nil {
		self.log.Infof("[enclave]an appointment as a keeper waits for this device's next look to end: %s", err)
	}
}
