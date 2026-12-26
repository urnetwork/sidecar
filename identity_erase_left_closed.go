//go:build !ios_extension && !sidecar_http && !js

// Everything that earlier sign-ins left in a state no Sidecar has open, and its erase, for an app where nobody is signed in
// (owner decision 1471). Its person may have no way back to it: a sign-in that ended while the account stood, and long
// after it was deleted. Who holds the unlocked device could clear the app's data just as well, so nothing is asked but the
// person's own confirmation, by an act of theirs in the app. Nothing here runs by itself, and nothing here says whose it is.

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// What a closed state keeps of every network together.
type SidecarStateLeft struct {
	// anything of a network at all, its keys alone or the rest of an erase that isn't finished included
	Some bool
	// what the files of its stores take, zero too where that can't be read
	ByteCount int64
	// when one of those files was written last, so about when it was used last: zero where there is none
	ChangedAt time.Time
}

// What the state behind args keeps. Only sidecar.json and the names and sizes of the files are read, as SidecarStateStorages
// does. A state that can't be read keeps something.
func SidecarStateLeftOf(args *SidecarInstanceArgs) (SidecarStateLeft, error) {
	if args == nil || args.Backend == nil || args.Settings == nil || args.Settings.KeychainSettings == nil {
		return SidecarStateLeft{}, errInvalidSettings
	}
	return sidecarStateLeftOf(args.Backend, args.Settings.KeychainSettings)
}

// What this instance's state keeps, by the same rules, for the daemon that has it open.
func (self *SidecarInstance) StateLeft() (SidecarStateLeft, error) {
	return sidecarStateLeftOf(self.backend, self.settings)
}

func sidecarStateLeftOf(stateBackend SidecarStoreBackend, settings *SidecarKeychainSettings) (SidecarStateLeft, error) {
	encoded, err := readBackendFile(stateBackend, stateJsonPath, settings.StateJsonMaxByteCount)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return SidecarStateLeft{}, nil
	}
	if err != nil {
		return SidecarStateLeft{Some: true}, nil
	}
	document, err := decodeStateDocument(encoded)
	if err != nil {
		return SidecarStateLeft{Some: true}, nil
	}
	left := SidecarStateLeft{}
	backend, counts := stateBackend.(sidecarEraseBackend)
	for _, networkId := range document.leftNetworkIds() {
		left.Some = true
		if counts {
			left.ByteCount += backend.networkStoresByteCount(networkId, nil)
			if changedAt := backend.networkStoresChangedAt(networkId); left.ChangedAt.Before(changedAt) {
				left.ChangedAt = changedAt
			}
		}
	}
	return left, nil
}

// Every network the state has anything of, each once.
func (self *sidecarStateDocument) leftNetworkIds() []Id {
	networkIds := []Id{}
	add := func(networkId Id) {
		if networkId != (Id{}) && !slices.Contains(networkIds, networkId) {
			networkIds = append(networkIds, networkId)
		}
	}
	for _, record := range self.NetworkRecords {
		add(record.NetworkId)
	}
	for _, retained := range self.RetainedNetworks {
		add(retained.NetworkId)
	}
	for _, left := range self.LeftStores {
		add(left.NetworkId)
	}
	for _, erasing := range self.ErasingNetworks {
		add(erasing.NetworkId)
	}
	return networkIds
}

// Erases what the state behind args keeps of every network, whoever's it is, each in the order of EraseSidecarState, which
// says what workspaceDirectory is. Nothing else may have the state open. ErrSidecarActMode without the person's
// confirmation, which changed nothing. ErrSidecarErasePending, wrapping what failed, while something is left: the same call
// goes on with it. One network that fails holds up no other.
func EraseSidecarStateLeft(ctx context.Context, args *SidecarInstanceArgs, workspaceDirectory string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	instance, err := NewSidecarInstance(ctx, args)
	if err != nil {
		return err
	}
	defer instance.Close()
	document := instance.currentDocument()
	if document == nil {
		return instance.eraseUnread()
	}
	errs := []error{}
	for _, networkId := range document.leftNetworkIds() {
		// a sign-out may have kept its stores, and this takes them too
		if err := instance.markNetworkErase(networkId, true); err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, instance.eraseWorkspaces(networkId), instance.FinishNetworkErase(networkId))
	}
	errs = append(errs, instance.removeErasedWorkspaces(ctx, workspaceDirectory))
	if err := errors.Join(errs...); err != nil {
		return errors.Join(ErrSidecarErasePending, err)
	}
	return nil
}

// Erases a state whose sidecar.json can't be read, so that nothing says which networks it has: the keys first, then all
// that is kept by network, and the file last, which until then says that something is here.
func (self *SidecarInstance) eraseUnread() error {
	directory := self.stateDirectory()
	if directory == "" {
		return ErrSidecarErasePending
	}
	names := append([]string{filepath.Dir(filepath.Dir(keychainWrapPath(Id{}))), "workspaces", stateWorkspacesPath}, networkEraseTreeNames...)
	for _, name := range append(names, stateJsonPath) {
		if err := os.RemoveAll(filepath.Join(directory, filepath.FromSlash(name))); err != nil {
			return errors.Join(ErrSidecarErasePending, storeFault(err))
		}
	}
	return self.backend.SyncDirectory(stateJsonPath)
}
