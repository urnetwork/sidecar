//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// An executed drop on this device's restore points (§16.7, §5.9's dropped row; D-CORE-19, D-MCP-8, FI-8;
// MCP-M10-01). The root cannot import mcp/, so RestorePoints hands each network's Sidecar a holder
// (Sidecar.AddDropHolder), which Sidecar.ApplyExecutedDrop calls as it does for every decrypted copy kept outside evs:
//
//	copy   a base copy or a held one goes where it is a copy of a listed version (SidecarExecutedDrop.DroppedCopy): of
//	       the same file, by the evs repo, ref and path the point's manifest records, holding that version's bytes, which
//	       no live version shares. Bytes alone are never enough: a point copies a person's uncommitted work, which may
//	       equal a dropped version. A point that does not record what its worktree is a copy of keeps every copy, as does
//	       a drop that cannot answer (FI-27). No walk records it yet, so today every copy stays
//	where  every run's point of the network on disk, open in this process or not, and each open point's held copies
//	reads  the manifest keeps the copy's name, so a plan and an apply read the copy absent and name the path dropped,
//	       never not-exact (restore_plan.go, restore_apply.go): run_restore reports it dropped and restores nothing of
//	       it, so a path whose needed version is dropped is never partly restored
//
// A second call for a drop applied finds nothing more to remove. Nothing of a path is logged (I-13).

package mcp

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"path"
	"path/filepath"
	"strings"

	"github.com/urnetwork/sidecar"
)

// What a network's drop holder is registered with and reads: *sidecar.Sidecar's holders, its local store, where its
// runs' points are, and its identity, which names the network its open points are under.
type McpRestoreDropHost interface {
	AddDropHolder(holder sidecar.SidecarDropHolder) (func(), error)
	LocalStore() sidecar.SidecarStore
	Identity() *sidecar.SidecarIdentity
}

// Registers the points' drop holder with host, a daemon's network as its Sidecar starts. The answer removes it.
func (self *RestorePoints) AddDropHolder(host McpRestoreDropHost) (func(), error) {
	return host.AddDropHolder(&restoreDropHolder{points: self, host: host})
}

// One network's holder of the points' copies.
type restoreDropHolder struct {
	points *RestorePoints
	host   McpRestoreDropHost
}

// See sidecar.SidecarDropHolder, and the file header.
func (self *restoreDropHolder) ApplyExecutedDrop(ctx context.Context, drop *sidecar.SidecarExecutedDrop) error {
	if drop == nil {
		return nil
	}
	restoreStore, err := self.host.LocalStore().Directory(restoreDirectoryName, restoreClass)
	if err != nil {
		return err
	}
	entries, err := restoreStore.List("")
	if err != nil {
		return err
	}
	errs := []error{}
	for _, entry := range entries {
		// a run's point is its directory holding a manifest
		runText, name, ok := strings.Cut(entry.Name, "/")
		if !ok || name != restoreManifestName {
			continue
		}
		if _, err := sidecar.ParseId(runText); err != nil {
			continue
		}
		runStore, err := restoreStore.Directory(runText, "")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		errs = append(errs, self.dropBaseCopies(ctx, runStore, drop))
	}
	if identity := self.host.Identity(); identity != nil {
		for _, point := range self.points.openPoints(identity.NetworkId) {
			errs = append(errs, point.dropHeldCopies(ctx, drop))
		}
	}
	return errors.Join(errs...)
}

// Removes each base copy of one run's point that is a copy of a listed version.
func (self *restoreDropHolder) dropBaseCopies(ctx context.Context, runStore sidecar.SidecarStore, drop *sidecar.SidecarExecutedDrop) error {
	manifest := &restoreManifest{}
	found, err := readRestoreJson(runStore, restoreManifestName, manifest, self.points.settings.RestoreManifestByteCount)
	if err != nil || !found {
		return err
	}
	errs := []error{}
	for path, file := range manifest.Files {
		if file == nil || file.Copy == "" || file.State == nil {
			continue
		}
		dropped, err := drop.DroppedCopy(ctx, manifest.Evs.dropCopy(path, file.State))
		if err != nil {
			// what the drop cannot answer for stays
			errs = append(errs, err)
			continue
		}
		if dropped {
			errs = append(errs, runStore.Remove(file.Copy))
		}
	}
	return errors.Join(errs...)
}

// The copy that state describes, at filePath as the point keys it; nil where what it is a copy of is not known, a path
// outside the root among them.
func (self *restoreEvsRoot) dropCopy(filePath string, state *RestoreFileState) *sidecar.SidecarDropCopy {
	if self == nil || filepath.IsAbs(filePath) || !fs.ValidPath(filePath) || len(state.Sha256) != sha256.Size {
		return nil
	}
	return &sidecar.SidecarDropCopy{
		RepoId: self.RepoId, RefId: self.RefId, Path: path.Join(self.Path, filePath), ContentSha256: [sha256.Size]byte(state.Sha256),
	}
}

// The points this process holds open of networkId.
func (self *RestorePoints) openPoints(networkId sidecar.Id) []*RestorePoint {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	points := []*RestorePoint{}
	for key, point := range self.points {
		if key.networkId == networkId {
			points = append(points, point)
		}
	}
	return points
}

// Removes each held copy of the point that is a copy of a listed version.
func (self *RestorePoint) dropHeldCopies(ctx context.Context, drop *sidecar.SidecarExecutedDrop) error {
	type heldCopy struct {
		name string
		kept *sidecar.SidecarDropCopy
	}
	held := func() []heldCopy {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		copies := []heldCopy{}
		for _, hold := range self.holds {
			for path, file := range hold.files {
				if file.copyName != "" && file.state != nil {
					copies = append(copies, heldCopy{name: file.copyName, kept: self.manifest.Evs.dropCopy(path, file.state)})
				}
			}
		}
		return copies
	}()
	errs := []error{}
	for _, candidate := range held {
		dropped, err := drop.DroppedCopy(ctx, candidate.kept)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if dropped {
			errs = append(errs, self.store.Remove(candidate.name))
		}
	}
	return errors.Join(errs...)
}
