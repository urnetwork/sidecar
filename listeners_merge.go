//go:build !ios_extension && !sidecar_http

// The listeners repo's merge (DESIGN-COMPUTE §26.6's Visibility paragraph and writers row, D-LSTN-14; DESIGN §11.12's
// merge table, FS-133's listeners case; storage-listeners-community): an island's listeners repo merged into the
// destination's, a singleton, as the union of its files, each at its own device's path.
//
//	union     each s/<sidecar_id> is its own device's, and a reader takes a version only where its push's signer is the
//	          sidecar its path names (§26.6's writers row), so a merge, which writes as this device, carries this
//	          device's own file alone: written create-only where the destination holds none, nothing where it holds the
//	          same, and the destination's kept where it holds another, which this device's publisher replaces at its
//	          next write. Every other device's file stays with the source, for each device writes its own into the
//	          destination, its current store once the migration cuts over, at its next write
//	          (ListenersSettings.PublishRefreshInterval at the latest), a device away meanwhile showing by the live ask
//	          as a device whose file the repo does not hold yet does. Written for another, it would read to every
//	          reader as a forged version, and alarm
//	checked   every path is judged before anything is written: a path that is no device's file, s/<canonical id>,
//	          refuses the merge (ErrStorageMergeRefused), as mailcfg's merge refuses a path that is no record. This
//	          device's own file is carried only where its newest version's signer is this device and it parses for it
//	          within the format's bound (ListenersSettings.FileMaxByteCount), so the merge launders nothing a reader
//	          would refuse; one that does not is left behind, its publisher writing a fresh one
//	same id   a same-id repo's merge (Forks) is the same union, never the replay: a file is versionless (§26.6), so its
//	          older versions are no list, and the replay would write every device's versions as this one's
//
// Incomplete: the engine's extends route (storage_migrate_merge.go's merge, a same-id repo whose history contains the
// destination's head) replays every kind through storageMigrateReplay without asking the kind's merge, so a listeners
// repo taking it lands every other device's newer versions signed by this device, which readers alarm on; that route
// is the clash lane's (held). The format's bound is the default settings', as the agents merge's card bound is
// (DefaultSkillSettings): a merge is given the storage settings alone, and a format's limits are alike on every device.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// Registers the listeners repo's merge in the process's registry.
func init() {
	RegisterStorageMerge(protocol.RepoKind_REPO_KIND_LISTENERS, storageMergeListeners)
}

// See the file header.
func storageMergeListeners(ctx context.Context, args *StorageMergeArgs) (*StorageMergeResult, error) {
	identity := args.Destination.Client().args.Identity()
	if identity == nil {
		return nil, fmt.Errorf("%w: no identity to judge a file's device by", ErrStorageMergeRefused)
	}
	writer := identity.SidecarId
	settings := DefaultListenersSettings()
	var own []byte
	err := storageMergeWalk(ctx, args.Source, EvsMainRefName, func(filePath string) error {
		sidecarId, ok := listenersFilePathSidecar(filePath)
		if !ok {
			return fmt.Errorf("%w: a listeners path that is no device's file", ErrStorageMergeRefused)
		}
		if sidecarId != writer {
			// another device's own, which it writes into the destination itself
			return nil
		}
		content := &listenersCappedBuffer{max: settings.FileMaxByteCount}
		info, err := args.Source.ReadHead(ctx, &EvsReadArgs{RefName: EvsMainRefName, Path: filePath}, content)
		switch {
		case content.refused, errors.Is(err, ErrEvsPathAbsent):
			// past the format's bound, which no reader takes, or gone since the walk listed it
			return nil
		case err != nil:
			return err
		case info.SignerSidecarId != writer:
			// a version a reader would alarm on, which this device's write would launder
			return nil
		}
		if _, err := ParseListenersFile(content.Bytes(), writer, settings); err != nil {
			return nil
		}
		own = bytes.Clone(content.Bytes())
		return nil
	})
	if err != nil {
		return nil, err
	}
	result := &StorageMergeResult{}
	if own == nil {
		return result, nil
	}
	// as the publisher writes it (listenersSidecarFiles.WriteListenersFile): versionless where the store takes format 2
	versioning := EvsVersioningKeepSetting
	if args.Destination.Client().Format2Admitted() {
		versioning = EvsVersioningOff
	}
	outcome, err := storageMergeCreateBytes(ctx, args, EvsMainRefName, ListenersFilePath(writer), own, versioning)
	if err != nil {
		return nil, err
	}
	result.count(outcome)
	return result, nil
}

// The sidecar a listeners repo's path is the file of, s/<canonical id>, and whether it is one.
func listenersFilePathSidecar(filePath string) (Id, bool) {
	name, ok := strings.CutPrefix(filePath, listenersFilePathPrefix)
	if !ok || name == "" || strings.Contains(name, "/") {
		return Id{}, false
	}
	sidecarId, err := ParseId(name)
	if err != nil || sidecarId.String() != name {
		return Id{}, false
	}
	return sidecarId, true
}
