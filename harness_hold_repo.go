//go:build !ios_extension && !sidecar_http

// The EVS projection for native tools and container MCP. The daemon's
// own readers, including the code that verifies a hold, keep the raw
// repository. Tool calls never receive that reader on this profile.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
)

// A held path with no earlier visible version has no deliverable bytes.
var ErrHarnessVersionHeld = errors.New("held: the sponsor has not released this version")

// Keep the backing repository private. In particular, queue, storage
// observation and index shortcuts must not bypass this view.
type HarnessAgentRepo struct {
	repo *EvsRepo
	role harnessCrossingRole
	hold *HarnessHold
	// says why a read was refused, nil for nowhere
	log Logger
}

// A non-nil result replaces the ordinary repository even while the
// daemon has no authority. Only local profiles keep the raw reader.
func (self *Sidecar) HeldAgentRepo(repo *EvsRepo) *HarnessAgentRepo {
	if self == nil || self.settings == nil || self.settings.Harness == nil || self.settings.Harness.container == nil {
		return nil
	}
	role, _ := self.settings.Harness.container.(harnessCrossingRole)
	return &HarnessAgentRepo{repo: repo, role: role, hold: harnessLiveHold(role, self), log: self.log}
}

// What the container's reader is told of a refusal, whose reason only this device's own log has.
func (self *HarnessAgentRepo) refused(err error) error {
	if self.log != nil {
		self.log.Infof("[harness]a container's read was refused: %v", err)
	}
	return ErrHarnessHoldUnavailable
}

// Only a native, already marked run on this measured Harness can read
// beyond the container projection. A shell never borrows that mark.
func (self *HarnessAgentRepo) restricted(ctx context.Context) (*HarnessHoldView, error) {
	if self == nil || self.repo == nil || self.hold == nil {
		return nil, ErrHarnessHoldUnavailable
	}
	view, err := self.hold.view(ctx)
	if err != nil {
		return nil, self.refused(err)
	}
	call, ok := HarnessCallFromContext(ctx)
	if ok && call != nil && call.Profile() == HarnessProfileEnclave && call.Run() != nil && self.role != nil && call.Run().crossingRole() == self.role {
		marks, err := call.Run().Marks()
		if err != nil {
			return nil, err
		}
		if marks&HarnessMarkPrivate != 0 {
			return nil, nil
		}
	}
	snapshot := *view
	settings := *view.Settings
	snapshot.Settings = &settings
	return &snapshot, nil
}

// The settings release key names only a main-ref version. Never infer
// coverage for a named branch, a deposit or an alternate raw ref id.
func harnessHoldMain(args *EvsReadArgs) bool {
	return args != nil && args.RefId == nil && (len(args.RefName) == 0 || string(args.RefName) == "main")
}

// Collect verified versions within this path's current life only.
// The held flag says the current head was skipped, not that old
// versions can substitute for a specifically requested version.
func (self *HarnessAgentRepo) visible(ctx context.Context, view *HarnessHoldView, name string, version uint64, all bool) (*EvsHistory, error) {
	path := HarnessHoldPath{RepoId: self.repo.repoId, Path: name}
	out := &EvsHistory{Path: name}
	err := self.hold.walk(ctx, view, path, func(held *HarnessHeldVersion, entry *EvsHistoryVersion) bool {
		if held != nil {
			if len(out.Versions) == 0 {
				out.Held = true
			}
			return true
		}
		if version == 0 || version == entry.Version {
			out.Versions = append(out.Versions, entry)
			if out.HeadVersion == 0 {
				out.HeadVersion = entry.CommitVersion
			}
			return all
		}
		return true
	})
	if errors.Is(err, ErrHarnessHoldUnavailable) {
		return nil, self.refused(err)
	}
	if err != nil {
		return nil, err
	}
	current, err := self.hold.view(ctx)
	if err != nil {
		return nil, self.refused(err)
	}
	if !view.matches(current) {
		return nil, self.refused(errors.New("the settings changed during the read"))
	}
	return out, nil
}

// As elsewhere, an explicit version is exact. Never turn an empty
// visible history into a zero-version read from the backing repo.
func (self *HarnessAgentRepo) selection(ctx context.Context, view *HarnessHoldView, args *EvsReadArgs) (*EvsHistoryVersion, bool, error) {
	if !harnessHoldMain(args) {
		return nil, false, ErrHarnessHoldUnavailable
	}
	history, err := self.visible(ctx, view, args.Path, args.Version, false)
	if err != nil {
		return nil, false, err
	}
	if len(history.Versions) == 0 {
		if history.Held {
			return nil, true, ErrHarnessVersionHeld
		}
		return nil, false, ErrEvsPathAbsent
	}
	return history.Versions[0], history.Held, nil
}

// Recheck the exact path, signer, push and version after the read
// before copying any bytes to the model or to a resource response.
func (self *HarnessAgentRepo) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	view, err := self.restricted(ctx)
	if err != nil {
		return nil, err
	}
	if view == nil {
		info, err := self.repo.ReadHead(ctx, args, out)
		if info != nil {
			info.ContainerRead = true
		}
		return info, err
	}
	selected, held, err := self.selection(ctx, view, args)
	if err != nil {
		return nil, err
	}
	version := HarnessHoldVersion{RepoId: self.repo.repoId, Path: args.Path, Version: selected.Version}
	data, info, err := harnessHoldContent(ctx, self.hold.Repo(version.RepoId), version, selected.SignerSidecarId, selected.PushId, args.MaxByteCount)
	if errors.Is(err, ErrHarnessHoldUnavailable) {
		return nil, self.refused(err)
	}
	if err != nil {
		return nil, err
	}
	current, stillHeld, err := self.selection(ctx, view, args)
	if errors.Is(err, ErrHarnessHoldUnavailable) {
		return nil, err // visible has said why
	}
	if err != nil {
		return nil, self.refused(fmt.Errorf("the path was not listed again after the read: %w", err))
	}
	if stillHeld != held || selected.Version != current.Version || selected.SignerSidecarId != current.SignerSidecarId ||
		selected.PushId != current.PushId || ctx.Err() != nil {
		return nil, self.refused(errors.New("the path changed during the read"))
	}
	if n, err := out.Write(data); err != nil {
		return nil, err
	} else if n != len(data) {
		return nil, io.ErrShortWrite
	}
	info.Held = held
	info.ContainerRead = true
	return info, nil
}

// A queued version lacks a sealed push. The container sees only a
// committed version, even if a local writer still has pending bytes.
func (self *HarnessAgentRepo) ReadQueued(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	return self.ReadHead(ctx, args, out)
}

// An unmarked history never includes a held push or crosses a removal.
func (self *HarnessAgentRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	view, err := self.restricted(ctx)
	if err != nil {
		return nil, err
	}
	if view == nil {
		return self.repo.History(ctx, args)
	}
	if !harnessHoldMain(args) {
		return nil, ErrHarnessHoldUnavailable
	}
	return self.visible(ctx, view, args.Path, args.Version, true)
}

// Do not disclose a new filename whose only push is held. A fallback
// carries its own versioning, never the metadata of the newer push.
func (self *HarnessAgentRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	view, err := self.restricted(ctx)
	if err != nil {
		return nil, err
	}
	if view == nil {
		return self.repo.List(ctx, args)
	}
	if !harnessHoldMain(args) || args.Version != 0 {
		return nil, ErrHarnessHoldUnavailable
	}
	request := *args
	request.Fresh = true
	listing, err := self.repo.List(ctx, &request)
	if err != nil {
		return nil, err
	}
	if listing == nil || listing.Offline != nil {
		return nil, ErrHarnessHoldUnavailable
	}
	out := *listing
	out.Entries = nil
	for _, entry := range listing.Entries {
		if entry == nil {
			return nil, ErrHarnessHoldUnavailable
		}
		name := harnessEvsJoin(args.Path, string(entry.Name))
		selected, held, err := self.selection(ctx, view, &EvsReadArgs{Path: name})
		if errors.Is(err, ErrHarnessVersionHeld) || errors.Is(err, ErrEvsPathAbsent) {
			continue
		}
		if err != nil {
			return nil, err
		}
		kept := *entry
		kept.Held = held
		kept.Versioning = selected.Versioning
		out.Entries = append(out.Entries, &kept)
	}
	return &out, nil
}

// The index is a hint. Recheck every result against current versions
// before the caller gets even its path. Never mix two projections.
func (self *HarnessAgentRepo) FileNames(ctx context.Context, refName []byte, git bool) (*FileNames, error) {
	view, err := self.restricted(ctx)
	if err != nil {
		return nil, err
	}
	if view == nil {
		return self.repo.FileNames(ctx, refName, git)
	}
	if !harnessHoldMain(&EvsReadArgs{RefName: refName}) {
		return nil, ErrHarnessHoldUnavailable
	}
	names, err := self.repo.FileNames(ctx, refName, git)
	if err != nil {
		return nil, err
	}
	if names == nil || names.RepoId != self.repo.repoId {
		return nil, ErrHarnessHoldUnavailable
	}
	out := *names
	out.Files = nil
	for _, file := range names.Files {
		if file == nil || file.Version == 0 {
			continue
		}
		selected, _, err := self.selection(ctx, view, &EvsReadArgs{Path: file.Path, Version: file.Version})
		if err != nil || selected.SignerSidecarId != file.WriterId {
			continue
		}
		out.Files = append(out.Files, file)
	}
	return &out, nil
}

// The check each hit of an agent's search passes on a measured host. Nil
// on any other, whose agents see what the sidecar reads and its counts.
func (self *Sidecar) AgentSearchVisible() func(ctx context.Context, hit *SearchHitRef) bool {
	if self != nil && (self.settings == nil || self.settings.Harness == nil || self.settings.Harness.container == nil) {
		return nil
	}
	return self.agentSearchVisible
}

// Verify exact ref and version, not just the name, before a search
// snippet is emitted or receives a cursor id. Derived hits with no
// verifiable version stay out of the container.
func (self *Sidecar) agentSearchVisible(ctx context.Context, hit *SearchHitRef) bool {
	if self == nil || hit == nil {
		return false
	}
	client := self.EvsClient()
	if client == nil {
		return false
	}
	repo := self.HeldAgentRepo(client.Repo(hit.RepoId))
	if repo == nil {
		return false
	}
	view, err := repo.restricted(ctx)
	if err != nil {
		return false
	}
	if view == nil {
		return true
	}
	if hit.DocKind != int(IndexDocFile) || hit.Version == 0 || hit.RefName != "" && hit.RefName != "main" {
		return false
	}
	ref, err := repo.repo.RefIdOf(ctx, nil)
	if err != nil || ref != hit.RefId {
		return false
	}
	selected, _, err := repo.selection(ctx, view, &EvsReadArgs{Path: hit.Path, Version: hit.Version})
	return err == nil && selected.Version == hit.Version
}

// Subscription callbacks cannot carry a filtered history, so a
// reachable container must reissue its ordinary, verified reads.
func (self *HarnessAgentRepo) Subscribe(ctx context.Context, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	if view, err := self.restricted(ctx); err != nil || view != nil {
		return nil, ErrHarnessHoldUnavailable
	}
	return self.repo.Subscribe(ctx, args)
}

// Writes continue through the unmodified EVS authorization and run
// provenance checks. No version held back on read becomes a new base.
func (self *HarnessAgentRepo) Write(ctx context.Context, args *EvsWriteArgs) (*EvsWriteResult, error) {
	return self.repo.Write(ctx, args)
}

// See Write.
func (self *HarnessAgentRepo) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	return self.repo.WritePaths(ctx, args)
}

// See Write.
func (self *HarnessAgentRepo) WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	return self.repo.WriteAtTip(ctx, args)
}
