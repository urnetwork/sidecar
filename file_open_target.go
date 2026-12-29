//go:build !ios_extension && !sidecar_http

// Open the exact authorized name or the same identity carried over a
// rename. Text or history never extends a caller's authority.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// A target that was checked against the current enrollment. Each operation
// rechecks authority. Save holds only the precise version the person saw.
type fileOpenTarget interface {
	read(ctx context.Context, name string) (*fileEditorVersion, error)
	save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error)
}

// A mounted folder that its last scan did not reach, as one on a disk that is out, or that is not scanned yet. It refuses
// as any path without access does, and says nothing of the access itself.
var errFileFolderUnscanned = fmt.Errorf("%w: the folder is not scanned", fs.ErrPermission)

// Native hosts resolve only mounted folders and their own workspaces.
var fileLocalOpen func(*Sidecar, string, *FileEditorSettings) (fileOpenTarget, error)

// A general EVS file. A branch is resolved as an opaque ref name, never
// as a directory that can redirect to a second authority.
type fileEvsTarget struct {
	sidecar  *Sidecar
	settings *FileEditorSettings
	device   Id
	repoId   Id
	remote   string
	ref      string
	git      bool
}

// A catalog remote must match a whole authority. Never accept a path in
// a mailbox, a record stream or one of the repo's own internal folders.
func (self *Sidecar) fileTarget(agentId, name string, settings *FileEditorSettings) (fileOpenTarget, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, errHarnessDesignNotAllowed
	}
	network := &harnessSidecarNetwork{sidecar: self}
	match, err := network.SecretMatcher()
	if err != nil || match([]byte(name)) {
		return nil, errHarnessDesignNotAllowed
	}
	if !strings.HasPrefix(name, gitRemoteScheme) {
		// a session's own names are relative to its workspace, and a folder's file has the same name in each session
		if agentId != "" && !fileNameRooted(name) {
			return self.fileWorkspace(agentId, settings)
		}
		if fileLocalOpen == nil {
			return nil, errHarnessDesignNotAllowed
		}
		return fileLocalOpen(self, name, settings)
	}
	kinds := map[Id]protocol.RepoKind{}
	for _, id := range network.RepoIds() {
		if network.RepoKind(id) == protocol.RepoKind_REPO_KIND_GENERAL {
			kinds[id] = protocol.RepoKind_REPO_KIND_GENERAL
		}
	}
	for id, remote := range network.EvsRepoRemotes(kinds) {
		prefix, suffix, ok := cutEvsRepoUrl(name, remote.Url, EvsRepoIdUrl(identity, id))
		if !ok || kinds[id] != protocol.RepoKind_REPO_KIND_GENERAL {
			continue
		}
		var ref string
		if named, ok := strings.CutPrefix(suffix, "@"); ok {
			namedRef, relative, slash := strings.Cut(named, "/")
			if !slash || !indexNameAllowed(namedRef) {
				return nil, errHarnessDesignNotAllowed
			}
			ref = namedRef
			prefix += "@" + ref
			suffix = "/" + relative
		}
		relative, ok := strings.CutPrefix(suffix, "/")
		if !ok || !indexNameAllowed(relative) {
			continue
		}
		target := &fileEvsTarget{sidecar: self, settings: settings, device: identity.SidecarId, repoId: id, remote: prefix, ref: ref, git: remote.RefMode == "git"}
		return target, nil
	}
	return nil, errHarnessDesignNotAllowed
}

// The address of a file that is named by its path under /evs, as a message or a person writes it (evs_repo_named.go). Any
// other name stays, and so does one that is no repo's.
func (self *Sidecar) fileAddress(ctx context.Context, name string) string {
	if strings.HasPrefix(name, gitRemoteScheme) || !isEvsPlaceText(name) {
		return name
	}
	place, err := harnessPlacesOf(ctx, &harnessSidecarNetwork{sidecar: self}, self.clock.Now()).Place("", name)
	if err != nil || place.RepoId == (Id{}) {
		return name
	}
	address := EvsRepoIdUrl(self.Identity(), place.RepoId)
	if place.Ref != "" {
		address += "@" + place.Ref
	}
	if place.Path != "" {
		address += "/" + place.Path
	}
	return address
}

// The ref the store reads and writes: nil for an address without one, which is the main ref. An empty name is no ref.
func (self *fileEvsTarget) refName() []byte {
	if self.ref == "" {
		return nil
	}
	return []byte(self.ref)
}

// Check the action and the path as the corresponding file operation would.
func (self *fileEvsTarget) authorize(ctx context.Context, name string, write bool) (*EvsRepo, string, error) {
	relative, ok := strings.CutPrefix(name, self.remote+"/")
	identity := self.sidecar.Identity()
	if !ok || !indexNameAllowed(relative) || identity == nil || identity.SidecarId != self.device {
		return nil, "", errHarnessDesignNotAllowed
	}
	network := &harnessSidecarNetwork{sidecar: self.sidecar}
	if network.RepoKind(self.repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil, "", errHarnessDesignNotAllowed
	}
	action, operation := protocol.AclAction_ACL_ACTION_READ, harnessRepoRead
	if write {
		if self.git {
			return nil, "", ErrFileEditorReadOnly
		}
		action, operation = protocol.AclAction_ACL_ACTION_WRITE, harnessRepoWrite
	}
	if err := harnessDesignAllow(network, self.sidecar.clock.Now(), harnessDesignRepoAccess(self.repoId, action)); err != nil {
		return nil, "", err
	}
	target := harnessEvsTarget(ctx, network, self.repoId, operation, relative)
	if self.ref != "" {
		target.Ref = self.ref
	}
	if err := harnessGuard([]harnessGuardTarget{target}); err != nil {
		return nil, "", err
	}
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, "", ErrFileHostAway
	}
	return client.Repo(self.repoId), relative, nil
}

// A store that can't be reached, a holder's device or the hosted one, can leave a waiting checkpoint. A refusal of the
// store's own cannot.
func fileEvsEditError(err error) error {
	var conflict *EvsPathConflictError
	switch {
	case harnessStoreAway(err):
		return ErrFileHostAway
	case errors.Is(err, ErrEvsPathMoved), errors.As(err, &conflict):
		return ErrFileVersionChanged
	default:
		return err
	}
}

// Bind a card and its bytes to the same verified head. Never disclose the
// name, digest or author of a target which fails the post-read check.
func (self *fileEvsTarget) read(ctx context.Context, name string) (*fileEditorVersion, error) {
	repo, relative, err := self.authorize(ctx, name, false)
	if err != nil {
		return nil, err
	}
	ref := self.refName()
	names, err := repo.FileNames(ctx, ref, self.git)
	if err != nil {
		return nil, fileEvsEditError(err)
	}
	for _, file := range names.Files {
		if file.Path != relative || file.Kind != "file" || file.FileId == (Id{}) {
			continue
		}
		if _, _, err := self.authorize(ctx, name, false); err != nil {
			return nil, err
		}
		link := &protocol.FileLink{Kind: 7, Who: 1, Where: 1, Path: relative, Written: relative, FileId: file.FileId.Bytes(), RepoId: self.repoId.Bytes(), RefId: names.RefId.Bytes(), Version: file.Version}
		held := &fileEditorVersion{path: name, link: link, location: self.remote, size: file.Size, changedSeconds: file.ChangedSeconds, signerId: file.WriterId, writer: self.sidecar.fileWriter(ctx, file.WriterId, nil)}
		if file.Size > uint64(self.settings.ReadByteCount) {
			held.viewOnly = fileTooLargeReason
			return held, nil
		}
		out := &fileBoundedContent{limit: self.settings.ReadByteCount}
		out.buffer.Grow(int(file.Size))
		info, err := repo.ReadHead(ctx, &EvsReadArgs{RefName: ref, Path: relative, Fresh: true, MaxByteCount: int64(self.settings.ReadByteCount), NoWait: true, Provenance: true}, out)
		if err != nil {
			return nil, fileEvsEditError(err)
		}
		if info == nil || info.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || info.Mode == 0o120000 || info.RefId != names.RefId || info.Version != file.Version || info.HeadVersion != names.HeadVersion || info.Size != uint64(out.buffer.Len()) {
			return nil, ErrFileVersionChanged
		}
		if _, _, err := self.authorize(ctx, name, false); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(out.buffer.Bytes())
		link.Sha256 = sum[:]
		held.token, held.data, held.size = fileVersionToken(link), out.buffer.Bytes(), info.Size
		held.pushId, held.signerId = info.PushId, info.SignerSidecarId
		held.byAgent = info.Provenance != nil && info.Provenance.AgentId != nil
		held.changedSeconds, held.writer = info.Time.Unix(), self.sidecar.fileWriter(ctx, info.SignerSidecarId, info.Provenance)
		if self.git {
			held.viewOnly = "Read only"
		}
		return held, nil
	}
	if names.Coverage != "" {
		return nil, ErrFileHostAway
	}
	return nil, errHarnessDesignNotAllowed
}

// A copy is create-only. A save is held to the caller's exact version, by
// the push that made it: after an import the store may hold another
// device's version of the same number.
func (self *fileEvsTarget) write(base *fileEditorVersion, relative string, content []byte) (*EvsPathWrite, error) {
	write := &EvsPathWrite{Path: relative, Content: bytes.NewReader(content)}
	if base.token == "" {
		write.IfVersion = new(uint64)
		return write, nil
	}
	if base.link == nil || base.link.Version == 0 || base.link.Path != relative || !bytes.Equal(base.link.RepoId, self.repoId[:]) || fileVersionToken(base.link) != base.token {
		return nil, ErrFileVersionChanged
	}
	version := base.link.Version
	write.IfBaseVersion, write.IfPushId = &version, evsNamedPush(base.pushId)
	return write, nil
}

// The write goes without the Community queue substituting a later,
// unrelated one.
func (self *fileEvsTarget) save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error) {
	repo, relative, err := self.authorize(ctx, base.path, true)
	if err != nil {
		return nil, err
	}
	if self.settings.refusal(base.path, content) != "" {
		return nil, ErrFileEditorReadOnly
	}
	write, err := self.write(base, relative, content)
	if err != nil {
		return nil, err
	}
	result, err := repo.WritePaths(withEvsWriteKept(ctx), &EvsWritePathsArgs{RefName: self.refName(), Writes: []*EvsPathWrite{write}, saves: true, insists: true})
	if err != nil {
		return nil, fileEvsEditError(err)
	}
	latest, err := self.read(ctx, base.path)
	if err != nil {
		return nil, err
	}
	if result == nil || len(result.PathVersions) != 1 || latest.link.Version != result.PathVersions[0] || !bytes.Equal(latest.data, content) {
		return nil, ErrFileVersionChanged
	}
	return latest, nil
}
