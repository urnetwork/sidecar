//go:build !ios_extension && !sidecar_http

// Fresh EVS heads for the end check (§36.7). Replay through the bundled git verifier into a bounded,
// in-memory layer over the read-only scanner. A scan never fetches into the person's worktree.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The same listing, access and provenance checks as a git tool read.
type ThreadScanEvs func(ctx context.Context, remote *GitRemoteUrl) (*GitEvsArgs, error)

// A single replay's objects, reachable through the read-only GitObjectStore for the rest of this scan.
type threadReplayObjects struct {
	*GitObjectStore
	files *threadGitFileSystem
	left  int64
}

// A replay can refer to an object it already rebuilt.
func (self *threadReplayObjects) HasGitObject(oid EvsGitOid) bool {
	return self.files.replay[oid] != nil || self.GitObjectStore.HasGitObject(oid)
}

// Keep each new object once, up to the scan's cache bound. Never evict a parent while reconstructing its children.
func (self *threadReplayObjects) WriteGitObject(kind string, content []byte) (EvsGitOid, error) {
	oid := evsGitObjectOid(kind, content)
	if self.HasGitObject(oid) {
		return oid, nil
	}
	if int64(len(content)) > self.left {
		return EvsGitOid{}, ErrGitFileTooLarge
	}
	self.left -= int64(len(content))
	self.files.replay[oid] = &gitPackedObject{kind: kind, content: bytes.Clone(content)}
	return oid, nil
}

// A stream must fit before it is read.
func (self *threadReplayObjects) WriteGitObjectFrom(kind string, content io.Reader, size int64) (EvsGitOid, error) {
	if size < 0 || size > self.left {
		return EvsGitOid{}, ErrGitFileTooLarge
	}
	body, err := io.ReadAll(io.LimitReader(content, size))
	if err != nil {
		return EvsGitOid{}, err
	}
	if int64(len(body)) != size {
		return EvsGitOid{}, io.ErrUnexpectedEOF
	}
	return self.WriteGitObject(kind, body)
}

// Only a bundled repository's own state can name an EVS remote. Stock git's config names no connection.
func (self *threadScan) evsSnapshot(connect ThreadScanEvs) (*ThreadRemoteSnapshot, error) {
	content, err := gitReadFile(self.fileSystem, gitStateName, self.scan.Git.StateFileByteCount)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var state gitRepositoryState
	if json.Unmarshal(content, &state) != nil || state.Version != gitRepositoryStateVersion {
		return nil, ErrGitNoRepository
	}
	if state.Remote == "" || gitHostRemote(state.Remote) {
		// a scan dials no outside host: what the last fetch and push left says what the host has
		return nil, nil
	}
	remote, err := ParseGitRemoteUrl(state.Remote)
	if err != nil {
		return nil, err
	}
	ctx := self.ctx
	args, err := connect(ctx, remote)
	if err != nil {
		return nil, err
	}
	if args == nil || args.Evs == nil {
		return nil, ErrGitNotConnected
	}
	repo := args.Evs.Repo(remote.RepoId)
	listing, err := repo.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	if !listing.All || len(listing.Refs) > self.scan.BranchCount {
		return nil, ErrEvsReplyInvalid
	}
	gate := newGitFetchGate(args, remote.RepoId)
	self.fileSystem.replay = map[EvsGitOid]*gitPackedObject{}
	objects := &threadReplayObjects{GitObjectStore: self.objects, files: self.fileSystem, left: self.scan.PackCacheByteCount}
	replayer := newEvsGitReplayerWith(repo, objects, &evsGitReplayOptions{
		provenance: func(ctx context.Context, refId Id, statement *EvsVerifiedStatement, metadata *protocol.EvsSealedMetadata) error {
			return gate.see(ctx, refId, statement.Statement, metadata)
		},
	})
	defer replayer.release()
	fresh := &ThreadRemoteSnapshot{Heads: map[string]EvsGitOid{}}
	for _, summary := range listing.Refs {
		refId, err := IdFromBytes(summary.GetRefId())
		if err != nil {
			return nil, err
		}
		// A listing alone proves nothing. Verify the name, chain and replay of each ref.
		replayer.reading(args.Evs.pins.beginRead(remote.RepoId, refId))
		head, err := repo.pinnedHead(ctx, refId)
		if err != nil {
			return nil, err
		}
		if head.Version == 0 || head.Head.GetRefMode() != protocol.EvsRefMode_EVS_REF_GIT {
			continue
		}
		ref := replayer.ref(head)
		if err := replayer.replay(ctx, ref, head.Version); err != nil {
			return nil, err
		}
		if err := replayer.finish(ctx, ref); err != nil {
			return nil, err
		}
		// a branch stopped at a version that no reader takes has what stood before it, and the rest counts as not there
		if ref.tip == nil {
			continue
		}
		if len(ref.name) == 0 {
			ref.name, err = repo.prefixRefName(ctx, refId)
			if err != nil {
				return nil, err
			}
		}
		if named, err := repo.RefIdOf(ctx, ref.name); err != nil || named != refId {
			return nil, ErrEvsGitRef
		}
		if strings.HasPrefix(string(ref.name), GitTagPrefix) {
			fresh.Tags = append(fresh.Tags, *ref.tip)
		} else {
			fresh.Heads[string(ref.name)] = *ref.tip
		}
	}
	if err := replayer.finishSources(ctx); err != nil {
		return nil, err
	}
	return fresh, nil
}
