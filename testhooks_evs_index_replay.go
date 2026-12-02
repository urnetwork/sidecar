//go:build sidecar_testhooks && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One verified file-mode commit's index changes.
type SearchTestEvsReplayCommit struct {
	Version    uint64
	PushId     Id
	SignerId   Id
	SignedTime time.Time
	Flags      uint32
	Paths      map[string]protocol.EvsEntryKind
	Written    []*SearchTestEvsReplayFile
	Removed    []string
}

// One index file a verified commit wrote: its path and version, its plaintext as the verifying client read it, and
// its signed content hash.
type SearchTestEvsReplayFile struct {
	Path          string
	Version       uint64
	Plaintext     []byte
	ContentSha256 []byte
}

// Reads the current signed main-ref commit and its raw index files through the ordinary verifying client. Callers
// must observe each commit while it is current, before any versionless overwrite. previousPaths holds the prior
// verified index tree, including directories.
func ReadSearchTestEvsReplayCommit(ctx context.Context, repo *EvsRepo, expectedVersion uint64, previousPaths map[string]protocol.EvsEntryKind) (*SearchTestEvsReplayCommit, error) {
	refId, err := repo.RefIdOf(ctx, EvsMainRefName)
	if err != nil {
		return nil, err
	}
	head, err := repo.readHeadAlone(ctx, refId, true)
	if err != nil {
		return nil, err
	}
	if head.Version != expectedVersion || head.Head.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE {
		return nil, fmt.Errorf("verified file ref is at %d, expected %d", head.Version, expectedVersion)
	}
	history, err := repo.verifiedHistory(ctx, head)
	if err != nil {
		return nil, err
	}
	statement, ok := history.StatementAt(expectedVersion)
	if !ok || statement.Statement == nil {
		return nil, fmt.Errorf("no verified statement at ref version %d", expectedVersion)
	}
	payload, err := repo.pushContent(ctx, head, statement)
	if err != nil {
		return nil, err
	}
	signed := statement.Statement.Push
	pushId, err := IdFromBytes(signed.GetPushId())
	if err != nil {
		return nil, err
	}
	signerId, err := IdFromBytes(signed.GetSignerSidecarId())
	if err != nil {
		return nil, err
	}

	root := string(evsReservedIndexDirectory)
	paths, err := searchTestIndexPathsAt(ctx, repo, refId, root, expectedVersion)
	if err != nil {
		return nil, err
	}
	keys := newEvsReadKeys(repo)
	pathKey, err := keys.path(ctx, max(1, signed.GetPathEpoch()))
	if err != nil {
		return nil, err
	}
	rootTokens, err := EvsPathTokens(pathKey, [][]byte{[]byte(root)})
	if err != nil {
		return nil, err
	}
	current, err := searchTestIndexPathsByToken(pathKey, paths)
	if err != nil {
		return nil, err
	}
	previous, err := searchTestIndexPathsByToken(pathKey, previousPaths)
	if err != nil {
		return nil, err
	}
	manifest, err := keys.manifest(ctx, signed.GetGeneration())
	if err != nil {
		return nil, err
	}

	commit := &SearchTestEvsReplayCommit{
		Version: expectedVersion, PushId: pushId, SignerId: signerId,
		SignedTime: evsTime(signed.GetTimeMs()), Flags: signed.GetFlags(), Paths: paths,
	}
	written, removed := map[string]bool{}, map[string]bool{}
	for _, change := range payload.Changes {
		if !change.TokenPath.HasPrefix(rootTokens) {
			continue
		}
		token := string(change.TokenPath.Bytes())
		if !change.WritesEntry() {
			path, ok := previous[token]
			if !ok {
				return nil, errors.New("a signed index removal has no name in the previous verified tree")
			}
			if _, stands := paths[path]; stands {
				return nil, fmt.Errorf("signed removal of %s still stands at the head", path)
			}
			if previousPaths[path] == protocol.EvsEntryKind_EVS_ENTRY_FILE {
				commit.Removed = append(commit.Removed, path)
				removed[path] = true
			}
			continue
		}
		path, ok := current[token]
		if !ok {
			return nil, errors.New("a signed index entry has no name in the current verified tree")
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return nil, err
		}
		kind := protocol.EvsEntryKind(entry.GetKind())
		if kind != paths[path] {
			return nil, fmt.Errorf("%s's signed change and verified directory disagree on its kind", path)
		}
		if kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			continue
		}
		file, err := searchTestReadIndexReplayFile(ctx, repo, refId, commit, path, entry, manifest)
		if err != nil {
			return nil, err
		}
		commit.Written = append(commit.Written, file)
		written[path] = true
	}
	for path, kind := range paths {
		if kind == protocol.EvsEntryKind_EVS_ENTRY_FILE && previousPaths[path] != kind && !written[path] {
			return nil, fmt.Errorf("%s appeared without a signed index file write at %d", path, expectedVersion)
		}
	}
	for path, kind := range previousPaths {
		if kind == protocol.EvsEntryKind_EVS_ENTRY_FILE && paths[path] != kind && !removed[path] {
			return nil, fmt.Errorf("%s left the tree without a signed index removal at %d", path, expectedVersion)
		}
	}
	return commit, nil
}

// Every path of the index tree under root at version, each with its kind, read breadth first through the
// verifying client; a root that is not there yet is an empty tree.
func searchTestIndexPathsAt(ctx context.Context, repo *EvsRepo, refId Id, root string, version uint64) (map[string]protocol.EvsEntryKind, error) {
	paths := map[string]protocol.EvsEntryKind{}
	directories := []string{root}
	for index := 0; index < len(directories); index++ {
		path := directories[index]
		result, err := repo.List(ctx, &EvsReadArgs{RefId: &refId, Path: path, Fresh: true, IndexFiles: true})
		if path == root && errors.Is(err, ErrEvsPathAbsent) {
			return paths, nil
		}
		if err != nil {
			return nil, err
		}
		if result.HeadVersion != version {
			return nil, fmt.Errorf("index listing at head %d, expected %d", result.HeadVersion, version)
		}
		paths[path] = protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
		for _, entry := range result.Entries {
			child := path + "/" + string(entry.Name)
			paths[child] = entry.Kind
			switch entry.Kind {
			case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
				directories = append(directories, child)
			case protocol.EvsEntryKind_EVS_ENTRY_FILE:
			default:
				return nil, fmt.Errorf("unexpected entry kind %d under the index", entry.Kind)
			}
		}
	}
	return paths, nil
}

// The plain paths by their token paths under key, so a tokened index path names the path it stands for.
func searchTestIndexPathsByToken(key *EvsPathKey, paths map[string]protocol.EvsEntryKind) (map[string]string, error) {
	tokens := make(map[string]string, len(paths))
	for path := range paths {
		names, err := evsReadPathNames(path)
		if err != nil {
			return nil, err
		}
		tokenPath, err := EvsPathTokens(key, names)
		if err != nil {
			return nil, err
		}
		tokens[string(tokenPath.Bytes())] = path
	}
	return tokens, nil
}

// The index file at path as commit's entry opens it through the verifying client, refused where it opens under another
// commit or version; its content hash is the entry's signed one, which a format-2 entry always has.
func searchTestReadIndexReplayFile(ctx context.Context, repo *EvsRepo, refId Id, commit *SearchTestEvsReplayCommit, path string, entry *protocol.EvsEntryVersion, manifest *EvsManifestKey) (*SearchTestEvsReplayFile, error) {
	var fields *protocol.EvsSealedFields
	var err error
	if entry.GetVersioning() == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
		fields, err = EvsOpenFields(manifest, entry.GetSealedFields())
	} else {
		fields, err = EvsOpenFieldsFormat2(manifest, entry.GetSealedFields(), entry.GetVersioning())
	}
	if err != nil {
		return nil, fmt.Errorf("%s's signed entry fields: %w", path, err)
	}
	contentSha256 := fields.GetContentSha256()
	if entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) && len(contentSha256) != sha256.Size {
		return nil, fmt.Errorf("%s's format-2 entry lacks its signed content hash", path)
	}
	var plaintext bytes.Buffer
	info, err := repo.ReadVersion(ctx, &EvsReadArgs{
		RefId: &refId, Path: path, Version: entry.GetVersion(), Fresh: true,
	}, &plaintext)
	if err != nil {
		return nil, fmt.Errorf("%s version %d: %w", path, entry.GetVersion(), err)
	}
	if info.HeadVersion != commit.Version || info.CommitVersion != commit.Version || info.PushId != commit.PushId ||
		info.SignerSidecarId != commit.SignerId || info.Version != entry.GetVersion() {
		return nil, fmt.Errorf("%s did not open under its exact verified commit at %d", path, commit.Version)
	}
	return &SearchTestEvsReplayFile{
		Path: path, Version: entry.GetVersion(), Plaintext: plaintext.Bytes(), ContentSha256: bytes.Clone(contentSha256),
	}, nil
}
