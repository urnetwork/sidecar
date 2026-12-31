//go:build !ios_extension && !sidecar_http

// A find reads a ref head, its manifest and the shards the manifest names, and for a git-mode ref the headers that say
// what of it ur/index holds.
// No content listing or file body is read. The authorization and path guard
// are those of the caller, both before selection and at delivery.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A single ref's readable names. Coverage is nonempty for a partial result.
type FileNames struct {
	HeadVersion uint64
	RepoId      Id
	RefId       Id
	Files       []*FileName
	Coverage    string
	// When this device last knew the names were current, as its person reads it. Empty while the ref's holder answers.
	OfflineSince string

	// A git ref's pushes that its index has not folded in yet, and the files whose last names they took away. Where they
	// made names too, one may be such a file's new name, which only the index says.
	unfolded *evsNamesSince
	leaving  map[Id]bool
}

// Whether a file that no name has now, known by its id and by the path it had, may stand under another: a push that the
// index has yet to fold in took its name away and made others.
func (self *FileNames) mayHaveMoved(fileId Id, path string) bool {
	return self.unfolded != nil && len(self.unfolded.created) != 0 && (self.leaving[fileId] || self.unfolded.gone(path))
}

// The manifest points directly to the shard paths. Feed those files alone
// to the regular view loader, including the signed settings and erasure set.
type fileNamesStore struct {
	*indexEvsStore
	refId  Id
	format *IndexFormatSettings
}

// Refuse mixed heads even if the two versions carry an identical manifest.
func (self *fileNamesStore) List(ctx context.Context, version uint64) (*indexListing, error) {
	paths := indexNewPaths(self.companion, indexRootNumber)
	listing, err := self.fileVersions(ctx, self.refId, []string{paths.settings(), indexErasureSetPath(self.companion), paths.namesManifest()})
	if err != nil {
		return nil, err
	}
	head := listing.head
	if head.version != version {
		return nil, errEvsIndexMoved
	}
	for _, file := range listing.files {
		if file.path != paths.namesManifest() {
			continue
		}
		data, err := self.Read(ctx, file)
		if err != nil {
			return nil, err
		}
		parsed, _ := indexParsePath(file.path, self.companion)
		checked, err := indexValidateFile(parsed, indexBytesFrames(data), file.contentSha256[:], self.format)
		if err != nil {
			return nil, err
		}
		names := []string{}
		for _, shard := range checked.message.(*protocol.IndexManifest).Shards {
			names = append(names, paths.namesShard(shard.N))
		}
		for batch := range slices.Chunk(names, DefaultEvsFormatSettings().ReadMaxPathCount) {
			shards, err := self.fileVersions(ctx, self.refId, batch)
			if err != nil {
				return nil, err
			}
			if shards.head.version != version || shards.head.chain != head.chain {
				return nil, errEvsIndexMoved
			}
			listing.files = append(listing.files, shards.files...)
		}
		if self.companion && 0 < self.repo.client.settings.NameCoverageBucketCount {
			rows, err := self.coverageFiles(ctx, head)
			if err != nil {
				return nil, err
			}
			listing.files = append(listing.files, rows...)
		}
	}
	return listing, nil
}

// The files whose headers say how much of a git-mode ref ur/index holds: each writer's newest slot in the newest
// buckets (EvsSettings.NameCoverageBucketCount), since a companion push says the horizon again. A file-mode ref's names commit with its pushes and need none.
// Each level of the directories is one read, however many writers a repo has.
func (self *fileNamesStore) coverageFiles(ctx context.Context, head *indexRefHead) ([]*indexFileVersion, error) {
	root := indexNewPaths(self.companion, indexRootNumber).root + "/b"
	buckets, err := self.children(ctx, head, []string{root})
	if err != nil {
		return nil, err
	}
	startDays := []uint32{}
	for _, bucket := range buckets {
		if startDay, err := strconv.ParseUint(strings.TrimPrefix(bucket, root+"/"), 10, 32); err == nil {
			startDays = append(startDays, uint32(startDay))
		}
	}
	slices.Sort(startDays)
	directories := []string{}
	for _, startDay := range startDays[max(0, len(startDays)-self.repo.client.settings.NameCoverageBucketCount):] {
		directories = append(directories, indexNewPaths(self.companion, indexRootNumber).bucket(startDay)+"/w")
	}
	// the writers' first digits, the writers, then their slots
	for range 3 {
		if directories, err = self.children(ctx, head, directories); err != nil {
			return nil, err
		}
	}
	newest := map[string]*indexFileVersion{}
	for batch := range slices.Chunk(directories, DefaultEvsFormatSettings().ReadMaxPathCount) {
		versions, err := self.fileVersions(ctx, self.refId, batch)
		if err != nil {
			return nil, err
		}
		if versions.head.version != head.version || versions.head.chain != head.chain {
			return nil, errEvsIndexMoved
		}
		for _, file := range versions.files {
			parsed, ok := indexParsePath(file.path, self.companion)
			if !ok || parsed.kind != indexPathSlot {
				continue
			}
			writer := path.Dir(file.path)
			if held := newest[writer]; held == nil || held.commitVersion < file.commitVersion {
				newest[writer] = file
			}
		}
	}
	return slices.Collect(maps.Values(newest)), nil
}

// The paths in directories at head, sorted; none of a directory that is not there.
func (self *fileNamesStore) children(ctx context.Context, head *indexRefHead, directories []string) ([]string, error) {
	children := []string{}
	for batch := range slices.Chunk(directories, DefaultEvsFormatSettings().ReadMaxPathCount) {
		listed, held, err := self.childPaths(ctx, self.refId, batch)
		if err != nil {
			return nil, err
		}
		if held.version != head.version || held.chain != head.chain {
			return nil, errEvsIndexMoved
		}
		children = append(children, listed...)
	}
	slices.Sort(children)
	return children, nil
}

// Only names from effective, verified reads under this exact pin and policy
// can supplement a ref that is offline or whose partition has not been built.
func (self *EvsRepo) heldFileNames(refId Id, reason string) (*FileNames, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	pins := self.client.pins
	pin, found, err := pins.Pin(self.repoId, refId)
	if err != nil {
		return nil, err
	}
	if !found {
		return &FileNames{Coverage: reason + ", no pin"}, nil
	}
	auth := state.Pin().GetChain()
	age := max(time.Duration(0), self.client.clock.Now().Sub(pin.PinnedAt)).Round(time.Second)
	if reason == "offline" {
		if cached := self.cachedFileNamesOf(pin, auth, self.readsEveryName(state)); cached != nil {
			cached.Coverage = fmt.Sprintf("offline, last pin %d (%s old)", pin.Version, age)
			cached.OfflineSince = fileAsOf(pin.PinnedAt, self.client.clock.Now())
			return cached, nil
		}
	}
	held := &FileNames{HeadVersion: pin.Version, RepoId: self.repoId, RefId: refId, Coverage: fmt.Sprintf("%s, last pin %d (%s old), verified reads only", reason, pin.Version, age)}
	if reason == "offline" {
		held.OfflineSince = fileAsOf(pin.PinnedAt, self.client.clock.Now()) + ", only the files opened here"
	}
	pins.stateLock.Lock()
	defer pins.stateLock.Unlock()
	if repo := pins.repoIdRepos[self.repoId]; repo != nil {
		for _, row := range repo.reads {
			observed := row.search
			if row.RefId != refId || observed == nil || observed.Head != pin.Version || observed.Chain != pin.Chain || !bytes.Equal(observed.AuthChain, auth) || !indexNameAllowed(row.Path) {
				continue
			}
			held.Files = append(held.Files, &FileName{Path: row.Path, Version: observed.Version, WriterId: observed.Signer, Kind: "file", ChangedSeconds: observed.TimeMs / 1000, Tainted: observed.Tainted, Outside: observed.Outside})
		}
	}
	return held, nil
}

// The network's policy moved while a ref's names were read under it, so the reading answers nothing.
var errFileNamesPolicyMoved = fmt.Errorf("%w: the policy moved during the read", ErrEvsIndexExcluded)

// A live general ref only. The index is never a bypass around a group's
// mail, an inbox, or the effective-read policy for a protected prefix.
// A reading that a push or a change of policy passed starts over from the policy and the head that stand then, at
// most EvsSettings.ReadReplacedRestartCount times. Nothing read before the change is answered.
func (self *EvsRepo) FileNames(ctx context.Context, refName []byte, git bool) (*FileNames, error) {
	for restartCount := 0; ; restartCount += 1 {
		before, err := self.client.verifier.config()
		if err != nil {
			return nil, err
		}
		auth := slices.Clone(before.Pin().GetChain())
		names, err := self.readFileNames(ctx, refName, git)
		if err == nil {
			after, configErr := self.client.verifier.config()
			if configErr != nil {
				return nil, configErr
			}
			if !bytes.Equal(auth, after.Pin().GetChain()) {
				names, err = nil, errFileNamesPolicyMoved
			}
		}
		if !errors.Is(err, errFileNamesPolicyMoved) && !errors.Is(err, errEvsIndexMoved) || self.client.settings.ReadReplacedRestartCount <= restartCount {
			return names, err
		}
	}
}

// One reading of FileNames, under one policy and one head.
func (self *EvsRepo) readFileNames(ctx context.Context, refName []byte, git bool) (*FileNames, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	auth := slices.Clone(state.Pin().GetChain())
	row, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || AclRepoIsInbox(row) {
		return nil, ErrEvsIndexExcluded
	}
	content := newIndexEvsStore(self, refName, false)
	refId, err := content.refId(ctx)
	if err != nil {
		return nil, err
	}
	head, err := content.Head(ctx)
	if harnessStoreAway(err) {
		return self.heldFileNames(refId, "offline")
	}
	if err != nil {
		return nil, err
	}
	contentVersion := head.version
	contentHead := head
	if len(row.GetPrefixRules()) > 0 {
		return self.heldFileNames(refId, "protected prefixes")
	}
	admin, err := self.indexAdmins()
	if err != nil {
		return nil, err
	}
	store := &fileNamesStore{indexEvsStore: content, refId: refId, format: DefaultIndexFormatSettings()}
	if git {
		store.indexEvsStore = newIndexEvsStore(self, nil, true)
		store.refId, err = store.indexEvsStore.refId(ctx)
		if err != nil {
			return nil, err
		}
		head, err = store.Head(ctx)
		if err != nil {
			return nil, err
		}
	}
	if held := self.heldNamesAt(refId, contentHead, store.refId, head, auth); held != nil {
		return held, nil
	}
	view, err := indexLoadView(ctx, &indexViewArgs{store: store, repoId: self.repoId, refId: store.refId, refVersion: head.version, repoKind: row.Kind, companion: git, isAdmin: admin, settings: store.format})
	if err != nil {
		return nil, err
	}
	if view.head.chain != head.chain || view.erasureSetUnreadable || view.newerFormat {
		return nil, ErrEvsIndexExcluded
	}
	key, err := self.client.args.Gkm.CurrentRepoKey(ctx, self.repoId)
	if err != nil {
		return nil, err
	}
	refKey, err := indexRefKey(key)
	if err != nil {
		return nil, err
	}
	if view.writeRoot().off() {
		// no writer keeps the partition, so the names come from the ref's own directories
		files, err := self.namesListed(ctx, refId, refKey, contentVersion)
		if errors.Is(err, ErrEvsOverlayBase) {
			return self.heldFileNames(refId, "index off")
		}
		if err != nil {
			return nil, err
		}
		if state, err = self.client.verifier.config(); err != nil {
			return nil, err
		}
		if !bytes.Equal(auth, state.Pin().GetChain()) {
			return nil, errFileNamesPolicyMoved
		}
		out := &FileNames{HeadVersion: contentVersion, RepoId: self.repoId, RefId: refId, Files: files}
		self.cacheFileNames(out, contentHead, store.refId, head, auth)
		return out, nil
	}
	_, names, err := view.readNames(ctx, refKey)
	if err != nil {
		return nil, err
	}
	after, covered := view.namesThrough(), (func(uint64, Id) bool)(nil)
	if git {
		// the companion commits on its own ref, and says in its rows what it holds of this one
		horizon, writers := indexCoverageRows(view.writeRoot(), refId)
		after = horizon
		covered = func(version uint64, signer Id) bool { return version <= writers[signer] }
	}
	since, err := self.namesSince(ctx, refId, refKey, after, contentVersion, covered)
	if err != nil {
		return nil, err
	}
	out := &FileNames{HeadVersion: contentVersion, RepoId: self.repoId, RefId: refId}
	if !since.complete {
		if view.writeRoot().namesManifestFile == nil {
			if out, err = self.heldFileNames(refId, "indexing"); err != nil {
				return nil, err
			}
		} else {
			out.Coverage = fmt.Sprintf("indexing, names through version %d and the newest pushes since", after)
		}
	}
	if git {
		out.unfolded, out.leaving = since, map[Id]bool{}
	}
	held := out.Files
	out.Files = nil
	for docKey, file := range names {
		if !git || indexNameKey(refKey, refId, file.Path) == docKey {
			held = append(held, file)
		}
	}
	changed := map[string]*FileName{}
	for _, file := range since.files {
		changed[file.Path] = file
	}
	for _, file := range held {
		current := changed[file.Path]
		switch {
		case since.gone(file.Path):
			if git {
				out.leaving[file.FileId] = true
			}
		case current == nil || current.Version <= file.Version:
			delete(changed, file.Path)
			out.Files = append(out.Files, file)
		default:
			row := *current
			row.FileId = since.identity(file, current)
			delete(changed, file.Path)
			out.Files = append(out.Files, &row)
		}
	}
	for _, file := range since.files {
		if changed[file.Path] != nil {
			out.Files = append(out.Files, file)
		}
	}
	// A policy change while fetching the manifest can revoke a prefix.
	// Never file the earlier complete view under the newer policy.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state, err = self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	if len(auth) == 0 {
		return nil, ErrEvsIndexExcluded
	}
	if !bytes.Equal(auth, state.Pin().GetChain()) {
		return nil, errFileNamesPolicyMoved
	}
	if since.complete {
		self.cacheFileNames(out, contentHead, store.refId, head, auth)
	}
	return out, nil
}

// What this device holds of a ref's names, without asking the store: for a find that has just met the store out of
// reach, so it waits for that once and not once a repo.
func (self *EvsRepo) HeldFileNames(ctx context.Context, refName []byte) (*FileNames, error) {
	row, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	if row.GetKind() != protocol.RepoKind_REPO_KIND_GENERAL || AclRepoIsInbox(row) {
		return nil, ErrEvsIndexExcluded
	}
	refId, err := newIndexEvsStore(self, refName, false).refId(ctx)
	if err != nil {
		return nil, err
	}
	return self.heldFileNames(refId, "offline")
}

// A caller must supply both the authenticated repo handle and its path guard.
type FileFindRepo struct {
	// Which repo it is, for FileFindInPlaces.
	RepoId Id
	Remote EvsRepoRemote
	// The same repo by its network's canonical id (EvsRepoIdUrl), which a path may name it by; empty for none.
	IdUrl string
	Names func(context.Context, []byte, bool) (*FileNames, error)
	// The names this device holds, for a store known to be out of reach. Nil asks the store again.
	Held func(context.Context, []byte) (*FileNames, error)
	// Whether the repo may be read at all, for the empty name, asked before its names are read and again after, and
	// whether a name of it may be shown.
	Allow func(string) bool
	// Says where the device lacks the ref's names, "on this phone", and notes that a find named the ref. Nil on a
	// device that keeps every name.
	Away     func(context.Context, []byte) string
	Searched func(context.Context, []byte)
	// What a result's path starts with in place of the address (FileFindInPlaces), "" for the address.
	shown string
}

// What the path of the repo's file starts with, before a /, and where it is written otherwise, with it: the addresses are
// known beside the name that the tools have, since a person's words and older ones have them.
func (self *FileFindRepo) roots(ref string) (root string, otherRoots []string) {
	branch := ""
	if ref != "" {
		branch = "@" + ref
	}
	if self.shown == "" {
		return self.Remote.Url + branch, nil
	}
	for _, address := range []string{self.Remote.Url, self.IdUrl} {
		if other := address + branch + "/"; address != "" && !slices.Contains(otherRoots, other) {
			otherRoots = append(otherRoots, other)
		}
	}
	return self.shown + branch, otherRoots
}

// Select a path only under a supplied canonical remote. A missing or refused
// remote never reveals which component of the address was recognized. What was
// not searched is said in the lines, and of names put away in the last value too.
func fileRepoSets(ctx context.Context, args FileFindArgs, repos []*FileFindRepo) ([]*fileNameSet, []string, *FileReposAway, error) {
	sets := []*fileNameSet{}
	coverage := []string{}
	offline := []string{}
	repos = slices.DeleteFunc(slices.Clone(repos), func(repo *FileFindRepo) bool {
		return repo.Remote.Url == "" || repo.Names == nil || repo.Allow == nil || !repo.Allow("")
	})
	// Asked of every repo before any is read. Reading one can put another away on a full device, and that one is no repo
	// the person asked for with Search more.
	notHeld := map[*FileFindRepo]string{}
	for _, repo := range repos {
		if repo.Away == nil || args.Path != "" {
			continue
		}
		if where := repo.Away(ctx, nil); where != "" {
			notHeld[repo] = where
		}
	}
	awayCount, awayWhere := 0, ""
	selected := false
	for _, repo := range repos {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		remote := repo.Remote.Url
		var ref []byte
		prefix := ""
		if args.Path != "" {
			root, rest, ok := cutEvsRepoUrl(args.Path, repo.Remote.Url, repo.IdUrl)
			if !ok {
				continue
			}
			remote = root
			if named, ok := strings.CutPrefix(rest, "@"); ok {
				branch, inside, _ := strings.Cut(named, "/")
				if branch == "" || !indexNameAllowed(branch) {
					return nil, nil, nil, errHarnessEvsPath
				}
				ref = []byte(branch)
				remote += "@" + branch
				rest = "/" + inside
			}
			if rest != "" && !strings.HasPrefix(rest, "/") {
				continue
			}
			prefix = strings.Trim(strings.TrimPrefix(rest, "/"), "/")
			if prefix != "" && !indexNameAllowed(prefix) {
				return nil, nil, nil, errHarnessEvsPath
			}
		}
		selected = true
		otherRoots := []string{}
		if repo.shown != "" {
			remote, otherRoots = repo.roots(string(ref))
		}
		if where := notHeld[repo]; where != "" && !args.More {
			awayCount, awayWhere = awayCount+1, where
			continue
		} else if (where != "" || args.Path != "" || repo.Away == nil) && repo.Searched != nil {
			repo.Searched(ctx, ref)
		}
		var snapshot *FileNames
		var err error
		if 0 < len(offline) && repo.Held != nil {
			// every repo of a network is on the one store
			snapshot, err = repo.Held(ctx, ref)
		} else {
			snapshot, err = repo.Names(ctx, ref, repo.Remote.RefMode == "git")
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil, nil, nil, ctx.Err()
			}
			if args.Path != "" {
				return nil, nil, nil, harnessEvsError(err)
			}
			coverage = append(coverage, "A repo was unavailable")
			continue
		}
		if snapshot.OfflineSince != "" {
			offline = append(offline, remote+" as of "+snapshot.OfflineSince)
		} else if snapshot.Coverage != "" {
			coverage = append(coverage, snapshot.Coverage)
		}
		if !repo.Allow("") {
			// the policy changed while the names were read
			coverage = append(coverage, "A repo was unavailable")
			continue
		}
		under := prefix
		rows := []*fileCandidate{}
		for _, file := range snapshot.Files {
			if !indexNameAllowed(file.Path) || prefix != "" && file.Path != prefix && !strings.HasPrefix(file.Path, prefix+"/") || !repo.Allow(file.Path) {
				continue
			}
			if file.Path == prefix && file.Kind != "folder" {
				// The path names one file, which a find for it answers by its whole name.
				under = ""
			}
			rows = append(rows, &fileCandidate{file: file, folded: fileFoldName(file.Path), repo: repo})
		}
		set := newFileNameSet(fileScope{where: 1, repoId: snapshot.RepoId, refId: snapshot.RefId}, remote+"/", rows...)
		set.otherRoots = otherRoots
		if under != "" {
			set.under, set.prefix = under, set.prefix+under+"/"
		}
		sets = append(sets, set)
	}
	if !selected && args.Path != "" {
		return nil, nil, nil, errHarnessDesignNotAllowed
	}
	away := newFileReposAway(awayCount, awayWhere)
	if away != nil {
		coverage = append(coverage, away.Line)
	}
	if 0 < len(offline) {
		slices.Sort(offline)
		coverage = append([]string{fileOfflinePrefix + strings.Join(offline, ", ")}, coverage...)
	}
	return sets, coverage, away, nil
}

// Whether err says that a caller may not read what it searches, for one that has its own words for that.
func IsFileFindRefused(err error) bool {
	return errors.Is(err, errHarnessDesignNotAllowed)
}

// Shared terminal, device and external-harness entry point.
func FindRepoFiles(ctx context.Context, args FileFindArgs, repos []*FileFindRepo, now time.Time, tainted bool) (*FileFindResult, error) {
	if args.Untrusted == "include" && !tainted {
		return nil, errHarnessDesignNotAllowed
	}
	sets, coverage, away, err := fileRepoSets(ctx, args, repos)
	if err != nil {
		return nil, err
	}
	out, err := findFileNames(ctx, args, DefaultFileFindSettings(), now, sets, &fileFindAccess{untrusted: tainted})
	if err != nil {
		return nil, err
	}
	out.Coverage, out.Away = coverage, away
	if args.Near && len(out.Files) == 0 {
		out.Near = nearFileNames(ctx, args, DefaultFileFindSettings(), now, sets)
	}
	return out, nil
}

// A repo whose names a device may have put away (file_names_cache.go).
type fileNamesHolder interface {
	NamesAway(ctx context.Context, refName []byte) string
	NamesSearched(ctx context.Context, refName []byte)
	HeldFileNames(ctx context.Context, refName []byte) (*FileNames, error)
}

// Re-evaluate access to each result after opening its partition.
func harnessFindRepos(ctx context.Context, network harnessDesignNetwork, clock Clock) []*FileFindRepo {
	kinds := map[Id]protocol.RepoKind{}
	for _, id := range network.RepoIds() {
		if network.RepoKind(id) == protocol.RepoKind_REPO_KIND_GENERAL && harnessDesignAllow(network, clock.Now(), harnessDesignRepoAccess(id, protocol.AclAction_ACL_ACTION_READ)) == nil {
			kinds[id] = protocol.RepoKind_REPO_KIND_GENERAL
		}
	}
	repos := []*FileFindRepo{}
	for id, remote := range network.EvsRepoRemotes(kinds) {
		repo, err := harnessReadRepoOf(ctx, network, id)
		reader, ok := repo.(fileNamesSource)
		if err != nil || !ok || kinds[id] != protocol.RepoKind_REPO_KIND_GENERAL {
			continue
		}
		found := &FileFindRepo{RepoId: id, Remote: remote, IdUrl: EvsRepoIdUrl(network.Identity(), id), Names: reader.FileNames, Allow: func(name string) bool {
			if name != "" {
				// the grant is of the whole repo, so it is asked once a reading and not once a name
				return harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, id, harnessRepoRead, name)}) == nil
			}
			return harnessGuard([]harnessGuardTarget{harnessEvsTarget(ctx, network, id, harnessRepoName, name)}) == nil && harnessDesignAllow(network, clock.Now(), harnessDesignRepoAccess(id, protocol.AclAction_ACL_ACTION_READ)) == nil
		}}
		if held, ok := reader.(fileNamesHolder); ok {
			found.Away, found.Searched, found.Held = held.NamesAway, held.NamesSearched, held.HeldFileNames
		}
		repos = append(repos, found)
	}
	return repos
}

// The agent's file listing uses exactly the same network as its evs_read.
func (self *harnessFindTool) repoNames(ctx context.Context, args FileFindArgs) ([]*fileNameSet, []string, error) {
	_, network, err := harnessDesignCall(ctx, self.harness)
	if err != nil {
		return nil, nil, err
	}
	repos := harnessFindRepos(ctx, network, self.harness.clock)
	if err := FileFindInPlaces(harnessPlacesOf(ctx, network, self.harness.clock.Now()), &args, repos, false); err != nil {
		return nil, nil, err
	}
	sets, coverage, _, err := fileRepoSets(ctx, args, repos)
	return sets, coverage, err
}

// A person's search uses the same standing policy and credential filter as
// an agent's. Trusted by default, an untrusted search needs the caller's gate.
func (self *Sidecar) FindFiles(ctx context.Context, args FileFindArgs, taint func(context.Context) error) (*FileFindResult, error) {
	if args.Untrusted == "include" {
		if taint == nil {
			return nil, errHarnessDesignNotAllowed
		}
		if err := taint(ctx); err != nil {
			return nil, err
		}
	}
	network := &harnessSidecarNetwork{sidecar: self}
	matcher, err := network.SecretMatcher()
	if err != nil {
		return nil, err
	}
	repos := harnessFindRepos(ctx, network, self.clock)
	if places := harnessPlacesOf(ctx, network, self.clock.Now()); args.places {
		err = FileFindInPlaces(places, &args, repos, false)
	} else {
		err = args.findPlace(places, false)
	}
	if err != nil {
		return nil, err
	}
	out, err := self.findFiles(ctx, args, repos, self.fileNow(), args.Untrusted == "include", true)
	if err != nil {
		return nil, err
	}
	if matcher([]byte(out.Near)) {
		out.Near = ""
	}
	for _, match := range slices.Concat(out.Files, out.Deleted) {
		if matcher([]byte(match.Path)) || matcher([]byte(match.Why)) {
			return nil, errHarnessDesignNotAllowed
		}
	}
	return out, nil
}

// The time by which a find and a card tell days: the Harness's, whose sessions they tell of. It is the device's own
// unless a test gave the Harness a clock (HarnessSettings.SetClockForTest).
func (self *Sidecar) fileNow() time.Time {
	if self.settings != nil && self.settings.Harness != nil && self.settings.Harness.clock != nil {
		return self.settings.Harness.clock.Now()
	}
	return self.clock.Now()
}

// Supply the bundled rg walker without exposing any other ref or opening
// a file body. The caller applies its own path guard before every visit.
func (self *EvsRepo) RgFileNames(ctx context.Context, ref []byte, git bool, visit func(name, kind string, version uint64, untrusted, ignored bool)) (Id, uint64, string, error) {
	held, err := self.FileNames(ctx, ref, git)
	if err != nil {
		return Id{}, 0, "", err
	}
	for _, file := range held.Files {
		if err := ctx.Err(); err != nil {
			return Id{}, 0, "", err
		}
		visit(file.Path, file.Kind, file.Version, file.Tainted || file.Outside, file.Ignored)
	}
	return held.RefId, held.HeadVersion, held.Coverage, nil
}
