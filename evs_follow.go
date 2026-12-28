//go:build !ios_extension && !sidecar_http

// Following a folder of a repo's main ref by its files' names (DESIGN-COMPUTE.md §58.5.1; CO-199; WASM-15). A change of
// Subscribe's says which of the subscribed paths a push touched. This says which files the push created, wrote and
// removed, in repos of either mode.
//
//	names    a push names what it changed by tokens alone. They are opened from the folder's own listing, taken as it is
//	         begun, and from the rows of each push that creates something, so a file that is gone still has its name
//	folders  are no changes of their own. A folder that is removed with what is in it is told as each file that was known
//	         there, and a rename as a removal and a creation
//	since    a point of the log: a version, the chain value there, and how many changes of the push after it were handled,
//	         for a program that stopped in the middle of one. The program keeps it as text and may have made it up, so one
//	         that the pinned log doesn't hold is answered as a rescan, and never raises an alarm
//	rescan   which files changed can't be said: a push in parts, one whose record is gone, a removed file whose name nobody
//	         told, a removed folder that was listed only after that, a deleted ref, or a log too far on. The caller lists
//	         the folder again
//	passed   a push that moves the path epoch, the search index's files, and what this device ignores by the repo's
//	         prefix rules
//
// A push that didn't change the folder costs no read: the statement says which tokens it touched.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// the most pushes that one read names the changes of, past which it is a rescan
	evsFollowPushCount = 1024
	// the folders that are listed as it begins, the widest first; one past them is listed once something changes in it
	evsFollowFolderCount = 1024
)

var (
	// a point that isn't written as one
	ErrEvsFollowSince = errors.New("evs: not a point to follow from")
	// what is followed is a file
	ErrEvsFollowFile = errors.New("evs: a file, which isn't followed by itself")
)

// What FollowFolder follows, and from where.
type EvsFollowArgs struct {
	// raw names joined by /, "" for the whole ref
	Folder string
	// an earlier change's Since, to go on after it, "" for from now on
	Since string
	// whether a push is passed over, by its signer and its version of the ref, nil for none
	Skip func(signerSidecarId Id, version uint64) bool
}

// What happened to a file.
type EvsFolderOp int

const (
	EvsFolderCreated EvsFolderOp = iota + 1
	EvsFolderWritten
	EvsFolderRemoved
)

// One changed file.
type EvsFolderChange struct {
	Op EvsFolderOp
	// below the folder
	Path string
	// where to go on after this change
	Since           string
	SignerSidecarId Id
	// the version of the ref that the push made
	Version uint64
	// of the push, nil where it isn't known, as EvsFileInfo's
	Provenance *EvsPushProvenance
}

// What Next answers.
type EvsFolderChanges struct {
	// in the order of the log, and by path within a push
	Changes []*EvsFolderChange
	// what changed after Changes can't be named, up to Since
	Rescan bool
	Since  string
}

// A folder that is followed. Next is for one goroutine.
type EvsFolderFollower interface {
	// says that Next may have something. It keeps one signal while nobody listens
	Changed() <-chan struct{}
	// What changed since the last call. With an error it is what was read before that, and the next call goes on from there.
	Next(ctx context.Context) (*EvsFolderChanges, error)
	Close()
}

// A point of a ref's log.
type evsLogPoint struct {
	version uint64
	chain   [sha256.Size]byte
	// the changes of the push at version+1 that were handled already
	handled int
}

// The text that a program keeps.
func (self *evsLogPoint) String() string {
	text := strconv.FormatUint(self.version, 10) + "-" + hex.EncodeToString(self.chain[:])
	if self.handled != 0 {
		text += "-" + strconv.Itoa(self.handled)
	}
	return text
}

// Reads what String wrote. ErrEvsFollowSince for any other text.
func parseEvsLogPoint(text string) (*evsLogPoint, error) {
	parts := strings.Split(text, "-")
	if len(parts) != 2 && len(parts) != 3 {
		return nil, ErrEvsFollowSince
	}
	version, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsFollowSince, err)
	}
	chainBytes, err := hex.DecodeString(parts[1])
	if err != nil || len(chainBytes) != sha256.Size {
		return nil, ErrEvsFollowSince
	}
	point := &evsLogPoint{version: version, chain: [sha256.Size]byte(chainBytes)}
	if len(parts) == 3 {
		if point.handled, err = strconv.Atoi(parts[2]); err != nil || point.handled < 1 {
			return nil, ErrEvsFollowSince
		}
	}
	return point, nil
}

// The follower of a real repo.
type evsFolderFollower struct {
	repo   *EvsRepo
	refId  Id
	folder string
	names  [][]byte
	skip   func(signerSidecarId Id, version uint64) bool

	subscription *EvsSubscription
	changed      chan struct{}

	// through where the log was read
	point *evsLogPoint
	// what is known of the folder's names, nil until it is listed
	tree *evsFolderTree
	// evsFollowPushCount, or a test's
	pushCount uint64
}

var _ EvsFolderFollower = (*evsFolderFollower)(nil)

// Follows a folder of main and everything under it. A folder that isn't there yet is followed too.
func (self *EvsRepo) FollowFolder(ctx context.Context, args *EvsFollowArgs) (EvsFolderFollower, error) {
	follower := &evsFolderFollower{repo: self, folder: args.Folder, skip: args.Skip, changed: make(chan struct{}, 1), pushCount: evsFollowPushCount}
	var err error
	if args.Since != "" {
		if follower.point, err = parseEvsLogPoint(args.Since); err != nil {
			return nil, err
		}
	}
	if follower.refId, err = self.resolveRefId(ctx, nil, nil); err != nil {
		return nil, err
	}
	paths := []string{}
	if args.Folder != "" {
		if follower.names, err = evsPathNames(args.Folder); err != nil {
			return nil, err
		}
		paths = append(paths, args.Folder)
		row, _, err := self.lookup(ctx, follower.refId, args.Folder)
		if err != nil && !evsDeliveryRetries(err, true) {
			return nil, err
		}
		if err == nil && row != nil && row.kind == protocol.EvsEntryKind_EVS_ENTRY_FILE {
			return nil, ErrEvsFollowFile
		}
	}
	// before the point is taken, so nothing falls between the two
	follower.subscription, err = self.Subscribe(ctx, &EvsSubscribeArgs{RefId: &follower.refId, Paths: paths, Changes: func(*EvsRepoChange) { follower.signal() }})
	if err != nil {
		return nil, err
	}
	if follower.point == nil {
		if follower.point, err = follower.now(ctx); err != nil {
			follower.Close()
			return nil, err
		}
	} else {
		follower.signal()
	}
	// what can't be listed yet is listed at the first change
	_ = follower.list(ctx)
	return follower, nil
}

// The log's end, and while the storage is away what this device knows of it.
func (self *evsFolderFollower) now(ctx context.Context) (*evsLogPoint, error) {
	if _, err := self.repo.readHeadAlone(ctx, self.refId, true); err != nil {
		if _, away := EvsHolderOfflineOf(err); !away {
			return nil, err
		}
		if _, ok, pinErr := self.repo.client.pins.Pin(self.repo.repoId, self.refId); pinErr != nil || !ok {
			return nil, err
		}
	}
	return self.pinned()
}

// Through where this device verified the log.
func (self *evsFolderFollower) pinned() (*evsLogPoint, error) {
	pin, ok, err := self.repo.client.pins.Pin(self.repo.repoId, self.refId)
	if err != nil {
		return nil, err
	}
	if !ok {
		return &evsLogPoint{chain: EvsChainStart(self.repo.repoId, self.refId)}, nil
	}
	return &evsLogPoint{version: pin.Version, chain: pin.Chain}, nil
}

// Says that Next may have something. It never blocks, as a subscription's callback must not.
func (self *evsFolderFollower) signal() {
	select {
	case self.changed <- struct{}{}:
	default:
	}
}

// See EvsFolderFollower.
func (self *evsFolderFollower) Changed() <-chan struct{} {
	return self.changed
}

// See EvsFolderFollower.
func (self *evsFolderFollower) Close() {
	self.subscription.Close()
}

// See EvsFolderFollower.
func (self *evsFolderFollower) Next(ctx context.Context) (*EvsFolderChanges, error) {
	told := &EvsFolderChanges{Since: self.point.String()}
	head, err := self.repo.readHeadAlone(ctx, self.refId, false)
	if err != nil {
		return told, err
	}
	through, err := self.pinned()
	if err != nil || *through == *self.point {
		return told, err
	}
	rescan := func() (*EvsFolderChanges, error) {
		self.point = through
		told.Rescan, told.Since = true, through.String()
		// what can't be listed yet is listed at the next change
		_ = self.list(ctx)
		return told, nil
	}
	walked, reached, err := self.walk(ctx, through)
	if err != nil {
		return told, err
	}
	if !reached {
		return rescan()
	}
	keys := newEvsReadKeys(self.repo)
	for _, statement := range walked {
		if self.tree == nil {
			if err := self.list(ctx); err != nil {
				return told, err
			}
		}
		changes, signerId, named, err := self.changesOf(ctx, head, statement, keys)
		if err != nil {
			return told, err
		}
		skipped := self.skip != nil && self.skip(signerId, statement.Version)
		if !named {
			if !skipped {
				return rescan()
			}
			// nobody is told, and the names are taken anew
			changes, self.tree = nil, nil
		}
		at := &evsLogPoint{version: statement.Version, chain: statement.Chain}
		if !skipped {
			for i, change := range changes {
				change.Since, change.Version = at.String(), statement.Version
				if i+1 < len(changes) {
					change.Since = (&evsLogPoint{version: self.point.version, chain: self.point.chain, handled: i + 1}).String()
				}
			}
			told.Changes = append(told.Changes, changes[min(self.point.handled, len(changes)):]...)
		}
		self.point = at
		told.Since = at.String()
	}
	return told, nil
}

// The log after the point, verified, and false where the point isn't on it or lies too far back.
func (self *evsFolderFollower) walk(ctx context.Context, through *evsLogPoint) ([]*EvsVerifiedStatement, bool, error) {
	if through.version <= self.point.version || self.pushCount < through.version-self.point.version {
		return nil, false, nil
	}
	client := self.repo.client
	settled := func(err error) ([]*EvsVerifiedStatement, bool, error) {
		if evsDeliveryRetries(err, true) {
			return nil, false, err
		}
		return nil, false, nil
	}
	statements, err := client.readLog(ctx, self.repo.repoId, self.refId, self.point.version+1, through.version)
	if err != nil {
		return settled(err)
	}
	// a point that a program made up is told here, before the walk would take it for a forged log
	chain := self.point.chain
	for _, read := range statements {
		if read.GetVersion() <= self.point.version || through.version < read.GetVersion() {
			continue
		}
		statement, err := ParseEvsStatementFormat2(read.GetStatement())
		if err != nil {
			return nil, false, nil
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			return nil, false, nil
		}
		chain = EvsChainNext(chain, pushId, statement.Sha256)
	}
	if chain != through.chain {
		return nil, false, nil
	}
	walked, err := client.verifier.walk(ctx, self.repo.repoId, self.refId, self.point.version, self.point.chain, statements, through.version)
	if err != nil {
		return settled(err)
	}
	return walked, true, nil
}

// One change of a push, with what its token path is in the folder.
type evsFolderPushChange struct {
	change *EvsCheckedChange
	kind   protocol.EvsEntryKind
	names  *protocol.EvsNameTable
	// of a change above the folder, or of the folder itself
	above bool
	path  string
}

// What one push changed in the folder, by path, and who signed it. False where it can't be named. An error leaves the
// tree so that the same push can be read again.
func (self *evsFolderFollower) changesOf(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, keys *evsReadKeys) ([]*EvsFolderChange, Id, bool, error) {
	push := statement.Statement.Push
	signerId, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil {
		return nil, signerId, false, nil
	}
	switch flags := push.GetFlags(); {
	case flags&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0:
		return nil, signerId, true, nil
	case flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0:
		return nil, signerId, false, nil
	}
	epoch := max(1, push.GetPathEpoch())
	folderTokens, err := keys.tokenPathIn(ctx, self.names, epoch)
	if err != nil {
		return nil, signerId, false, err
	}
	touched := evsStatementTokenPaths(statement.Statement)
	followed := func(EvsTokenPath) bool { return true }
	ruled, err := self.repo.prefixRuled()
	if err != nil {
		return nil, signerId, false, err
	}
	if ruled != nil {
		allowed, some := ruled.followed(ctx, self.repo, self.refId, statement)
		if !some {
			return nil, signerId, true, nil
		}
		touched = allowed
		if len(statement.Statement.Changes) != 0 {
			followed = func(tokenPath EvsTokenPath) bool { return slices.ContainsFunc(allowed, tokenPath.Equal) }
		}
	}
	if !evsTokenPathsTouch(folderTokens, touched) {
		return nil, signerId, true, nil
	}
	if push.GetPartCount() != 0 {
		return nil, signerId, false, nil
	}
	payload, err := self.repo.readPushPayload(ctx, head, statement, true)
	if err != nil {
		if errors.Is(err, ErrEvsObjectMissing) || !evsDeliveryRetries(err, true) {
			return nil, signerId, false, nil
		}
		return nil, signerId, false, err
	}
	pathKey, err := keys.path(ctx, epoch)
	if err != nil {
		return nil, signerId, false, err
	}
	manifest, err := keys.manifest(ctx, epoch)
	if err != nil {
		return nil, signerId, false, err
	}
	indexTokens, err := keys.tokenPathIn(ctx, [][]byte{[]byte(harnessEvsIndexName)}, epoch)
	if err != nil {
		return nil, signerId, false, err
	}
	self.tree.setEpoch(epoch)

	changes := []*evsFolderPushChange{}
	for _, checked := range payload.Changes {
		if !followed(checked.TokenPath) || checked.TokenPath.HasPrefix(indexTokens) {
			continue
		}
		above := folderTokens.HasPrefix(checked.TokenPath)
		if !above && !checked.TokenPath.HasPrefix(folderTokens) {
			continue
		}
		change := &evsFolderPushChange{change: checked, kind: protocol.EvsEntryKind_EVS_ENTRY_FILE, above: above}
		if checked.WritesEntry() && !checked.Elided {
			entry := &protocol.EvsEntryVersion{}
			if err := proto.Unmarshal(checked.EntryVersion, entry); err != nil {
				return nil, signerId, false, nil
			}
			change.kind, change.names = protocol.EvsEntryKind(entry.GetKind()), entry.GetNames()
		}
		changes = append(changes, change)
	}
	// a folder before what it holds, since its rows name that
	slices.SortStableFunc(changes, func(a *evsFolderPushChange, b *evsFolderPushChange) int {
		return cmp.Compare(len(a.change.TokenPath), len(b.change.TokenPath))
	})
	for _, change := range changes {
		tokenPath := change.change.TokenPath
		if len(tokenPath) < len(folderTokens) {
			continue
		}
		named := true
		if change.path, named, err = self.nameOf(ctx, pathKey, folderTokens, tokenPath); err != nil {
			return nil, signerId, false, err
		}
		if !named {
			return nil, signerId, false, nil
		}
		if !change.change.WritesEntry() || change.kind != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			continue
		}
		if change.change.Change.GetBaseEntryVersion() == 0 {
			self.tree.empty(change.path)
		} else if _, err := self.load(ctx, change.path); err != nil {
			return nil, signerId, false, err
		}
		for _, row := range change.names.GetNames() {
			token, err := EvsTokenFromBytes(row.GetToken())
			if err != nil {
				return nil, signerId, false, nil
			}
			name, err := EvsNameOpen(manifest, pathKey, tokenPath.Last(), token, row.GetSealedName())
			if err != nil {
				return nil, signerId, false, nil
			}
			self.tree.add(change.path, string(name), protocol.EvsEntryKind(row.GetKind()) == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY)
		}
	}

	// from here on nothing is read, so what the tree forgets is forgotten once
	pathChanges := map[string]*EvsFolderChange{}
	tell := func(op EvsFolderOp, path string) {
		pathChanges[path] = &EvsFolderChange{Op: op, Path: path, SignerSidecarId: signerId}
	}
	for _, change := range changes {
		if change.above || !change.change.WritesEntry() || change.kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			continue
		}
		if _, wasFolder := self.tree.folderNames[change.path]; wasFolder {
			files, all := self.tree.take(change.path, statement.Version)
			if !all {
				return nil, signerId, false, nil
			}
			for _, file := range files {
				tell(EvsFolderRemoved, file)
			}
		}
		op := EvsFolderWritten
		if change.change.Change.GetBaseEntryVersion() == 0 {
			op = EvsFolderCreated
		}
		tell(op, change.path)
	}
	for _, change := range slices.Backward(changes) {
		if change.change.WritesEntry() {
			continue
		}
		files, all := self.tree.remove(change.path, change.above, statement.Version)
		if !all {
			return nil, signerId, false, nil
		}
		for _, file := range files {
			tell(EvsFolderRemoved, file)
		}
	}
	told := []*EvsFolderChange{}
	provenance := self.provenanceOf(ctx, keys, statement, payload)
	for _, change := range pathChanges {
		if full := evsFolderJoin(self.folder, change.Path); self.repo.checkThreadArchive(ctx, full) != nil || self.repo.admitContent(ctx, evsContentName, full) != nil {
			continue
		}
		change.Provenance = provenance
		told = append(told, change)
	}
	slices.SortFunc(told, func(a *EvsFolderChange, b *EvsFolderChange) int { return strings.Compare(a.Path, b.Path) })
	return told, signerId, true, nil
}

// Whose run the push is of, nil where it doesn't say.
func (self *evsFolderFollower) provenanceOf(ctx context.Context, keys *evsReadKeys, statement *EvsVerifiedStatement, payload *EvsCheckedPayload) *EvsPushProvenance {
	manifest, err := keys.manifest(ctx, statement.Statement.Push.GetGeneration())
	if err != nil {
		return nil
	}
	metadata, err := EvsOpenMetadata(manifest, payload.SealedMetadata)
	if err != nil {
		return nil
	}
	provenance, err := self.repo.client.versionProvenance(self.repo.repoId, self.refId, statement.Statement, metadata)
	if err != nil {
		return nil
	}
	return provenance
}

// The path below the folder that a token path names, false for one that nobody told the name of.
func (self *evsFolderFollower) nameOf(ctx context.Context, pathKey *EvsPathKey, folderTokens EvsTokenPath, tokenPath EvsTokenPath) (string, bool, error) {
	folder := ""
	for i := len(folderTokens); i < len(tokenPath); i += 1 {
		if _, err := self.load(ctx, folder); err != nil {
			return "", false, err
		}
		name, ok, err := self.tree.nameOf(pathKey, folder, tokenPath[:i].Last(), tokenPath[i])
		if err != nil || !ok {
			return "", false, err
		}
		folder = evsFolderJoin(folder, name)
	}
	return folder, true, nil
}

// Lists the folder and what is under it, as far as evsFollowFolderCount.
func (self *evsFolderFollower) list(ctx context.Context) error {
	self.tree = newEvsFolderTree()
	folders := []string{""}
	for i := 0; i < len(folders) && i < evsFollowFolderCount; i += 1 {
		names, err := self.load(ctx, folders[i])
		if err != nil {
			self.tree = nil
			return err
		}
		for name, isFolder := range names {
			if isFolder {
				folders = append(folders, evsFolderJoin(folders[i], name))
			}
		}
	}
	return nil
}

// The names in a folder below the followed one, listed where they aren't known yet.
func (self *evsFolderFollower) load(ctx context.Context, folder string) (map[string]bool, error) {
	if names, ok := self.tree.folderNames[folder]; ok {
		return names, nil
	}
	full := evsFolderJoin(self.folder, folder)
	listing, err := self.repo.listingAt(ctx, self.refId, full)
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	for name, row := range listing.rows {
		if full == "" && name == harnessEvsIndexName {
			continue
		}
		names[name] = row.kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
	}
	self.tree.folderNames[folder], self.tree.folderVersions[folder] = names, listing.headVersion
	return names, nil
}

// A path below a folder, either of which can be "" for where it starts.
func evsFolderJoin(folder string, name string) string {
	if folder == "" || name == "" {
		return folder + name
	}
	return folder + "/" + name
}

// The names in a followed folder, as far as they are known.
type evsFolderTree struct {
	// a listed folder's names, by its path below the followed one, and whether each is a folder
	folderNames map[string]map[string]bool
	// the version of the ref that a folder was listed at, none for one whose creation was read in the log
	folderVersions map[string]uint64
	// the same by their tokens in epoch, for the folders that were asked for
	epoch       uint64
	folderKnown map[string]map[EvsToken]string
}

// A tree of which nothing is known yet.
func newEvsFolderTree() *evsFolderTree {
	return &evsFolderTree{folderNames: map[string]map[string]bool{}, folderVersions: map[string]uint64{}, folderKnown: map[string]map[EvsToken]string{}}
}

// Has the names' tokens be those of epoch.
func (self *evsFolderTree) setEpoch(epoch uint64) {
	if self.epoch != epoch {
		self.epoch = epoch
		clear(self.folderKnown)
	}
}

// The name in a listed folder whose token is child, under the folder's own.
func (self *evsFolderTree) nameOf(pathKey *EvsPathKey, folder string, parent EvsToken, child EvsToken) (string, bool, error) {
	known := self.folderKnown[folder]
	if known == nil {
		known = map[EvsToken]string{}
		for name := range self.folderNames[folder] {
			token, err := EvsPathToken(pathKey, parent, []byte(name))
			if err != nil {
				return "", false, err
			}
			known[token] = name
		}
		self.folderKnown[folder] = known
	}
	name, ok := known[child]
	return name, ok, nil
}

// Notes a folder that was just created, with nothing in it.
func (self *evsFolderTree) empty(folder string) {
	self.forget(folder)
	self.folderNames[folder] = map[string]bool{}
}

// Notes a name in a listed folder.
func (self *evsFolderTree) add(folder string, name string, isFolder bool) {
	names := self.folderNames[folder]
	if held, ok := names[name]; !ok || held != isFolder {
		names[name] = isFolder
		delete(self.folderKnown, folder)
	}
}

// Forgets what is known of a folder and what is under it.
func (self *evsFolderTree) forget(folder string) {
	within := func(held string) bool {
		return folder == "" || held == folder || strings.HasPrefix(held, folder+"/")
	}
	for held := range self.folderNames {
		if within(held) {
			delete(self.folderNames, held)
			delete(self.folderVersions, held)
		}
	}
	for held := range self.folderKnown {
		if within(held) {
			delete(self.folderKnown, held)
		}
	}
}

// Takes a path that the push at version removed out and answers the files that went with it: the file itself, or each one
// under a folder. all is the followed folder itself.
func (self *evsFolderTree) remove(path string, all bool, version uint64) ([]string, bool) {
	if all {
		files, known := self.take("", version)
		self.empty("")
		return files, known
	}
	parent, name := evsSplitParent(path)
	names := self.folderNames[parent]
	isFolder, ok := names[string(name)]
	if !ok {
		// it went with its folder
		return nil, true
	}
	delete(names, string(name))
	delete(self.folderKnown, parent)
	if !isFolder {
		return []string{path}, true
	}
	return self.take(path, version)
}

// Takes a folder and what is under it, which the push at version removed, out and answers its files. False where a folder
// under it was never listed, or no sooner than that push: such a listing is of one that was made anew.
func (self *evsFolderTree) take(folder string, version uint64) ([]string, bool) {
	files, folders := []string{}, []string{folder}
	for i := 0; i < len(folders); i += 1 {
		names, ok := self.folderNames[folders[i]]
		if !ok || version <= self.folderVersions[folders[i]] {
			return nil, false
		}
		for name, isFolder := range names {
			if full := evsFolderJoin(folders[i], name); isFolder {
				folders = append(folders, full)
			} else {
				files = append(files, full)
			}
		}
	}
	self.forget(folder)
	return files, true
}
