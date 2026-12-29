//go:build !ios_extension

// The index's settings, off, status and rebuild (§11.14's settings, off, limit, on, rebuild and status rows; R-EVS-21,
// R-EVS-24, D-EVS-43, D-EVS-61, D-QUOTA-10, D-MCP-17; SEARCH-M10-15): what `ur evs index` does to a repo's index
// roots, and the EvsRepo methods it calls.
//
//	settings  <root>/settings is the one versioned index file, and a version counts only if one of the repo's admins
//	          signed it (§8.8); absent, the index is on with 30-day windows (7 in the team directory). on, off and
//	          window <days> write the next version on every root of the repo: each named file-mode ref's
//	          .ur-index/i<n>, main's where none is named, and ur/index's i<n> where the repo holds that ref. A device
//	          that is not a repo admin writes none, since its version would not count. window_days 0 means 30, else
//	          7-365; the team directory refuses off and a window past 90. A window applies from the next bucket,
//	          whose W it fixes.
//	off       the off version and the removal of every other file of the root, heads and the lock included, ride one
//	          push; the erasure set beside the roots stays for a later build to apply, and ur/index itself is never
//	          deleted, since its settings file's absence would mean on. At the storage limit or while spent, and on
//	          a metadata cluster at §19.9's cohort limit, whose 507 CLUSTER_FULL the index reads as the storage
//	          limit's refusal (evs_index_conflict.go's limit row; QD-1118), a settings version, a new inline record,
//	          is refused, so the off goes in steps: the files go first (a deletion, which both limits accept), then
//	          the off version once there is room, then the files writers re-created meanwhile. While the off version
//	          waits the call answers ErrEvsIndexWaits, and calling again resumes from what the ref holds then.
//	on        the version that turns the index on; a device holding the text then builds it (evs_index_build.go)
//	status    each root's state, window and format, its files' count and bytes apart from content (D-QUOTA-10), and
//	          each content ref's coverage where a content reader is given
//	rebuild   the root rebuilt whole from the text under the lock (IndexBuilder.Build)
//
// A settings or removal push holds no document, so it names the head's index_epoch as every index push does and
// needs no erasure set to read. MCP never writes settings or turns the index off (D-MCP-17): no tool does, and
// `ur evs index`'s settings and rebuild methods are Confirm ones, which run only from a control session a person
// confirmed on /dev/tty. Paths are this device's plaintext and go into no log or error's text (I-13). Safe for
// concurrent use as EvsRepo is.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// This device is not an admin of the repo now, or its admins cannot be judged, so a settings version it signed
	// would not count (§11.14's settings row).
	ErrEvsIndexNotAdmin = errors.New("evs index: only a repo admin's settings version counts, and this device is none")
	// A config, mailcfg or secret repo, which holds no index.
	ErrEvsIndexExcluded = errors.New("evs index: config, mailcfg and secret repos hold no index")
	// Settings the repo does not take: a window outside 7-365 days, or the team directory's index off or past 90.
	ErrEvsIndexSettings = errors.New("evs index: settings this repo does not take")
	// No reader of the repo's text is given to this call, so nothing can be built from it here.
	ErrEvsIndexNoText = errors.New("evs index: this device holds no reader of the repo's text for a build")
	// The repo holds no ref for the index asked for: ur/index covers git refs alone, and a ref's own index that ref.
	ErrEvsIndexNoRef = errors.New("evs index: the repo has no ref that this index covers")
	// The off version waits until evs has room for it: the repo under its storage limit and not spent, and its
	// metadata cluster below §19.9's cohort limit (QD-1118). Its files are gone already.
	ErrEvsIndexWaits = errors.New("evs index: the off version waits until the repo is under its storage limit and its storage cluster has room")
	// The index is in a newer format than this build reads: nothing is written over it (status update).
	ErrEvsIndexNewerFormat = errors.New("evs index: the index is in a newer format than this build; update ur")
	// Another device holds the index's lock and has not lapsed.
	ErrEvsIndexLocked = errors.New("evs index: another device holds the index's lock; try again later")
	// More versions than one read walks were written over an admin's settings, so they aren't known yet and the index
	// is off. Each read goes on where the last one stopped (evs_index_settings_walk.go).
	ErrEvsIndexSettingsUnread = errors.New("evs index: too many versions stand over an admin's settings to read at once; run it again to go on")
)

// `ur evs index`'s settings actions.
const (
	EvsIndexOn     = "on"
	EvsIndexOff    = "off"
	EvsIndexWindow = "window"
)

// A root's states in status.
const (
	EvsIndexStateOn     = "on"
	EvsIndexStateOff    = "off"
	EvsIndexStateUpdate = "update"
	EvsIndexStateNone   = "none"
	// Off, since an admin's settings were not reached yet under other writers' versions.
	EvsIndexStateSettingsUnread = "settings_unread"
)

// What a settings change makes of a root's counted settings, nil for none.
type indexSettingsChange func(current *protocol.IndexSettings) *protocol.IndexSettings

// The change an action gives.
func indexSettingsChangeOf(action string, windowDays uint32) (indexSettingsChange, error) {
	switch action {
	case EvsIndexOn, EvsIndexOff:
		off := action == EvsIndexOff
		return func(current *protocol.IndexSettings) *protocol.IndexSettings {
			next := &protocol.IndexSettings{Off: off}
			if current != nil {
				next.WindowDays = current.WindowDays
			}
			return next
		}, nil
	case EvsIndexWindow:
		return func(current *protocol.IndexSettings) *protocol.IndexSettings {
			next := &protocol.IndexSettings{WindowDays: windowDays}
			if current != nil {
				next.Off = current.Off
			}
			return next
		}, nil
	}
	return nil, fmt.Errorf("%w: no action %q", ErrEvsIndexSettings, action)
}

// What a settings write reads and writes one index ref with.
type indexSettingsArgs struct {
	store      indexRefStore
	repoId     Id
	refId      Id
	repoKind   protocol.RepoKind
	groupInbox bool
	companion  bool
	isAdmin    func(file *indexFileVersion) bool
	format     *IndexFormatSettings
	// Builds of one push before it gives up on the refusals it rebuilds after: IndexBuilderSettings.AttemptCount.
	attemptCount int
	// Nil is real time.
	clock Clock
}

// What a settings write did on one root.
type indexSettingsOutcome struct {
	rootNumber uint32
	// The settings the root holds as the write left them.
	settings *protocol.IndexSettings
	// The settings path's new version, 0 where the root held these settings already.
	version uint64
	// Files an off removed, over its steps.
	removedCount int
	// The off version waits at the storage limit or on a full cluster: the files are gone and the version is not
	// written yet.
	waiting bool
}

// The ref's index at its head.
func (self *indexSettingsArgs) loadView(ctx context.Context) (*indexView, error) {
	return indexLoadView(ctx, &indexViewArgs{
		store:    self.store,
		repoId:   self.repoId,
		refId:    self.refId,
		repoKind: self.repoKind, groupInbox: self.groupInbox,
		companion: self.companion,
		isAdmin:   self.isAdmin,
		settings:  self.format,
	})
}

// A push of files and removals that holds no document: settings and removals, at the view's base and epoch.
func indexAdminPush(view *indexView, signedTimeMs int64, files []*indexPushFile, removals []*indexPushRemoval) *indexPush {
	return &indexPush{
		pushId:       NewId(),
		kind:         indexPushIndex,
		baseVersion:  view.head.version,
		indexEpoch:   view.head.indexEpoch,
		signedTimeMs: signedTimeMs,
		files:        files,
		removals:     removals,
	}
}

// Every file the listing holds under root, but its settings, in path order, and the settings path's newest version, 0
// for none.
func indexRootListing(listing *indexListing, root *indexViewRoot) ([]*indexPushRemoval, uint64) {
	prefix := root.paths.root + "/"
	removals := []*indexPushRemoval{}
	settingsVersion := uint64(0)
	for _, file := range listing.files {
		switch {
		case file.path == root.paths.settings():
			settingsVersion = file.version
		case strings.HasPrefix(file.path, prefix):
			removals = append(removals, &indexPushRemoval{path: file.path, version: file.version})
		}
	}
	slices.SortFunc(removals, func(a *indexPushRemoval, b *indexPushRemoval) int {
		return cmp.Compare(a.path, b.path)
	})
	return removals, settingsVersion
}

// Applies change to every root of the ref, including the current mail root beside a legacy one. Each root's next settings are
// checked for the repo's kind before anything is sent.
func indexApplySettings(ctx context.Context, args *indexSettingsArgs, change indexSettingsChange) ([]*indexSettingsOutcome, error) {
	view, err := args.loadView(ctx)
	if err != nil {
		return nil, err
	}
	if view.newerFormat {
		return nil, ErrEvsIndexNewerFormat
	}
	roots := view.roots
	if current := view.writeRoot(); len(roots) == 0 || current.number == indexMailRootNumber && view.root(current.number) == nil {
		roots = append(slices.Clone(roots), current)
	}
	outcomes := []*indexSettingsOutcome{}
	for _, root := range roots {
		outcome, err := indexApplyRootSettings(ctx, args, root.number, change)
		if err != nil {
			return outcomes, err
		}
		outcomes = append(outcomes, outcome)
	}
	return outcomes, nil
}

// One root's settings write, rebuilt from its read after each refusal it rebuilds after, at most attemptCount builds.
func indexApplyRootSettings(ctx context.Context, args *indexSettingsArgs, rootNumber uint32, change indexSettingsChange) (*indexSettingsOutcome, error) {
	clock := clockOrReal(args.clock)
	outcome := &indexSettingsOutcome{rootNumber: rootNumber}
	unread := false
	for attempt := 0; attempt < max(1, args.attemptCount); attempt += 1 {
		signedTime := clock.Now()
		view, err := args.loadView(ctx)
		if errors.Is(err, errIndexCollected) {
			continue
		}
		if err != nil {
			return outcome, err
		}
		if view.newerFormat {
			return outcome, ErrEvsIndexNewerFormat
		}
		root := view.root(rootNumber)
		if current := view.writeRoot(); root == nil && current.number == rootNumber {
			root = current
		}
		if root == nil {
			root = &indexViewRoot{number: rootNumber, paths: indexNewPaths(args.companion, rootNumber)}
		}
		if root.settingsUnread {
			// what the change keeps of them isn't known: each load goes on further
			unread = true
			continue
		}
		unread = false
		var current *protocol.IndexSettings
		if root.settings != nil {
			current = proto.CloneOf(root.settings)
		}
		next := change(current)
		if err := indexCheckSettingsForKind(next, args.repoKind); err != nil {
			return outcome, fmt.Errorf("%w: %w", ErrEvsIndexSettings, err)
		}
		outcome.settings = next
		listing, err := args.store.List(ctx, view.head.version)
		if errors.Is(err, errIndexCollected) {
			continue
		}
		if err != nil {
			return outcome, err
		}
		files, settingsVersion := indexRootListing(listing, root)
		pushFiles := []*indexPushFile{}
		if root.settingsFile == nil || root.settings == nil || root.settingsFile.version != settingsVersion || !proto.Equal(root.settings, next) {
			// written again too where another writer's version or removal stands over the same settings
			plaintext, err := indexEncodeSettings(next)
			if err != nil {
				return outcome, err
			}
			pushFiles = append(pushFiles, &indexPushFile{path: root.paths.settings(), plaintext: plaintext, replaces: settingsVersion})
		}
		removals := []*indexPushRemoval{}
		if next.Off {
			removals = files
		}
		if len(pushFiles) == 0 && len(removals) == 0 {
			return outcome, nil
		}
		committed, err := indexSendPush(ctx, args.store, indexAdminPush(view, signedTime.UnixMilli(), pushFiles, removals), signedTime, clock, args.format.PushLife)
		switch {
		case isIndexRefusal(err, indexRefusalConflict), isIndexRefusal(err, indexRefusalIndexEpoch), errors.Is(err, errIndexPushLifePassed):
			continue
		case next.Off && isIndexRefusal(err, indexRefusalQuota) && 0 < len(pushFiles):
			// at the storage limit, while spent or on a full cluster: the files first, then the off version, then what
			// writers re-created
			return indexOffInSteps(ctx, args, rootNumber, outcome)
		case err != nil:
			return outcome, err
		}
		outcome.version = indexWrittenVersion(committed, root.paths.settings())
		outcome.removedCount += len(removals)
		return outcome, nil
	}
	if unread {
		return outcome, ErrEvsIndexSettingsUnread
	}
	return outcome, errIndexBuildAttempts
}

// The version committed of path, 0 where the push wrote none.
func indexWrittenVersion(committed *indexCommitted, path string) uint64 {
	if committed == nil {
		return 0
	}
	for _, file := range committed.files {
		if file.path == path {
			return file.version
		}
	}
	return 0
}

// §11.14's off at the storage limit, or on a metadata cluster at §19.9's cohort limit (QD-1118): (1) the root's files
// but its settings go, a deletion either limit accepts; (2) the off version, once a push of it is taken, which while
// it is refused, a quota or a 507 alike, or a 429, leaves the outcome waiting; (3) the files writers re-created
// between the two go.
func indexOffInSteps(ctx context.Context, args *indexSettingsArgs, rootNumber uint32, outcome *indexSettingsOutcome) (*indexSettingsOutcome, error) {
	clock := clockOrReal(args.clock)
	remove := func() error {
		for attempt := 0; attempt < max(1, args.attemptCount); attempt += 1 {
			signedTime := clock.Now()
			view, err := args.loadView(ctx)
			if errors.Is(err, errIndexCollected) {
				continue
			}
			if err != nil {
				return err
			}
			root := view.root(rootNumber)
			if root == nil {
				return nil
			}
			listing, err := args.store.List(ctx, view.head.version)
			if errors.Is(err, errIndexCollected) {
				continue
			}
			if err != nil {
				return err
			}
			removals, _ := indexRootListing(listing, root)
			if len(removals) == 0 {
				return nil
			}
			_, err = indexSendPush(ctx, args.store, indexAdminPush(view, signedTime.UnixMilli(), nil, removals), signedTime, clock, args.format.PushLife)
			switch {
			case isIndexRefusal(err, indexRefusalConflict), isIndexRefusal(err, indexRefusalIndexEpoch), errors.Is(err, errIndexPushLifePassed):
				continue
			case err != nil:
				return err
			}
			outcome.removedCount += len(removals)
			return nil
		}
		return errIndexBuildAttempts
	}
	// 1
	if err := remove(); err != nil {
		return outcome, err
	}
	// 2
	for attempt := 0; ; attempt += 1 {
		if max(1, args.attemptCount) <= attempt {
			return outcome, errIndexBuildAttempts
		}
		signedTime := clock.Now()
		view, err := args.loadView(ctx)
		if errors.Is(err, errIndexCollected) {
			continue
		}
		if err != nil {
			return outcome, err
		}
		root := view.root(rootNumber)
		if root == nil {
			root = &indexViewRoot{number: rootNumber, paths: indexNewPaths(args.companion, rootNumber)}
		}
		if root.off() {
			break
		}
		listing, err := args.store.List(ctx, view.head.version)
		if errors.Is(err, errIndexCollected) {
			continue
		}
		if err != nil {
			return outcome, err
		}
		_, settingsVersion := indexRootListing(listing, root)
		plaintext, err := indexEncodeSettings(outcome.settings)
		if err != nil {
			return outcome, err
		}
		file := &indexPushFile{path: root.paths.settings(), plaintext: plaintext, replaces: settingsVersion}
		committed, err := indexSendPush(ctx, args.store, indexAdminPush(view, signedTime.UnixMilli(), []*indexPushFile{file}, nil), signedTime, clock, args.format.PushLife)
		switch {
		case isIndexRefusal(err, indexRefusalConflict), isIndexRefusal(err, indexRefusalIndexEpoch), errors.Is(err, errIndexPushLifePassed):
			continue
		case isIndexRefusal(err, indexRefusalQuota), isIndexRefusal(err, indexRefusalRetry):
			outcome.waiting = true
			return outcome, nil
		case err != nil:
			return outcome, err
		}
		outcome.version = indexWrittenVersion(committed, root.paths.settings())
		break
	}
	// 3
	return outcome, remove()
}

// One index root's status.
type indexRootStatus struct {
	rootNumber uint32
	state      string
	windowDays uint32
	// The counted settings' version, 0 for none.
	settingsVersion uint64
	fileCount       int
	byteCount       int64
	bucketCount     int
	allShardCount   int
	alarmCount      int
}

// Every root's status at the view: its state, window, files and bytes, read from the listing so a file the view
// dropped still counts toward the bytes.
func indexStatusOf(view *indexView, listing *indexListing) []*indexRootStatus {
	if view.newerFormat {
		return []*indexRootStatus{{state: EvsIndexStateUpdate, alarmCount: len(view.alarms)}}
	}
	roots := view.roots
	statuses := []*indexRootStatus{}
	for _, root := range roots {
		status := &indexRootStatus{
			rootNumber:    root.number,
			state:         EvsIndexStateOn,
			windowDays:    root.windowDays(view.repoKind),
			bucketCount:   len(root.buckets),
			allShardCount: len(root.allShards),
			alarmCount:    len(view.alarms),
		}
		switch {
		case root.settingsUnread:
			status.state = EvsIndexStateSettingsUnread
		case root.off():
			status.state = EvsIndexStateOff
		}
		if root.settingsFile != nil {
			status.settingsVersion = root.settingsFile.version
		}
		prefix := root.paths.root + "/"
		for _, file := range listing.files {
			if strings.HasPrefix(file.path, prefix) {
				status.fileCount += 1
				status.byteCount += int64(file.byteCount)
			}
		}
		statuses = append(statuses, status)
	}
	if len(statuses) == 0 {
		statuses = append(statuses, &indexRootStatus{
			rootNumber: view.writeRoot().number,
			state:      EvsIndexStateNone,
			windowDays: view.writeRoot().windowDays(view.repoKind),
			alarmCount: len(view.alarms),
		})
	}
	return statuses
}

// What `ur evs index on|off|window` asks of a repo.
type EvsIndexSettingsArgs struct {
	// EvsIndexOn, EvsIndexOff or EvsIndexWindow.
	Action string
	// window's days: 0 means 30, else 7-365 (7-90 in the team directory).
	WindowDays uint32
	// The file-mode refs whose own index takes the settings, by name; none names main. ur/index's root takes them
	// too where the repo holds that ref.
	RefNames [][]byte
}

// What one root's settings write did.
type EvsIndexRootSettings struct {
	RefId Id
	// ur/index's root rather than a file-mode ref's own.
	Companion  bool
	RootNumber uint32
	Off        bool
	WindowDays uint32
	// The settings path's new version, 0 where the root held these settings already.
	Version uint64
	// Files an off removed.
	RemovedCount int
	// The off version waits at the storage limit or on a full cluster: its files are gone, and calling again once
	// there is room writes it.
	Waiting bool
}

// What IndexSettings did, a root at a time.
type EvsIndexSettingsResult struct {
	Roots []*EvsIndexRootSettings
}

// What `ur evs index status` reads of a repo.
type EvsIndexStatusArgs struct {
	// The file-mode refs whose own index is read; none names main. ur/index is read where the repo holds it.
	RefNames [][]byte
	// Reads how far a general repo's indexes reach too, from the log of each ref they cover. Any other repo's coverage
	// is its own writers', and is left out.
	Coverage bool
	// Each index ref's content readers, for coverage, given in this package alone.
	contents func(refId Id, companion bool) []indexContentRef
}

// One content ref's coverage in status.
type EvsIndexCoverage struct {
	RefId Id
	// The content ref's head as read, and the newest version up to which every push is indexed.
	Through        uint64
	IndexedThrough uint64
	UnindexedCount int
}

// One root's status (§11.14's status row).
type EvsIndexRootStatus struct {
	RefId      Id
	Companion  bool
	RootNumber uint32
	// EvsIndexStateOn, Off, Update (a newer format this build does not read), SettingsUnread (off until they are) or
	// None (no file yet: on, unbuilt).
	State      string
	WindowDays uint32
	// The counted settings' version, 0 for none.
	SettingsVersion uint64
	// The index's files and their plaintext bytes, pads included: what the index stores apart from content
	// (D-QUOTA-10).
	FileCount     int
	ByteCount     int64
	BucketCount   int
	AllShardCount int
	// The ref's version that the last whole build of its own index covered; 0 where none stood, and for ur/index.
	BuiltThrough uint64
	// index_malformed alarms the read raised.
	AlarmCount int
	Coverage   []*EvsIndexCoverage
}

// The repo's index status, a root at a time.
type EvsIndexStatus struct {
	Roots []*EvsIndexRootStatus
}

// What `ur evs index rebuild` asks of a repo.
type EvsIndexRebuildArgs struct {
	// The ref whose index is rebuilt, nil for main: a file-mode ref's own, or ur/index for a git ref, whole with what it
	// holds of the repo's other branches. Companion rebuilds ur/index's whatever main is.
	RefName   []byte
	Companion bool
	// The content refs the index covers, given in this package alone. Without them the text is read from evs: a general
	// repo's (indexEvsContent), a mailbox's or an inbox's mail (MailIndexFirstBuild). Any other repo's index is its own
	// writers', and answers ErrEvsIndexNoText (IndexRebuilds).
	contents   []indexContentRef
	groupInbox bool
	// Builds nothing and answers nil where a whole build of contents stands (indexBuilderArgs.once).
	once bool
}

// What a rebuild did.
type EvsIndexRebuildResult struct {
	RefId Id
	// The index ref's version the build committed at, 0 where it was skipped.
	Version uint64
	// Off where the index is off, locked where another device holds its lock.
	Skipped string
	// The documents the build wrote.
	EntryCount int
}

// One index ref of the repo: a file-mode ref's own, or ur/index.
type evsIndexTarget struct {
	store     *indexEvsStore
	refId     Id
	companion bool
}

// The index refs a call reaches: each named file-mode ref that the repo lists, main where none is named, and
// ur/index where the repo lists it.
func (self *EvsRepo) indexTargets(ctx context.Context, refNames [][]byte) ([]*evsIndexTarget, error) {
	listing, err := self.ListRefs(ctx, nil)
	if err != nil {
		return nil, err
	}
	listed := map[Id]bool{}
	for _, summary := range listing.Refs {
		if refId, err := IdFromBytes(summary.GetRefId()); err == nil {
			listed[refId] = true
		}
	}
	if len(refNames) == 0 {
		refNames = [][]byte{EvsMainRefName}
	}
	targets := []*evsIndexTarget{}
	for _, refName := range refNames {
		store := newIndexEvsStore(self, refName, false)
		refId, err := store.refId(ctx)
		if err != nil {
			return nil, err
		}
		if listed[refId] {
			targets = append(targets, &evsIndexTarget{store: store, refId: refId})
		}
	}
	companion := newIndexEvsStore(self, nil, true)
	companionRefId, err := companion.refId(ctx)
	if err != nil {
		return nil, err
	}
	if listed[companionRefId] {
		targets = append(targets, &evsIndexTarget{store: companion, refId: companionRefId, companion: true})
	}
	return targets, nil
}

// The repo's admin judge from the newest verified config state: indexAclAdmins over its ACL state. Nil, with no
// error, where the state holds no ACL state, which counts no settings version.
func (self *EvsRepo) indexAdmins() (func(file *indexFileVersion) bool, error) {
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	holder, ok := state.(interface{ Acl() (*AclState, error) })
	if !ok {
		return nil, nil
	}
	acl, err := holder.Acl()
	if err != nil {
		return nil, err
	}
	return indexAclAdmins(acl, self.repoId), nil
}

// This device's sidecar_id.
func (self *EvsRepo) indexSidecarId() (Id, error) {
	if self.client.args.Identity == nil {
		return Id{}, ErrEvsNoConfig
	}
	identity := self.client.args.Identity()
	if identity == nil {
		return Id{}, ErrEvsNoConfig
	}
	return identity.SidecarId, nil
}

// The repo's kind, refusing one that holds no index.
func (self *EvsRepo) indexRepoKind() (protocol.RepoKind, bool, error) {
	row, err := self.repoRow()
	if err != nil {
		return 0, false, err
	}
	if indexRepoExcluded(row.GetKind()) {
		return row.GetKind(), false, ErrEvsIndexExcluded
	}
	return row.GetKind(), AclRepoIsInbox(row), nil
}

// Writes the next settings version on every index root of the repo (§11.14's settings, on, off and limit rows), as
// one of its admins. on leaves the build to a device holding the text (IndexRebuild, or an indexer); off removes every
// other file of each root in the same push, or in steps at the storage limit or on a full cluster (QD-1118), answering
// ErrEvsIndexWaits beside the result while the off version waits.
func (self *EvsRepo) IndexSettings(ctx context.Context, args *EvsIndexSettingsArgs) (*EvsIndexSettingsResult, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no args", ErrEvsIndexSettings)
	}
	change, err := indexSettingsChangeOf(args.Action, args.WindowDays)
	if err != nil {
		return nil, err
	}
	kind, groupInbox, err := self.indexRepoKind()
	if err != nil {
		return nil, err
	}
	if err := indexCheckSettingsForKind(change(nil), kind); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsIndexSettings, err)
	}
	isAdmin, err := self.indexAdmins()
	if err != nil {
		return nil, err
	}
	sidecarId, err := self.indexSidecarId()
	if err != nil {
		return nil, err
	}
	if isAdmin == nil || !isAdmin(&indexFileVersion{signerSidecarId: sidecarId, signedTimeMs: self.client.clock.Now().UnixMilli()}) {
		return nil, ErrEvsIndexNotAdmin
	}
	targets, err := self.indexTargets(ctx, args.RefNames)
	if err != nil {
		return nil, err
	}
	result := &EvsIndexSettingsResult{}
	waiting := false
	for _, target := range targets {
		outcomes, err := indexApplySettings(ctx, &indexSettingsArgs{
			store:    target.store,
			repoId:   self.repoId,
			refId:    target.refId,
			repoKind: kind, groupInbox: groupInbox,
			companion:    target.companion,
			isAdmin:      isAdmin,
			format:       DefaultIndexFormatSettings(),
			attemptCount: DefaultIndexBuilderSettings().AttemptCount,
			clock:        self.client.clock,
		}, change)
		for _, outcome := range outcomes {
			root := &EvsIndexRootSettings{
				RefId: target.refId, Companion: target.companion, RootNumber: outcome.rootNumber, Version: outcome.version,
				RemovedCount: outcome.removedCount, Waiting: outcome.waiting,
			}
			if outcome.settings != nil {
				root.Off, root.WindowDays = outcome.settings.Off, outcome.settings.WindowDays
			}
			waiting = waiting || outcome.waiting
			result.Roots = append(result.Roots, root)
		}
		if err != nil {
			return result, err
		}
	}
	if waiting {
		return result, ErrEvsIndexWaits
	}
	return result, nil
}

// The repo's index status (§11.14's status row): each root's state, window, files and bytes apart from content, and
// coverage where it is asked for or content readers are given.
func (self *EvsRepo) IndexStatus(ctx context.Context, args *EvsIndexStatusArgs) (*EvsIndexStatus, error) {
	if args == nil {
		args = &EvsIndexStatusArgs{}
	}
	kind, groupInbox, err := self.indexRepoKind()
	if err != nil {
		return nil, err
	}
	isAdmin, err := self.indexAdmins()
	if err != nil {
		return nil, err
	}
	targets, err := self.indexTargets(ctx, args.RefNames)
	if err != nil {
		return nil, err
	}
	contents := args.contents
	if contents == nil && args.Coverage {
		refIds, git, err := self.coveredRefs(ctx)
		if err != nil {
			return nil, err
		}
		contents = func(refId Id, companion bool) []indexContentRef {
			covered := []indexContentRef{}
			switch {
			case companion && git:
				for _, contentRefId := range refIds {
					covered = append(covered, newIndexEvsContent(self, contentRefId, nil))
				}
			case !companion && !git && len(refIds) != 0:
				covered = append(covered, newIndexEvsContent(self, refId, nil))
			}
			return covered
		}
	}
	status := &EvsIndexStatus{}
	for _, target := range targets {
		roots, err := indexReadStatus(ctx, &indexStatusArgs{
			store:    target.store,
			repoId:   self.repoId,
			refId:    target.refId,
			repoKind: kind, groupInbox: groupInbox,
			companion:    target.companion,
			isAdmin:      isAdmin,
			format:       DefaultIndexFormatSettings(),
			restartCount: self.client.settings.ReadReplacedRestartCount,
		}, contents)
		if err != nil {
			return status, err
		}
		status.Roots = append(status.Roots, roots...)
	}
	return status, nil
}

// The refs of a general repo its indexes cover, and whether they are git refs; none for any other repo.
func (self *EvsRepo) coveredRefs(ctx context.Context) ([]Id, bool, error) {
	state, err := self.client.verifier.config()
	if err != nil || !repoIndexed(state.Repo(self.repoId)) {
		return nil, false, err
	}
	return self.indexedRefs(ctx, nil)
}

// What one index ref's status reads.
type indexStatusArgs struct {
	store      indexRefStore
	repoId     Id
	refId      Id
	repoKind   protocol.RepoKind
	groupInbox bool
	companion  bool
	isAdmin    func(file *indexFileVersion) bool
	format     *IndexFormatSettings
	// Retries after the index changes between verified reads.
	restartCount int
}

// One index ref's roots' status, with each content ref's coverage where contents gives readers.
func indexReadStatus(ctx context.Context, args *indexStatusArgs, contents func(refId Id, companion bool) []indexContentRef) ([]*EvsIndexRootStatus, error) {
	read := func() (*indexView, *indexListing, error) {
		head, err := args.store.Head(ctx)
		if err != nil {
			return nil, nil, err
		}
		view, err := indexLoadView(ctx, &indexViewArgs{
			store: args.store, repoId: args.repoId, refId: args.refId, repoKind: args.repoKind, groupInbox: args.groupInbox, companion: args.companion,
			refVersion: head.version, isAdmin: args.isAdmin, settings: args.format,
		})
		if err != nil {
			return nil, nil, err
		}
		listing, err := args.store.List(ctx, view.head.version)
		return view, listing, err
	}
	view, listing, err := read()
	for range args.restartCount {
		if !errors.Is(err, errIndexCollected) {
			break
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		view, listing, err = read()
	}
	if err != nil {
		return nil, err
	}
	statuses := []*EvsIndexRootStatus{}
	for _, root := range indexStatusOf(view, listing) {
		status := &EvsIndexRootStatus{
			RefId: args.refId, Companion: args.companion, RootNumber: root.rootNumber, State: root.state,
			WindowDays: root.windowDays, SettingsVersion: root.settingsVersion, FileCount: root.fileCount,
			ByteCount: root.byteCount, BucketCount: root.bucketCount, AllShardCount: root.allShardCount,
			AlarmCount: root.alarmCount,
		}
		viewRoot := view.root(root.rootNumber)
		if viewRoot != nil && !args.companion {
			status.BuiltThrough, _ = indexCoverageRows(viewRoot, args.refId)
		}
		if contents != nil && viewRoot != nil && root.state == EvsIndexStateOn {
			for _, content := range indexSortContents(contents(args.refId, args.companion)) {
				coverage, err := indexCoverageOf(ctx, &indexCoverageArgs{view: view, root: viewRoot, content: content})
				if err != nil {
					return statuses, err
				}
				status.Coverage = append(status.Coverage, &EvsIndexCoverage{
					RefId: content.RefId(), Through: coverage.through, IndexedThrough: coverage.indexedThrough,
					UnindexedCount: coverage.unindexedCount,
				})
			}
		}
		statuses = append(statuses, status)
	}
	return statuses, nil
}

// Whether IndexRebuild has a reader of the text it would build from, asked before a person is: nil for the mail of a
// mailbox or group inbox and for a general repo that a host indexes (repoIndexed), ErrEvsIndexExcluded for a repo that
// holds no index, ErrEvsFormatUnsupported where a general repo's needs a format the network does not have yet, and
// ErrEvsIndexNoText for any other.
func (self *EvsRepo) IndexRebuilds(args *EvsIndexRebuildArgs) error {
	row, err := self.repoRow()
	if err != nil {
		return err
	}
	kind := row.GetKind()
	switch {
	case indexRepoExcluded(kind):
		return ErrEvsIndexExcluded
	case kind == protocol.RepoKind_REPO_KIND_MAILBOX || AclRepoIsInbox(row):
		if args != nil && (args.Companion || 0 < len(args.RefName) && !bytes.Equal(args.RefName, EvsMainRefName)) {
			// mail lies in main alone
			return ErrEvsIndexNoText
		}
		return nil
	case !repoIndexed(row):
		return ErrEvsIndexNoText
	}
	return nil
}

// Rebuilds one index ref's root whole from the text under the lock (`ur evs index rebuild`; §11.14's rebuild and site
// loss rows): IndexBuilder.Build with this device as the builder, its newest generation's pad key and K_ref.
func (self *EvsRepo) IndexRebuild(ctx context.Context, args *EvsIndexRebuildArgs) (*EvsIndexRebuildResult, error) {
	if args == nil {
		args = &EvsIndexRebuildArgs{}
	}
	row, err := self.repoRow()
	if err != nil {
		return nil, err
	}
	kind := row.GetKind()
	groupInbox := AclRepoIsInbox(row)
	if indexRepoExcluded(kind) || (args.groupInbox && !groupInbox) {
		return nil, ErrEvsIndexExcluded
	}
	if len(args.contents) == 0 {
		if err := self.IndexRebuilds(args); err != nil {
			return nil, err
		}
	}
	if len(args.contents) == 0 && (kind == protocol.RepoKind_REPO_KIND_MAILBOX || groupInbox) {
		built, err := MailIndexFirstBuild(ctx, &MailIndexBuildArgs{Repo: self, GroupInbox: groupInbox, Log: self.client.log})
		if built == nil {
			return nil, err
		}
		return &EvsIndexRebuildResult{RefId: built.RefId, Version: built.Version, Skipped: built.Skipped, EntryCount: built.EntryCount}, err
	}
	refIds, companion := []Id(nil), args.Companion
	if len(args.contents) == 0 {
		var git bool
		if refIds, git, err = self.indexedRefs(ctx, args.RefName); err != nil {
			return nil, err
		}
		if len(refIds) == 0 || args.Companion && !git {
			return nil, ErrEvsIndexNoRef
		}
		companion = git
	}
	isAdmin, err := self.indexAdmins()
	if err != nil {
		return nil, err
	}
	sidecarId, err := self.indexSidecarId()
	if err != nil {
		return nil, err
	}
	store := newIndexEvsStore(self, args.RefName, companion)
	refId, err := store.refId(ctx)
	if err != nil {
		return nil, err
	}
	repoKey, err := self.client.args.Gkm.EnsureWritable(ctx, self.repoId)
	if err != nil {
		return nil, err
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return nil, err
	}
	contents := args.contents
	if len(refIds) != 0 {
		build := &repoIndexBuild{repo: self, store: store, indexRefId: refId, writer: sidecarId, refKey: refKey, isAdmin: isAdmin, format: DefaultIndexFormatSettings()}
		defer build.close()
		for _, contentRefId := range refIds {
			contents = append(contents, build.content(contentRefId))
		}
	}
	builder, err := indexNewBuilder(&indexBuilderArgs{
		store:      store,
		repoId:     self.repoId,
		refId:      refId,
		repoKind:   kind,
		companion:  companion,
		groupInbox: groupInbox,
		isAdmin:    isAdmin,
		format:     DefaultIndexFormatSettings(),
		tables:     indexLinkedTables(),
		clock:      self.client.clock,
		builder:    sidecarId,
		refKey:     refKey,
		contents:   contents,
		once:       args.once,
		padKey: func(ctx context.Context) (*indexPadKey, error) {
			return indexNewPadKey(repoKey)
		},
	})
	if err != nil {
		return nil, err
	}
	outcome, err := builder.Build(ctx)
	result := &EvsIndexRebuildResult{RefId: refId}
	for _, ref := range outcome.refs {
		result.EntryCount += ref.entryCount
	}
	switch outcome.skipped {
	case indexBuildSkipOff:
		result.Skipped = EvsIndexStateOff
	case indexBuildSkipLocked:
		return result, ErrEvsIndexLocked
	case indexBuildSkipBuilt:
		return nil, nil
	}
	if outcome.committed != nil {
		result.Version = outcome.committed.version
	}
	switch {
	case errors.Is(err, errIndexBuildNewerFormat):
		return result, ErrEvsIndexNewerFormat
	case errors.Is(err, errIndexBuildExcluded):
		return result, ErrEvsIndexExcluded
	}
	return result, err
}
