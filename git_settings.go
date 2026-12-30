//go:build !ios_extension && !sidecar_http

// The bundled git's settings, DESIGN-COMPUTE §13's, which GIT's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultGitSettings, protocol
// and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the compute
// skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultGitSettings.
//
// GIT-M13-01 fills the worktree's limits (§13.4's workspace, modes and collisions rows, §13.7's limits) and the
// format limits its readers hold git's files to; GIT-M13-02 the fetch's state and promisor limits; GIT-M13-03 the
// push journal's; GIT-M13-04 the diff's and the renames'; GIT-M13-05 the porcelain's clock and dates; GIT-M13-06 the
// merge's markers and bounds; GIT-M13-07 the tool's output cap and the unsupported counts; GIT-M14-01 the reflog's
// read limit.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"runtime"
	"time"
)

// DESIGN-COMPUTE §13, the bundled git on EVS: its porcelain, merge, stash, tag and grep.
type GitSettings struct {
	// §13.7's file limit: the largest blob a worktree checks out, the store reads whole or writes, and add takes:
	// 50 MiB. A larger one is refused before a byte of it is written. Non-positive refuses every non-empty blob.
	FileByteCount int64
	// §13.7's file count: the most entries a worktree's index holds, and so the most files a checkout writes:
	// 100,000. A tree past it is refused before anything is written. Non-positive refuses every non-empty tree.
	FileCount int
	// The most folders inside one another a tree is read through: 2,048, stock git's core.maxTreeDepth. A deeper tree is
	// refused before anything is written, as one past the numbers below is.
	TreeDepthCount int
	// The most folders of one tree, a folder counted once for each path to it: 1,000,000, ten for each file FileCount
	// allows. The paths of a tree's files together are held to IndexByteCount, which an index of them must fit, and so
	// are its folders'.
	TreeFolderCount int
	// The most memory of the trees a walk holds open at once, those from the root to where it stands: 64 MiB, some half
	// a million entries, where FileCount files all in one folder take a fifth of it.
	TreeOpenByteCount int64
	// The most memory of all trees one walk reads: 1 GiB, some ten million entries, those alike on both sides of a
	// comparison among them.
	TreeReadByteCount int64
	// The largest tree, commit or tag the store reads into memory: 16 MiB, room for a directory of the 100,000 files
	// FileCount allows and a long imported message. Blobs are FileByteCount's. Non-positive refuses every such object.
	ObjectByteCount int64
	// The longest loose object header git writes, `<kind> <size>` and its NUL: 32 bytes, a format limit (a tag's
	// kind and twenty digits of size fit). A header past it is refused as no object's.
	ObjectHeaderByteCount int
	// The largest index the worktree reads: 64 MiB, room for FileCount entries with long paths.
	IndexByteCount int64
	// The largest .git/config read, for its user.* values and its repository format alone: 64 KiB.
	ConfigByteCount int64
	// The largest loose ref, HEAD among them, read: 4 KiB, far past an oid or a `ref: ` line.
	RefByteCount int64
	// The largest packed-refs file read, which only stock git writes in a worktree: 16 MiB.
	PackedRefsByteCount int64
	// The most symbolic refs one read follows before it refuses the chain: 5, git's SYMREF_MAXDEPTH.
	SymbolicRefHopCount int
	// The largest .gitignore or .git/info/exclude read: 100 MiB, git's own PATTERN_MAX_FILE_SIZE; a larger one is
	// passed over, as git passes it over with a warning.
	IgnoreFileByteCount int64
	// The most symbolic links one link's target may pass through as the checkout resolves it inside the worktree:
	// 40, Linux's MAXSYMLINKS. A target that needs more is checked out as a text file naming it, as one that leaves the
	// worktree is.
	SymlinkHopCount int

	// GIT-M13-02's fetch state. The largest kept replay state of one ref read back (.git/ur/refs/): 64 MiB, room for
	// a long history's tip moves, which a source's version is read against.
	ReplayStateByteCount int64
	// The largest of this git's own small files under .git/ur read back: the habits, the state and a promisor locator
	// (.git/ur/promised/): 64 KiB, far past any of them.
	StateFileByteCount int64

	// GIT-M13-03's push journal (.git/ur/journal). The largest journal read back: 1 MiB, room for every attempt of
	// many pushes, each a few hundred bytes.
	JournalByteCount int64
	// §11.8's statement time bounds, which evs holds a push to (evsservice's PushTimeBound and SealTimeBound): a
	// push posts within 10 minutes of its time_ms, and one in parts seals within 30. A journaled attempt still at its
	// base past its bound and the client's JournalResolveMargin is dead. Format values: changing one is a protocol
	// change.
	PushPostBound time.Duration
	PushSealBound time.Duration

	// GIT-M13-04's diff and renames (§13.4's renames row, §13.5's diff row). A file whose first 8,000 bytes hold a NUL
	// is binary, as git reads one.
	BinarySniffByteCount int
	// A pair is a rename where it is at least 50% similar by git's score, git's default; a pair of one basename at
	// this plus 50% of the rest of the way to 100, 75% by default.
	RenameSimilarityPercent     int
	RenameBasenameFactorPercent int
	// Past destinations times sources of 1,000 squared in diff, status and log (diff.renameLimit's default), and
	// 7,000 squared in merge (merge.renameLimit's), similar renames are not searched, as git warns; non-positive is
	// unlimited.
	RenameDiffLimit  int
	RenameMergeLimit int
	// Each destination's 4 best sources kept for the similar pass, and 100 sources holding its blob looked at for an
	// identical rename before one is picked, git's counts.
	RenameCandidateCount int
	RenameIdenticalCount int
	// The similarity score's spans and buckets: a span ends at an LF or after 64 bytes, and its hash picks one of
	// 107,927 buckets (a prime between 2^16 and 2^17). Format values of git's score: parity holds at these alone.
	RenameSpanByteCount int
	RenameSpanBuckets   int
	// The line diff's weights and the diff's text (git_diff_myers.go, git_diff_format.go).
	Diff *GitDiffSettings
	// ur jj over the same repository (jj_settings.go).
	Jj *JjSettings

	// GIT-M13-05's porcelain. The clock a commit's dates and log's relative dates read: nil is real time; a test's
	// fake clock makes them fixed.
	Clock Clock
	// The cutoffs log's relative dates step at (git_log.go).
	RelativeDate *GitRelativeDateSettings
	// The tab stops log's and show's medium format expands a message's tabs to: every 8 columns, git's default.
	MessageTabWidth int

	// GIT-M13-06's merge (§13.5's merge row). A conflict marker's length, git's conflict-marker-size: 7, a format
	// value; each level of a virtual base's merge lengthens its markers by 2, as git's do, so the outer merge reads the
	// inner one's as text.
	MergeMarkerLength     int
	MergeMarkerLengthStep int
	// The histogram line matcher's bound, git's: a line occurring more than 64 times in a region is never matched
	// there, and a region whose only common lines are such lines is matched by Myers's search instead. Parity holds at
	// 64 alone.
	MergeHistogramCount int
	// The most merge bases one merge folds into a virtual base: 64. git folds any number; a history with more is
	// refused rather than merged at unbounded cost.
	MergeBaseCount int
	// How many more commits a walk reads once every one left is older than each it found on one side alone, for
	// commits whose clocks were behind (git_history_walk.go): 5, git's SLOP. More finds what a slower clock hid, at
	// one object read each.
	HistorySlopCount int

	// GIT-M13-07's tool and ur git (§13.6). The most of a command's text, stdout and stderr together, the git tool and
	// git.run return: 256 KiB, the cut said at its end.
	OutputByteCount int
	// The most that the versions of a repository of files hold together, for an agent's git to read them as commits: 64 MiB,
	// read whole for each command. Non-positive sets no limit.
	FilesHistoryByteCount int64
	// The most distinct command names the daemon counts as unsupported: 256. A name past them is not counted, so the
	// counts stay a small local file whatever an agent types.
	UnsupportedNameCount int
	// The longest command name counted: 64 bytes; a longer one is counted under one name standing for all of them.
	UnsupportedNameByteCount int

	// GIT-M14-01's stash, tag and grep. The largest reflog read back, refs/stash's: 16 MiB.
	ReflogByteCount int64

	// The device's packed store (§52.2; git_store.go). The most bytes of pack indexes a store reads whole, together:
	// 64 MiB, some two million objects; an index past what is left of it is searched on disk.
	PackIndexCacheByteCount int64
	// A clone of every path leaves history's file contents to their first read, but for a repo kept offline: false, and
	// true on a phone (Q-JJ-8).
	CloneLazy bool
	// The most objects of a pack an upkeep lists to join it or prune it: 16 million. A larger one is left as it stands,
	// as one with a .keep is.
	PackObjectCount int64
	// The resolved objects one command keeps for the deltas that follow: 64 MiB, and 16 MiB on a phone. Non-positive
	// keeps none.
	PackCacheByteCount int64
	// The longest delta chain a read follows: 4,095, the longest git writes.
	PackReadChainCount int
	// Our own packing. The earlier objects each is tried against: 4, whose packs are at most a tenth larger than those
	// of git's 10 and take half the time to find; non-positive writes every object whole.
	PackTryCount int
	// The longest chain it writes: 50, git's default.
	PackChainCount int
	// The most memory the tries hold at once, all workers together, an object counted twice for the index or the deltas
	// made of it: 64 MiB, and 16 MiB on a phone and in a page. An object over a quarter of it is written whole, streamed.
	PackWindowByteCount int64
	// The largest object a delta is tried for: 16 MiB, and 4 MiB on a phone and in a page. A larger one is written
	// whole, streamed.
	PackDeltaObjectByteCount int64
	// The most processors a fetch's packing takes, each a part of the objects of at least so many bytes: 4, and 16 MiB;
	// 1 on a phone and in a page.
	PackWorkerCount   int
	PackPartByteCount int64
	// zlib's level in a pack: 6, git's default.
	PackCompressionLevel int
	// What a command adds to the store of fewer objects than this stays loose there: 100, git's unpackLimit; more are
	// written as a pack. Non-positive packs everything.
	StoreLooseObjectCount int
	// The bytes of objects a fetch spools to a file, undeflated, before it packs them: 256 MiB, and 64 MiB on a phone.
	StoreSpoolByteCount int64
	// The files of promised blobs a table keeps before a fetch joins them: 16; and the most bytes one is read whole
	// where its file system reads no other way: 64 MiB. Non-positive never joins, and reads none whole.
	PromisedFileCount     int
	PromisedFileByteCount int64
	// The worktrees of a repo whose files a checkout shares blocks with where the file system can: 4; and the smallest
	// file it asks for: 4 KiB, a block, under which nothing is saved. Non-positive counts share with none.
	StoreCloneSourceCount int
	StoreCloneByteCount   int64
	// How long a command waits for another's hold on the store, asking again each interval: 2 minutes, and 20 ms.
	StoreLockTimeout      time.Duration
	StoreLockPollInterval time.Duration
	// How long after the pack directory's own time a listing of it is trusted: 2 seconds, the coarsest time a file
	// system keeps.
	StoreRefreshMargin time.Duration
	// The loose objects and their bytes past which a store packs them: 2,000, and 64 MiB; and the packs past which it
	// joins the small ones: 50. Non-positive never does.
	StoreLoosePackCount     int
	StoreLoosePackByteCount int64
	StorePackCount          int
	// The least bytes of a pack that is joined with others as large whatever their number: 4 MiB, and 1 MiB on a phone.
	// A clone of more than one spool leaves such packs, each with a whole copy of what the others hold too, while what
	// a small fetch brings waits for StorePackCount, so it is not written again and again. Non-positive joins none so.
	StoreJoinByteCount int64
	// The commit-graph is written again once packs newer than it hold an object for each so many commits it names: 4,
	// so many small fetches do not each read the history to write it. A walk reads a commit it lacks as an object.
	StoreGraphCommitCount int64
	// How often a connected device looks at its stores for what is due: 5 minutes; non-positive never does.
	StoreUpkeepInterval time.Duration
	// The largest delta a store's upkeep reads whole where the system git packed it, a file past FileByteCount that a
	// mount took: 512 MiB, git's core.bigFileThreshold, past which it makes none. A file that stands whole is streamed
	// at any size. What is no more than FileByteCount holds the upkeep to that limit too, as a container's store is.
	StoreObjectByteCount int64
	// How long an object no root reaches stays after it was written: 14 days, git's; and the time between two looks for
	// such objects: 1 day.
	StorePruneAge      time.Duration
	StorePruneInterval time.Duration
	// How long the objects of a worktree whose directory is gone stay, and a store none registers with: 30 days
	// (Q-JJ-10).
	StoreForgetAge time.Duration
	// The most commits a registration walks to leave out tips another reaches: 100,000.
	StoreTipWalkCount int
}

// The component's defaults, the only place one is set.
func DefaultGitSettings() *GitSettings {
	settings := &GitSettings{
		FileByteCount:         50 * 1024 * 1024,
		FileCount:             100000,
		TreeDepthCount:        2048,
		TreeFolderCount:       1000000,
		TreeOpenByteCount:     64 * 1024 * 1024,
		TreeReadByteCount:     1024 * 1024 * 1024,
		ObjectByteCount:       16 * 1024 * 1024,
		ObjectHeaderByteCount: 32,
		IndexByteCount:        64 * 1024 * 1024,
		ConfigByteCount:       64 * 1024,
		RefByteCount:          4 * 1024,
		PackedRefsByteCount:   16 * 1024 * 1024,
		SymbolicRefHopCount:   5,
		IgnoreFileByteCount:   100 * 1024 * 1024,
		SymlinkHopCount:       40,
		ReplayStateByteCount:  64 * 1024 * 1024,
		StateFileByteCount:    64 * 1024,
		JournalByteCount:      1024 * 1024,
		PushPostBound:         10 * time.Minute,
		PushSealBound:         30 * time.Minute,

		BinarySniffByteCount:        8000,
		RenameSimilarityPercent:     50,
		RenameBasenameFactorPercent: 50,
		RenameDiffLimit:             1000,
		RenameMergeLimit:            7000,
		RenameCandidateCount:        4,
		RenameIdenticalCount:        100,
		RenameSpanByteCount:         64,
		RenameSpanBuckets:           107927,
		Diff:                        DefaultGitDiffSettings(),
		Jj:                          DefaultJjSettings(),
		RelativeDate:                DefaultGitRelativeDateSettings(),
		MessageTabWidth:             8,

		MergeMarkerLength:     7,
		MergeMarkerLengthStep: 2,
		MergeHistogramCount:   64,
		MergeBaseCount:        64,
		HistorySlopCount:      5,

		OutputByteCount:          256 * 1024,
		FilesHistoryByteCount:    64 * 1024 * 1024,
		UnsupportedNameCount:     256,
		UnsupportedNameByteCount: 64,

		ReflogByteCount: 16 * 1024 * 1024,

		PackIndexCacheByteCount:  64 * 1024 * 1024,
		PackObjectCount:          16 * 1000 * 1000,
		PackCacheByteCount:       64 * 1024 * 1024,
		PackReadChainCount:       4095,
		PackTryCount:             4,
		PackChainCount:           50,
		PackWindowByteCount:      64 * 1024 * 1024,
		PackDeltaObjectByteCount: 16 * 1024 * 1024,
		PackWorkerCount:          4,
		PackPartByteCount:        16 * 1024 * 1024,
		PackCompressionLevel:     6,
		StoreLooseObjectCount:    100,
		StoreSpoolByteCount:      256 * 1024 * 1024,
		PromisedFileCount:        16,
		PromisedFileByteCount:    64 * 1024 * 1024,
		StoreCloneSourceCount:    4,
		StoreCloneByteCount:      4 * 1024,
		StoreLockTimeout:         2 * time.Minute,
		StoreLockPollInterval:    20 * time.Millisecond,
		StoreRefreshMargin:       2 * time.Second,
		StoreLoosePackCount:      2000,
		StoreLoosePackByteCount:  64 * 1024 * 1024,
		StorePackCount:           50,
		StoreJoinByteCount:       4 * 1024 * 1024,
		StoreGraphCommitCount:    4,
		StoreUpkeepInterval:      5 * time.Minute,
		StoreObjectByteCount:     512 * 1024 * 1024,
		StorePruneAge:            14 * 24 * time.Hour,
		StorePruneInterval:       24 * time.Hour,
		StoreForgetAge:           30 * 24 * time.Hour,
		StoreTipWalkCount:        100000,
	}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		// a phone keeps file contents once they are read (Q-JJ-8)
		settings.CloneLazy = true
	}
	if runtime.GOOS == "ios" || runtime.GOOS == "android" || runtime.GOOS == "js" {
		settings.packLight()
	}
	return settings
}

// Packs in the memory of a phone or a page's Worker, on one processor (§52.2's packing row).
func (self *GitSettings) packLight() {
	self.PackCacheByteCount = 16 * 1024 * 1024
	self.PackWindowByteCount = 16 * 1024 * 1024
	self.PackDeltaObjectByteCount = 4 * 1024 * 1024
	self.PackWorkerCount = 1
	self.StoreSpoolByteCount = 64 * 1024 * 1024
	self.StoreJoinByteCount = 1024 * 1024
}
