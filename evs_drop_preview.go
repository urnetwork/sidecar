//go:build !ios_extension

// The drop's dry run and listing (§11.7's cli row, §11.13's preview row, §11.20's drop routes; D-MCP-32, FS-93;
// DESIGN-DETAILS 10.2.4's dry run row; EVS2-M10-20): what `ur history drop` shows before it signs, what MCP's
// evs_drop_preview and §18.5's SidecarEvs call, and `ur history drops`.
//
//	paths      each named path a lineage (evs_drop_lineage.go); --recursive adds every file below a directory, each a
//	           lineage, from verified listings; --follow adds the paths each file had before, through file_id
//	           (evs_drop_follow.go), and says what it leaves out; one command's lineages ride one DROP while they fit
//	           its bounds, and past them
//	           the command cuts them into batches at lineage boundaries, each its own dry run and DROP push
//	           (evsDropBatches; EVS2-M10-21), confirmed once as one command
//	keep       a completed dry run is kept on the client for DropHistory to name by its first batch's preview id
//	           (evs_drop_push.go); --resume reads evs's results for dry runs it filed before, walking the lineages
//	           again and filing nothing
//	dry run    POST .../drops/preview {ref_id, paths} with each lineage, through_version, count and listed_sha256, its
//	           map_parts left empty; then GET .../drops/preview/<preview_id> every DropPreviewPollInterval, at most
//	           DropPreviewPollCount times, until done. A path whose list_match is false stops the command with
//	           ErrEvsDropListMismatch and the resolved count; one whose linked is false with ErrEvsDropUnlinked; a dry
//	           run the store ended without an answer, as under an unsure clock, with ErrEvsDropPreviewFailed. Its
//	           map_parts are copied into the lineage, the one field taken from evs, on which only the job's own read
//	           cost rests. It reports versions, freed, shared, inline, packed and young bytes
//	stays      what the drop does not take, said before the person agrees (Stays): content held inline lies in its
//	           push's record, which a drop leaves in the store, sealed and unserved, no clean-up being scheduled (owner
//	           decision 247); a device that keeps full copies has it until its next sync after the drop is done
//	           (evs_mirror_format2.go), said where a designation this device reads names one for the repo, and in
//	           general words where it cannot read them (FullCopies); and a device away from the store has not met the
//	           drop, so it opens what its cache holds
//	quota      a preview is an admin's act but no drop, so MCP may call it (D-MCP-32), within the network's
//	           evs_drop_previews_per_day, which evs counts
//	Drops      GET .../drops: each drop's status, with the names of the paths this device knows that its lineages
//	           cover, at most DropNamesCount (I-13: names stay on the device). A DROP's body is read from its push's
//	           record by the statement at the drop's version as this device's verified reader holds it: the walk of a
//	           head read from the ref's pin, one a listing, or at or below that pin the statement evs's log serves,
//	           verified on its own (dropStatement); the statement must be the table's DROP, and its body a drop of
//	           the table's drop id. Else the body comes from the bodies this device checked and keeps
//	           (evs_drop_state.go); a drop whose body this device cannot read is listed with no names. Each state evs
//	           reports raises history_drop once (EVS2-M10-22): pending, cancelled, executing (an observed drop
//	           too, which is checked and not deleted yet), done (a held drop too) and refused. A drop or cancel this device committed is listed at once,
//	           before the table has it (evs_drop_word.go)
//
// On every leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What a dry run is asked.
type EvsDropPreviewArgs struct {
	// The ref's name bytes: nil is main.
	RefName []byte
	// Raw names joined by /.
	Paths []string
	// Every file below each directory named, each a lineage.
	Recursive bool
	// The directory the person named, where Paths are the files below it that they were shown: what EvsDropConfirmText
	// then asks them to type. Each path must be below it. Not with Recursive.
	Under string
	// The paths each file had before too, by its file_id (evs_drop_follow.go).
	Follow bool
	// Dry runs evs already holds, each batch's preview id in order: the lineages are walked again and evs read for
	// the results, nothing filed (`ur history drop --resume`). Their count must be the batches' the walk makes.
	ResumePreviewIds [][]byte
	// Files each batch's dry run and waits for none (`ur history drop --detach`): the answer names each batch's
	// preview id and holds no figures, and no drop can name it until a resume reads it done.
	Detach bool
}

// One DROP push's worth of a dry run: lineages within one DROP's bounds, cut at lineage boundaries in body order, and
// evs's dry run of them (EVS2-M10-21).
type EvsDropPreviewBatch struct {
	PreviewId []byte
	Lineages  []*EvsDropLineage
	// versions listed, and the bytes evs's resolve reported
	VersionCount uint64
	FreedBytes   uint64
	SharedBytes  uint64
	InlineBytes  uint64
	PackedBytes  uint64
	YoungBytes   uint64
	// the changes of this device that go with it, as they stood at the dry run (evs_queue_drop.go): none is added later
	unsent []*evsQueueDropChange
	// the push that dropped it, once one committed (evs_drop_push.go)
	committed *EvsDropPushResult
}

// A dry run's lineages and evs's figures.
type EvsDropPreview struct {
	// The first batch's preview id: what DropHistory names.
	PreviewId []byte
	// The ref, and the paths the dry run was asked for as the person named them (EvsDropConfirmText).
	RefName    []byte
	NamedPaths []string
	// Each name is a directory, whose files below it are the lineages.
	NamedFolder bool
	// The paths each file had before were asked for: those found are among Lineages, by their LaterPath, and those that
	// are not in the drop, or may be missing from it, are here.
	Follow  bool
	LeftOut []*EvsDropLeftOut
	// Every batch's lineages in order, and the batches, one DROP push each.
	Lineages []*EvsDropLineage
	Batches  []*EvsDropPreviewBatch
	// versions listed in all, and the bytes evs's resolve reported, summed over the batches. A person is told OldVersionCount
	VersionCount uint64
	FreedBytes   uint64
	SharedBytes  uint64
	InlineBytes  uint64
	PackedBytes  uint64
	YoungBytes   uint64
	// Until when a device that keeps full copies of the network's repos has the content, for a person before they agree:
	// one of EvsDropFullCopies and EvsDropFullCopiesUnread, or "" where no designation names such a device for the repo.
	FullCopies string
	// How many changes that this device made to the deleted files among them, and never stored, go too once the drop is
	// carried out (evs_queue_drop.go): nobody else has them. It counts the batches' own lists, which are what goes.
	UnsentCount int
	repoId      Id
}

// What a dry run says that a drop leaves.
const (
	// Listed content held inline, a checkpoint whose key block and record pad to at most EvsInlineMaxByteCount: a file
	// of up to 16,136 bytes. The drop's own answer says this much again.
	EvsDropSmallFilesStay = "Small files (up to about 16 KB) aren't deleted. They stay encrypted in storage, but can't be opened from there."
	// The same before the person agrees, with what to do for a secret, the reason most drops are made.
	EvsDropSmallFiles = EvsDropSmallFilesStay + " If one held a password or a key, change it."
	// Every drop's: a device that has not met it serves its cache.
	EvsDropOfflineDevices = "A device that is offline can still open old versions it opened before."
	// Every drop's too: no restore point records which version its copy is of, so an executed drop finds none to remove
	// (mcp/restore_drop.go).
	EvsDropRestorePoints = "Copies this device made for undoing an agent's changes stay on it too."
	// a designation names a device for the repo
	EvsDropFullCopies = "Your full copies still have this content until they catch up."
	// this device cannot read which devices are set to
	EvsDropFullCopiesUnread = "If one of your devices keeps full copies, it still has this content until it catches up."
)

// What the drop leaves, a sentence each, for a person before they agree.
func (self *EvsDropPreview) Stays() []string {
	sentences := []string{}
	if 0 < self.InlineBytes {
		sentences = append(sentences, EvsDropSmallFiles)
	}
	if self.FullCopies != "" {
		sentences = append(sentences, self.FullCopies)
	}
	for _, left := range self.LeftOut {
		if left.Path == "" {
			sentences = append(sentences, fmt.Sprintf("%s: %s.", left.LaterPath, left.Reason))
		} else {
			sentences = append(sentences, fmt.Sprintf("%s, an earlier path of %s: %s.", left.Path, left.LaterPath, left.Reason))
		}
	}
	if self.Follow {
		sentences = append(sentences, EvsDropFollowMoved)
	}
	return append(sentences, EvsDropOfflineDevices, EvsDropRestorePoints)
}

// Which of the two holds for repoId at view, services opening the designations.
func evsDropFullCopiesOf(view GkmAuthView, repoId Id, services EvsMirrorServicesFunction) string {
	state, ok := view.(*ConfigState)
	if !ok || state == nil {
		return EvsDropFullCopiesUnread
	}
	if _, err := state.Acl(); err != nil {
		// Indexers answers none for such a state
		return EvsDropFullCopiesUnread
	}
	unread := false
	for _, indexer := range state.Indexers() {
		if !slices.Contains(evsMirrorIndexerRepos(state, indexer), repoId) {
			continue
		}
		if evsMirrorDesignated(indexer, services) {
			return EvsDropFullCopies
		}
		if services == nil {
			unread = true
		} else if _, opened := services(indexer); !opened {
			unread = true
		}
	}
	if unread {
		return EvsDropFullCopiesUnread
	}
	return ""
}

// evsDropFullCopiesOf at the client's newest verified state, the designations opened with the config repo's keys, each
// ask bounded by RequestTimeout.
func (self *EvsRepo) dropFullCopies(ctx context.Context) string {
	args := self.client.args
	if args.Config == nil {
		return EvsDropFullCopiesUnread
	}
	view := args.Config()
	state, ok := view.(*ConfigState)
	if !ok || state == nil || args.Gkm == nil {
		return evsDropFullCopiesOf(view, self.repoId, nil)
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return evsDropFullCopiesOf(view, self.repoId, nil)
	}
	return evsDropFullCopiesOf(view, self.repoId, ConfigIndexerServicesOpener(func(generation uint64) *EvsRepoKey {
		keyCtx, cancel := context.WithTimeout(ctx, self.client.settings.RequestTimeout)
		defer cancel()
		key, err := args.Gkm.RepoKey(keyCtx, configRepoId, generation)
		if err != nil {
			return nil
		}
		return key
	}))
}

// lineages, in body order, cut into DROP pushes at lineage boundaries, each within one DROP's bounds: at most
// DropMaxPathCount lineages, lists of at most DropMaxListedCount values, and a body within DropMaxBodyByteCount once
// the dry run's map_parts are in it, which is reckoned at their largest (§11.7's action row; DESIGN-DETAILS 10.2.4's
// bounds row). A lineage alone past a bound was refused when it was walked (ErrEvsDropTooLarge).
func evsDropBatches(format *EvsFormatSettings, lineages []*EvsDropLineage) [][]*EvsDropLineage {
	fixed := proto.Size(&protocol.EvsDropHistory{
		DropId: make([]byte, 16), Action: evsDropActionDrop, NotBeforeMs: math.MaxInt64, PreviewId: make([]byte, 16),
	})
	pathSize := func(lineage *EvsDropLineage) int {
		largest := proto.Clone(lineage.DropPath).(*protocol.EvsDropPath)
		for i := range largest.MapParts {
			largest.MapParts[i] = uint32(format.PathMapMaxPartCount)
		}
		return protowire.SizeTag(6) + protowire.SizeBytes(proto.Size(largest))
	}
	batches := [][]*EvsDropLineage{}
	batch := []*EvsDropLineage{}
	bodySize, listedCount := fixed, 0
	for _, lineage := range lineages {
		size, count := pathSize(lineage), int(lineage.DropPath.GetCount())
		if 0 < len(batch) && (format.DropMaxPathCount <= len(batch) || format.DropMaxBodyByteCount < bodySize+size ||
			format.DropMaxListedCount < listedCount+count) {
			batches = append(batches, batch)
			batch, bodySize, listedCount = []*EvsDropLineage{}, fixed, 0
		}
		batch = append(batch, lineage)
		bodySize += size
		listedCount += count
	}
	if 0 < len(batch) {
		batches = append(batches, batch)
	}
	return batches
}

// How many old versions the drop takes, for a person (EvsDropLineage.OldVersions). None is a drop that has nothing to do.
func (self *EvsDropPreview) OldVersionCount() uint64 {
	count := 0
	for _, lineage := range self.Lineages {
		count += len(lineage.OldVersions())
	}
	return uint64(count)
}

// The error of a dry run that a person asked for and that found no old version, nil for any other.
func (self *EvsDropPreview) Nothing() error {
	if self.OldVersionCount() == 0 {
		return fmt.Errorf("%w: there is no older version to drop", ErrEvsDropPath)
	}
	return nil
}

// The dry run of a drop of args' paths: see the file header.
func (self *EvsRepo) DropHistoryPreview(ctx context.Context, args *EvsDropPreviewArgs) (*EvsDropPreview, error) {
	named := slices.Clone(args.Paths)
	if args.Under != "" {
		if len(args.Paths) == 0 || args.Recursive {
			return nil, fmt.Errorf("%w: a directory with no files named below it", ErrEvsDropPath)
		}
		named = []string{args.Under}
	}
	for _, path := range args.Paths {
		if args.Under != "" && !strings.HasPrefix(path, args.Under+"/") {
			return nil, fmt.Errorf("%w: a file that is not below the directory named", ErrEvsDropPath)
		}
		if err := self.admitContent(ctx, evsContentName, path); err != nil {
			return nil, err
		}
	}
	refName := args.RefName
	if refName == nil {
		refName = EvsMainRefName
	}
	paths, err := self.dropPaths(ctx, refName, args.Paths, args.Recursive)
	if err != nil {
		return nil, err
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	preview := &EvsDropPreview{RefName: refName, NamedPaths: named, NamedFolder: args.Recursive || args.Under != "", Follow: args.Follow, repoId: self.repoId}
	kept := false
	defer func() {
		// a dry run no drop can name takes its lists on disk with it
		if !kept {
			preview.close()
		}
	}()
	// the dry run's lists share one budget (owner decision 815)
	budget := self.client.newBlobBudget()
	for _, path := range paths {
		lineage, err := self.dropLineage(ctx, refName, path, budget)
		if err != nil {
			return nil, err
		}
		if args.Recursive && !args.Follow && len(lineage.OldVersions()) == 0 {
			// a file of the folder with nothing to drop isn't written again for it
			lineage.Close()
			continue
		}
		preview.Lineages = append(preview.Lineages, lineage)
	}
	if len(preview.Lineages) == 0 {
		return nil, preview.Nothing()
	}
	if args.Follow {
		found, leftOut, err := self.dropFollow(ctx, refName, refId, preview.Lineages, budget)
		if err != nil {
			return nil, err
		}
		preview.Lineages, preview.LeftOut = append(preview.Lineages, found...), leftOut
	}
	for _, lineage := range preview.Lineages {
		preview.VersionCount += uint64(lineage.DropPath.GetCount())
	}
	// the lineages sorted as a DROP's body holds them: by their newest token path's bytes
	slices.SortStableFunc(preview.Lineages, func(a *EvsDropLineage, b *EvsDropLineage) int {
		return evsDropNewestTokenPathCompare(a.DropPath, b.DropPath)
	})
	cut := evsDropBatches(DefaultEvsFormatSettings(), preview.Lineages)
	if 0 < len(args.ResumePreviewIds) && len(args.ResumePreviewIds) != len(cut) {
		return nil, fmt.Errorf("%w: %d dry runs to resume for %d batches", ErrEvsDropListMismatch, len(args.ResumePreviewIds), len(cut))
	}
	for i, lineages := range cut {
		batch := &EvsDropPreviewBatch{Lineages: lineages}
		var resume []byte
		if 0 < len(args.ResumePreviewIds) {
			resume = args.ResumePreviewIds[i]
		}
		if err := self.previewBatch(ctx, refId, batch, resume, args.Detach); err != nil {
			return nil, err
		}
		preview.Batches = append(preview.Batches, batch)
		preview.FreedBytes += batch.FreedBytes
		preview.SharedBytes += batch.SharedBytes
		preview.InlineBytes += batch.InlineBytes
		preview.PackedBytes += batch.PackedBytes
		preview.YoungBytes += batch.YoungBytes
	}
	preview.PreviewId = preview.Batches[0].PreviewId
	preview.FullCopies = self.dropFullCopies(ctx)
	for _, batch := range preview.Batches {
		if batch.unsent, err = self.client.writeQueue().changesOfBatch(self, refName, batch); err != nil {
			return nil, err
		}
		preview.UnsentCount += len(batch.unsent)
	}
	if !args.Detach {
		self.client.keepDropPreview(preview)
		kept = true
	}
	return preview, nil
}

// Takes every lineage's list on disk away. Safe to call again.
func (self *EvsDropPreview) close() {
	for _, lineage := range self.Lineages {
		lineage.Close()
	}
}

// One batch's dry run: filed, or resumed by its preview id, then read until done, every path's list matching and
// linked, and its map_parts copied into the lineages.
func (self *EvsRepo) previewBatch(ctx context.Context, refId Id, batch *EvsDropPreviewBatch, resume []byte, detach bool) error {
	previewId := resume
	if previewId == nil {
		request := &protocol.EvsDropPreviewRequest{RefId: refId.Bytes()}
		for _, lineage := range batch.Lineages {
			// evs finds the part of each link where the request names none, and holds it to those that are named
			asked := proto.Clone(lineage.DropPath).(*protocol.EvsDropPath)
			asked.MapParts = nil
			request.Paths = append(request.Paths, asked)
		}
		started := &protocol.EvsDropPreviewReply{}
		call := &evsCall{
			route:  "POST /evs/v1/repos/{repo_id}/drops/preview",
			method: http.MethodPost,
			path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/drops/preview",
			repoId: self.repoId,
			role:   evsScopeAdmin,
			body:   request,
			// the dry run's queuing answers 202 {preview_id}
			accepted: true,
		}
		if err := self.client.http.callMessage(ctx, call, started); err != nil {
			return err
		}
		previewId = started.GetPreviewId()
	}
	if len(previewId) != 16 {
		return fmt.Errorf("%w: a dry run with no preview id", ErrEvsReplyInvalid)
	}
	batch.PreviewId = bytes.Clone(previewId)
	if detach {
		return nil
	}
	reply, err := self.waitDropPreview(ctx, batch.PreviewId)
	if err != nil {
		return err
	}
	if len(reply.GetPaths()) != len(batch.Lineages) {
		return fmt.Errorf("%w: a dry run answering %d of %d paths", ErrEvsReplyInvalid, len(reply.GetPaths()), len(batch.Lineages))
	}
	for i, result := range reply.GetPaths() {
		lineage := batch.Lineages[i]
		switch {
		case !result.GetListMatch():
			return fmt.Errorf("%w: lineage %d lists %d versions where evs resolved %d", ErrEvsDropListMismatch, i, lineage.DropPath.GetCount(), result.GetCount())
		case !result.GetLinked():
			return fmt.Errorf("%w: lineage %d", ErrEvsDropUnlinked, i)
		case len(result.GetMapParts()) != len(lineage.DropPath.GetMapParts()):
			return fmt.Errorf("%w: a dry run's map parts for %d of %d older entries", ErrEvsReplyInvalid, len(result.GetMapParts()), len(lineage.DropPath.GetMapParts()))
		}
		lineage.DropPath.MapParts = slices.Clone(result.GetMapParts())
		batch.VersionCount += uint64(lineage.DropPath.GetCount())
	}
	batch.FreedBytes, batch.SharedBytes, batch.InlineBytes = reply.GetFreedBytes(), reply.GetSharedBytes(), reply.GetInlineBytes()
	batch.PackedBytes, batch.YoungBytes = reply.GetPackedBytes(), reply.GetYoungBytes()
	return nil
}

// Orders two lineages by their newest token path's bytes, then their newest epoch.
func evsDropNewestTokenPathCompare(a *protocol.EvsDropPath, b *protocol.EvsDropPath) int {
	newestOf := func(path *protocol.EvsDropPath) ([]byte, uint64) {
		if len(path.GetLineage()) == 0 {
			return nil, 0
		}
		return bytes.Join(path.GetLineage()[0].GetTokenPath(), nil), path.GetLineage()[0].GetEpoch()
	}
	aPath, aEpoch := newestOf(a)
	bPath, bEpoch := newestOf(b)
	if order := bytes.Compare(aPath, bPath); order != 0 {
		return order
	}
	switch {
	case aEpoch < bEpoch:
		return -1
	case bEpoch < aEpoch:
		return 1
	}
	return 0
}

// GET .../drops/preview/<preview_id> until done, every DropPreviewPollInterval, at most DropPreviewPollCount times.
func (self *EvsRepo) waitDropPreview(ctx context.Context, previewId []byte) (*protocol.EvsDropPreviewReply, error) {
	call := &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/drops/preview/{preview_id}",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/drops/preview/" + evsUrlId(Id(previewId)),
		repoId: self.repoId,
		role:   evsScopeAdmin,
		retry:  true,
	}
	for poll := 0; poll < max(1, self.client.settings.DropPreviewPollCount); poll += 1 {
		reply := &protocol.EvsDropPreviewReply{}
		if err := self.client.http.callMessage(ctx, call, reply); err != nil {
			return nil, err
		}
		switch reply.GetState() {
		case protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_DONE:
			return reply, nil
		case protocol.EvsDropPreviewState_EVS_DROP_PREVIEW_FAILED:
			return nil, ErrEvsDropPreviewFailed
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.client.clock.After(self.client.settings.DropPreviewPollInterval):
		}
	}
	return nil, fmt.Errorf("%w: the dry run did not finish in %d reads", ErrEvsReplyInvalid, self.client.settings.DropPreviewPollCount)
}

// The paths a drop of named paths covers: each one, and with recursive every file below a directory, from verified
// listings, at most the most lineages a DROP takes.
func (self *EvsRepo) dropPaths(ctx context.Context, refName []byte, named []string, recursive bool) ([]string, error) {
	paths := []string{}
	seen := map[string]bool{}
	add := func(path string) error {
		if seen[path] {
			return nil
		}
		if DefaultEvsFormatSettings().DropMaxPathCount <= len(paths) {
			return fmt.Errorf("%w: more than %d paths", ErrEvsDropTooLarge, DefaultEvsFormatSettings().DropMaxPathCount)
		}
		seen[path] = true
		paths = append(paths, path)
		return nil
	}
	for _, path := range named {
		if !recursive {
			if err := add(path); err != nil {
				return nil, err
			}
			continue
		}
		listing, err := self.List(ctx, &EvsReadArgs{RefName: refName, Path: path, Fresh: true})
		if err != nil && !errors.Is(err, ErrEvsPathKind) {
			return nil, err
		}
		if err != nil {
			// a file, not a directory
			if err := add(path); err != nil {
				return nil, err
			}
			continue
		}
		level := []*EvsListing{listing}
		for depth := 0; 0 < len(level); depth += 1 {
			if EvsTokenPathMaxLength < depth {
				return nil, fmt.Errorf("%w: %d levels", ErrEvsPlanRemoveDepth, depth)
			}
			next := []*EvsListing{}
			for _, directory := range level {
				for _, entry := range directory.Entries {
					child := string(entry.Name)
					if directory.Path != "" {
						child = directory.Path + "/" + child
					}
					if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
						below, err := self.List(ctx, &EvsReadArgs{RefName: refName, Path: child})
						if err != nil {
							return nil, err
						}
						next = append(next, below)
						continue
					}
					if err := add(child); err != nil {
						return nil, err
					}
				}
			}
			level = next
		}
	}
	return paths, nil
}

// One drop as `ur history drops` lists it: its status, and the paths this device knows that its lineages cover.
type EvsDrop struct {
	Status *protocol.EvsDropStatus
	Paths  []string
}

// Why a drop past its time has not ended, for a person; "" for a drop with nothing to explain. One that is checked waits
// for the server to delete again (§19.11's format2.drop: observe). Of a pending one evs came to the DROP late, and what
// it keeps does not show whether the drop already ran, so it deletes nothing until it does.
func (self *EvsDrop) WaitText() string {
	if self.Status.GetState() == protocol.EvsDropState_EVS_DROP_OBSERVED {
		return "checked, not deleted yet: the server deletes nothing for now, and this goes on when it does"
	}
	if self.Status.GetState() == protocol.EvsDropState_EVS_DROP_PENDING && self.Status.GetReason() == protocol.EvsDropRefusal_EVS_DROP_REFUSAL_UNPROVEN {
		return "it waits: the server can't tell whether this drop already ran, so it deletes nothing for now"
	}
	return ""
}

// What Drops is asked.
type EvsDropsArgs struct {
	// The ref whose drops are named; nil is main.
	RefName []byte
	// The paths this device knows on the ref, which a drop's lineages are matched against.
	KnownPaths []string
}

// evs's answer on a repo's drops.
type evsDropTable struct {
	// Those of the last 30 days oldest first, and, by its id and state alone, each one cancelled or refused for the
	// repo's life.
	statuses []*protocol.EvsDropStatus
	// evs's clock as it answered, by the answer's Date; zero where it gave none.
	at time.Time
}

// Asks evs for the repo's drops, with its clock as it answers. A body that does not parse is ErrEvsReplyInvalid.
func (self *EvsRepo) dropTable(ctx context.Context) (*evsDropTable, error) {
	call := &evsCall{
		route:  "GET /evs/v1/repos/{repo_id}/drops",
		method: http.MethodGet,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/drops",
		repoId: self.repoId,
		role:   evsScopeRead,
		retry:  true,
	}
	response, err := self.client.http.send(ctx, call)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := readEvsResponseBody(response.Body, call.route, self.client.http.settings.ReplyMaxByteCount)
	if err != nil {
		return nil, err
	}
	reply := &protocol.EvsDropsReply{}
	if err := proto.Unmarshal(body, reply); err != nil {
		return nil, fmt.Errorf("%w: %s: a body that does not parse", ErrEvsReplyInvalid, call.route)
	}
	table := &evsDropTable{statuses: reply.GetDrops()}
	if at, err := http.ParseTime(response.Header.Get("Date")); err == nil {
		table.at = at
	}
	return table, nil
}

// dropTable's statuses, for a reader that needs no clock of evs's.
func (self *EvsRepo) dropStatuses(ctx context.Context) ([]*protocol.EvsDropStatus, error) {
	table, err := self.dropTable(ctx)
	if err != nil {
		return nil, err
	}
	return table.statuses, nil
}

// The repo's drops: see the file header.
func (self *EvsRepo) Drops(ctx context.Context, args *EvsDropsArgs) ([]*EvsDrop, error) {
	if err := self.admitContent(ctx, evsContentName, ""); err != nil {
		return nil, err
	}
	table, err := self.dropTable(ctx)
	if err != nil {
		return nil, err
	}
	refName := args.RefName
	if refName == nil {
		refName = EvsMainRefName
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, err
	}
	drops := []*EvsDrop{}
	// the ref's head, read once the first drop on it needs its body, and what that read answered
	var head *EvsVerifiedHead
	var headErr error
	headOnce := func() (*EvsVerifiedHead, error) {
		if head == nil && headErr == nil {
			head, headErr = self.readHeadAlone(ctx, refId, true)
		}
		return head, headErr
	}
	for _, status := range self.withDropWords(table.statuses) {
		drop := &EvsDrop{Status: status}
		drops = append(drops, drop)
		if bytes.Equal(status.GetRefId(), refId.Bytes()) && 0 < len(args.KnownPaths) {
			body, err := func() (*protocol.EvsDropHistory, error) {
				head, err := headOnce()
				if err != nil {
					return nil, err
				}
				return self.dropBody(ctx, head, status)
			}()
			if err != nil {
				body = self.keptDropBody(refId, status)
			}
			if body != nil {
				if drop.Paths, err = self.dropNames(ctx, body, args.KnownPaths); err != nil {
					return nil, err
				}
			}
		}
		// history_drop at each state evs reports, once a state (EVS2-M10-22): a held drop reads done
		if state, ok := SidecarDropStateOf(status.GetState()); ok {
			dropId, dropErr := IdFromBytes(status.GetDropId())
			statusRefId, refErr := IdFromBytes(status.GetRefId())
			if dropErr == nil && refErr == nil {
				event := &SidecarHistoryDrop{RepoId: self.repoId, RefId: statusRefId, DropId: dropId, State: state, NotBefore: evsTime(status.GetNotBeforeMs())}
				if 0 < len(drop.Paths) {
					event.Path = drop.Paths[0]
				}
				self.client.raiseHistoryDropOnce(event)
			}
		}
	}
	return drops, nil
}

// The paths of files this device can name on refName's head, from verified listings, at most DropNamesCount: what
// Drops matches a drop's lineages against (I-13: names stay on the device).
func (self *EvsRepo) KnownPaths(ctx context.Context, refName []byte) ([]string, error) {
	known := []string{}
	level := []string{""}
	for depth := 0; 0 < len(level) && len(known) < self.client.settings.DropNamesCount; depth += 1 {
		if EvsTokenPathMaxLength < depth {
			break
		}
		next := []string{}
		for _, directory := range level {
			listing, err := self.List(ctx, &EvsReadArgs{RefName: refName, Path: directory, Fresh: depth == 0})
			if err != nil {
				return nil, err
			}
			for _, entry := range listing.Entries {
				path := string(entry.Name)
				if directory != "" {
					path = directory + "/" + path
				}
				if entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
					next = append(next, path)
				} else if len(known) < self.client.settings.DropNamesCount {
					known = append(known, path)
				}
			}
		}
		level = next
	}
	return known, nil
}

// A drop's body this device checked and keeps (evs_drop_state.go), nil for none: what names a drop whose push record
// this device does not read.
func (self *EvsRepo) keptDropBody(refId Id, status *protocol.EvsDropStatus) *protocol.EvsDropHistory {
	dropId, err := IdFromBytes(status.GetDropId())
	if err != nil {
		return nil
	}
	body, _, statementBytes, ok, err := self.client.dropBodies().get(self.repoId, refId, dropId)
	if err != nil || !ok {
		return nil
	}
	statement, err := ParseEvsStatementFormat2(statementBytes)
	if err != nil {
		return nil
	}
	lists, err := NewEvsDropLists(statement.Push, body)
	if err != nil {
		return nil
	}
	return lists.History()
}

// The DROP statement a drop table's status names, at its version on the ref of head, a head read from the ref's pin and
// verified (readHeadAlone), from where this device's verified reader holds it (DESIGN-DETAILS 10.2.3's H1, §11.9's
// judged and trusts rows): above the pin that read asked at, the statement its walk verified and the chain placed at
// that version; at or below it, where the reader keeps no statement, the one evs's log serves at that version,
// verified on its own as any statement below a pin is, its signature, ref and refs table held and its base below the
// version, where it stands being evs's word. Either way it must be the status's push with a DROP's flag alone, else
// ErrEvsDropNotPending, as for a version past head or one the log does not serve. One that does not verify answers
// as VerifyStatement does.
func (self *EvsRepo) dropStatement(ctx context.Context, head *EvsVerifiedHead, status *protocol.EvsDropStatus) (*EvsVerifiedStatement, error) {
	version := status.GetVersion()
	if version == 0 || head.Version < version {
		return nil, fmt.Errorf("%w: a drop at version %d of a ref whose verified head is at %d", ErrEvsDropNotPending, version, head.Version)
	}
	statement, walked := head.StatementAt(version)
	if !walked {
		logged, err := self.client.readLog(ctx, self.repoId, head.RefId, version, version)
		if err != nil {
			return nil, err
		}
		var sent []byte
		for _, read := range logged {
			if read.GetVersion() == version {
				sent = read.GetStatement()
			}
		}
		if len(sent) == 0 {
			return nil, fmt.Errorf("%w: evs's log serves no statement at the drop's version %d", ErrEvsDropNotPending, version)
		}
		verified, err := self.client.verifier.verifyAlone(ctx, sent, self.repoId, head.RefId, version)
		if err != nil {
			return nil, err
		}
		statement = &EvsVerifiedStatement{Version: version, Statement: verified}
	}
	push := statement.Statement.Push
	if !bytes.Equal(push.GetPushId(), status.GetPushId()) || push.GetFlags() != uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) {
		return nil, fmt.Errorf("%w: the statement at the drop's version is no DROP of its push", ErrEvsDropNotPending)
	}
	if version <= push.GetBaseVersion() {
		// a push commits past the head it read: no statement on this base stands at this version
		return nil, fmt.Errorf("%w: a DROP on base %d served at version %d", ErrEvsDropNotPending, push.GetBaseVersion(), version)
	}
	return statement, nil
}

// The DROP body a drop table's status names: the statement dropStatement finds at its version, then its push's
// record, read by that statement's push id and version and checked against it, a push in parts read whole
// (pushContentElided): the body has its own signed hash, so the kept head beside it, which evs withholds once a later drop
// of the path lists it, is not needed. The body must be a drop's, action 1, of the status's drop id, else
// ErrEvsDropNotPending.
func (self *EvsRepo) dropBody(ctx context.Context, head *EvsVerifiedHead, status *protocol.EvsDropStatus) (*protocol.EvsDropHistory, error) {
	_, content, err := self.dropContent(ctx, head, status)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	return content.Payload.Drop.History, nil
}

// dropBody's statement and its push's checked record: the body, and the changes its push made, its kept heads and index
// rewrites, whose entries may be withheld. The caller closes it.
func (self *EvsRepo) dropContent(ctx context.Context, head *EvsVerifiedHead, status *protocol.EvsDropStatus) (*EvsVerifiedStatement, *evsPushContent, error) {
	statement, err := self.dropStatement(ctx, head, status)
	if err != nil {
		return nil, nil, err
	}
	// a later drop may have taken what this push itself wrote
	content, err := self.pushContentElided(ctx, head, statement)
	if err != nil {
		return nil, nil, err
	}
	if content.Payload.Drop == nil || content.Payload.Drop.History == nil {
		content.Close()
		return nil, nil, fmt.Errorf("%w: a drop's push with no body", ErrEvsReplyInvalid)
	}
	history := content.Payload.Drop.History
	if history.GetAction() != evsDropActionDrop || !bytes.Equal(history.GetDropId(), status.GetDropId()) {
		content.Close()
		return nil, nil, fmt.Errorf("%w: the DROP at the drop's version is not the drop its entry names", ErrEvsDropNotPending)
	}
	return statement, content, nil
}

// The known paths a DROP's lineages cover, at most DropNamesCount: a path whose token path in a lineage entry's epoch
// is that entry's.
func (self *EvsRepo) dropNames(ctx context.Context, body *protocol.EvsDropHistory, known []string) ([]string, error) {
	keys := newEvsReadKeys(self)
	covered := map[string]bool{}
	for _, path := range body.GetPaths() {
		for _, entry := range path.GetLineage() {
			covered[fmt.Sprint(entry.GetEpoch(), "/", string(bytes.Join(entry.GetTokenPath(), []byte{0})))] = true
		}
	}
	names := []string{}
	for _, path := range known {
		if self.client.settings.DropNamesCount <= len(names) {
			break
		}
		pathNames, err := evsPathNames(path)
		if err != nil {
			continue
		}
		for _, path2 := range body.GetPaths() {
			found := false
			for _, entry := range path2.GetLineage() {
				tokenPath, err := keys.tokenPathIn(ctx, pathNames, entry.GetEpoch())
				if err != nil {
					return nil, err
				}
				if covered[fmt.Sprint(entry.GetEpoch(), "/", string(bytes.Join(tokenPath.Components(), []byte{0})))] {
					found = true
					break
				}
			}
			if found {
				names = append(names, path)
				break
			}
		}
	}
	return names, nil
}
