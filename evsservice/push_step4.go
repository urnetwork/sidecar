// Step 4 (§11.8): what a push reads before step 5 checks it, and the view check.go's functions run over.
//
//	head    the verified cache entry when its version is at least the push's base, else a cluster GET; a refusal on
//	        a cached head, or on a keying or deleted repo/ the cache answered, runs step 4 again from the cluster
//	        (push.go's restsOnCache)
//	state   the authorization state: the gate view of the repo's network, read from memory again at the start of
//	        each run, before the head, so step 7, issued within PushStepSevenWindow of step 4's reads, is within it
//	        of the state it validated against (§11.8's timing row; QD-660); bind's read at arrival judges only
//	        bind's own 5b
//	round   one round on the repo's cluster after it, issued together: repo/ (cached at most 5 s, a keying one only
//	        RepoKeyingCacheTtl, and read from the cluster by a step 4 from the cluster: repo_cache.go), the generation
//	        record, its signer's key from that state, every changed path's entry by §11.6's read rule (its source
//	        copies included while the head lists sources), each reuse source's ref head and entry, and the records
//	        of the window versions after folded_through whose digest may touch a changed path, which the newest rule
//	        then reads from this process's cache; at most EvsSettings.EntryReadConcurrency of its store reads in
//	        flight, the attempt's cluster making each read past it wait for a slot under the attempt's ctx
//	        (read_fanout.go; §11.15's fan-out, owner decision 780)
//	view    §11.7's newest per changed path, each entry combined only with the head read before it; a directory's
//	        listing where the push writes its table; for a creates-only stream's directory delta, the directory's
//	        newest version, a folded table's read from its delta at names_through (QD-722); the flags of the head's
//	        push (IMMUTABLE); C at the push's base
//
// After a 412 (outcome.go) the entries stay as read, keeping the folded_through they were read after, and the gate
// view is read again and the view built again on the reread head: an entry the reread head's window no longer
// reaches past is read again after that head (ErrEvsEntryBehindWindow), and an entry holding a version past the head
// sends the attempt back to step 4 (ErrEvsEntryAheadOfHead). A run that follows one whose step 7 found its window past
// keeps that run's entries by the same rule (push_commit.go's windowPassed) and reads all the rest again.

package evsservice

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What step 4 read for one attempt. See the file header.
type pushReads struct {
	// when step 4's reads were issued, by the engine's clock: step 7 issues within PushStepSevenWindow of it
	readAt time.Time
	repo   *EvsRepoRead
	// gen/<g> of the push's group and generation, resolved through the repo's GroupForms (generation_resolve.go);
	// nil when gkm holds none
	generation          *protocol.GenRotate
	overlayBaseVersions []uint64
	// the head of the ref a creating push's section 16 names, nil for none (DESIGN-DETAILS 8.2.2)
	overlayBase *protocol.EvsHead
	// each changed path's entry, by its token path's KeyString
	entries map[string]*EvsPathRead
	reuses  []*ReuseRead
	// format 2's fence (push_drop.go): the push's own ref's DROPs at the head step 4 read, read again on a reread
	// head, and each reuse source's ref's; nil at a format-1 instance
	ownFence    *EvsDropFence
	reuseFences map[sidecar.Id]*EvsDropFence
	// a DROP's own reads at a one-part push or a seal
	dropReads *PushDropReads
	// what step 5 checks
	view *PushView
}

// Step 4, from the cache when cached allows it. A nil outcome with rerun false has built the view; rerun true asks
// for step 4 again from the cluster.
func (self *pushAttempt) step4(cached bool) *pushOutcome {
	barrierKey := barrierRefKey(self.repoId, self.refId)
	testHookBarrier(BarrierPushStep4Before, barrierKey)
	defer testHookBarrier(BarrierPushStep4After, barrierKey)
	for rerun := 0; rerun <= self.settings.PushRerunCount; rerun += 1 {
		outcome, again := self.readStep4(cached)
		if !again {
			return outcome
		}
		cached = false
	}
	return self.busy()
}

// One run of step 4. again asks for another from the cluster.
func (self *pushAttempt) readStep4(cached bool) (*pushOutcome, bool) {
	engine := self.engine
	push := self.statement.Push
	readAt := engine.clock.Now()
	if outcome := self.readGateView(); outcome != nil {
		return outcome, false
	}
	var head *EvsStoredHead
	var err error
	switch {
	case self.seal != nil && self.seal.head != nil:
		// the cluster's head the seal read in its parts' round (push_seal.go), used once
		head, self.seal.head = self.seal.head, nil
	case cached:
		head, err = engine.heads.ReadCached(self.ctx, self.cluster, self.repoId, self.refId, push.GetBaseVersion(), false)
	default:
		head, err = engine.heads.ReadCluster(self.ctx, self.cluster, self.repoId, self.refId)
	}
	if err != nil {
		return self.unavailableOn(err), false
	}
	// the clock after the head's read, which a repair append of a DROP it shows takes as seen_ms
	headReadAt := engine.clock.Now()
	self.head = head
	reads := &pushReads{readAt: readAt, entries: map[string]*EvsPathRead{}}
	keptEntries := self.keptEntries
	self.keptEntries = nil
	format2 := engine.format2Instance()
	if format2 {
		reads.reuseFences = map[sidecar.Id]*EvsDropFence{}
	}

	// the round after the head, issued together
	var waitGroup sync.WaitGroup
	var repoErr, generationErr, overlayErr error
	waitGroup.Add(3)
	go func() {
		defer waitGroup.Done()
		if !cached {
			// a step 4 from the cluster reads repo/ there too, so a refusal on its state rests on a cluster read
			reads.repo, repoErr = engine.repos.ReadFresh(self.ctx, self.cluster, self.repoId)
			return
		}
		reads.repo, repoErr = engine.repos.Read(self.ctx, self.cluster, self.repoId)
	}()
	go func() {
		defer waitGroup.Done()
		groupId, idErr := sidecar.IdFromBytes(push.GetGroupId())
		if idErr != nil || self.reseed != nil {
			// a re-seed's 5d is its pins' fence alone, which reads no generation record (reseed.go)
			return
		}
		reads.generation, generationErr = engine.generations.Read(self.ctx, self.cluster, self.repoId, groupId, push.GetGeneration(), self.gateView)
	}()
	go func() {
		defer waitGroup.Done()
		if self.payload == nil || self.payload.Base == nil || (!head.Absent() && head.Head.GetVersion() != 0 && !head.Head.GetDeleted()) {
			reads.overlayBaseVersions, overlayErr = engine.overlays.BaseVersions(self.ctx, self.cluster, self.repoId, self.refId, head)
			return
		}
		// a creating push of an overlay: its chain starts at the base section 16 names, whose head is read here for
		// 5c's base rule and for the chain past it
		reads.overlayBase, reads.overlayBaseVersions, overlayErr = self.readOverlayBase(self.payload.Base)
	}()
	var entryLock sync.Mutex
	entryErrs := []error{}
	if self.payload != nil {
		for _, change := range self.payload.Changes {
			tokens, tokensErr := evsPathTokensOf(change)
			if tokensErr != nil {
				return refusedOutcome(newEvsCheckRefusal(EvsCheckReasonInvalid, "a source path that does not parse").Reply(self.pushId)), false
			}
			key := change.TokenPath.KeyString()
			if kept := keptEntries[key]; kept != nil {
				entryLock.Lock()
				reads.entries[key] = kept
				entryLock.Unlock()
				continue
			}
			waitGroup.Add(1)
			go func() {
				defer waitGroup.Done()
				read, readErr := ReadPathEntry(self.ctx, self.cluster, self.repoId, self.refId, head.Head, tokens)
				entryLock.Lock()
				defer entryLock.Unlock()
				if readErr != nil {
					entryErrs = append(entryErrs, readErr)
					return
				}
				reads.entries[key] = read
			}()
		}
		// the window records the newest rule will read, into this process's cache, in the same round
		for _, place := range self.windowPlacesTouching(head.Head) {
			waitGroup.Add(1)
			go func() {
				defer waitGroup.Done()
				// a failure here only costs the newest rule its own read
				ReadRecord(self.ctx, engine.records, self.cluster, place)
			}()
		}
		reads.reuses = make([]*ReuseRead, len(self.payload.ReuseList))
		for i, reuse := range self.payload.ReuseList {
			waitGroup.Add(1)
			go func() {
				defer waitGroup.Done()
				read, fence, met, readErr := self.readReuse(reuse, cached, format2)
				entryLock.Lock()
				defer entryLock.Unlock()
				if readErr != nil {
					entryErrs = append(entryErrs, readErr)
					return
				}
				reads.reuses[i] = read
				if fence != nil {
					if prior := reads.reuseFences[reuse.RefId]; prior == nil || prior.Cached && !fence.Cached {
						reads.reuseFences[reuse.RefId] = fence
					}
				}
				self.metDrops = append(self.metDrops, met...)
			}()
		}
		// a DROP's own reads at a one-part push or a seal (push_drop.go)
		if format2 && self.payload.Drop != nil && self.part == nil {
			waitGroup.Add(1)
			go func() {
				defer waitGroup.Done()
				dropReads, readErr := self.readDropReads(head)
				entryLock.Lock()
				defer entryLock.Unlock()
				if readErr != nil {
					entryErrs = append(entryErrs, readErr)
					return
				}
				reads.dropReads = dropReads
			}()
		}
	}
	if format2 {
		// 5h's fence on the push's own ref: the bodies of every bit-5 entry of the head's window (push_drop.go)
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			fence, met, readErr := self.readDropFence(self.refId, head, headReadAt)
			entryLock.Lock()
			defer entryLock.Unlock()
			if readErr != nil {
				entryErrs = append(entryErrs, readErr)
				return
			}
			reads.ownFence = fence
			self.metDrops = append(self.metDrops, met...)
		}()
	}
	waitGroup.Wait()
	switch {
	case errors.Is(repoErr, sidecar.ErrEvsRepoNotFound):
		// a placed repo whose repo/ was never written: nothing to push to
		return refusedOutcome(&protocol.EvsRefusalReply{PushId: self.pushId.Bytes(), Code: protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND}), false
	case repoErr != nil:
		return self.unavailableOn(repoErr), false
	case generationErr != nil, overlayErr != nil:
		return self.unavailableOn(errors.Join(generationErr, overlayErr)), false
	case 0 < len(entryErrs):
		return self.unavailableOn(errors.Join(entryErrs...)), false
	}
	if !reads.repo.FormatWithin(self.settings.InstanceFormat) {
		// a repo of a format past this instance's, a format-2 repo on a format-1 binary: 503 before anything is
		// written, refusing nothing (plan-EVS1-format-unsupported#4)
		return self.unavailable(), false
	}
	if networkId, err := sidecar.IdFromBytes(reads.repo.Object.GetNetworkId()); err == nil {
		self.networkId = networkId
	}
	self.reads = reads
	return self.buildView()
}

// The newest gate view of the repo's network into self.gateView, at each run of step 4 and at each rerun of 5 (b-h)
// on a head a 412 or a lost answer made the attempt reread (QD-660): what 5 judges, 5d's predicate above all, so a
// rerun after step 7's window passed meets the removals evs has learned since. One map read, no I/O. A state no
// longer loaded answers 503, refusing nothing.
func (self *pushAttempt) readGateView() *pushOutcome {
	views := self.engine.deps.GateViews
	if views == nil {
		return self.unavailable()
	}
	view, answer := views.View(self.networkId)
	if answer != EvsAuthAllowed || view == nil {
		return self.unavailable()
	}
	self.gateView = view
	return nil
}

// The places of the window versions after the head's folded_through that may touch a changed path or a prefix holding
// it, by their digest and the paths they are known to change: what the newest rule reads for this push (§11.8 step 4's
// statements).
func (self *pushAttempt) windowPlacesTouching(head *protocol.EvsHead) []*protocol.EvsPlace {
	window, err := EvsHeadWindow(head)
	if err != nil {
		return nil
	}
	first := EvsHeadWindowFirstVersion(head)
	windowPaths := make([]*windowPath, len(self.payload.Changes))
	for i, change := range self.payload.Changes {
		windowPaths[i] = newWindowPath(change.TokenPath)
	}
	places := []*protocol.EvsPlace{}
	for i, entry := range window {
		if first+uint64(i) <= head.GetFoldedThrough() {
			continue
		}
		if self.engine.records.mayTouchAny(self.cluster.ClusterId(), entry, self.repoId, self.refId, windowPaths) {
			places = append(places, entry.Place)
		}
	}
	return places
}

// A change's token paths as §11.6's read rule takes them: its path in the current epoch and in each source its
// payload names.
func evsPathTokensOf(change *sidecar.EvsCheckedChange) (*EvsPathTokens, error) {
	tokens := &EvsPathTokens{Current: change.TokenPath}
	for _, encoded := range change.SourcePaths {
		sourcePath := &protocol.EvsSourcePath{}
		if err := proto.Unmarshal(encoded, sourcePath); err != nil {
			return nil, fmt.Errorf("%w: a source path that does not parse", sidecar.ErrEvsPushInvalid)
		}
		tokenPath, err := sidecar.ParseEvsChangedTokenPath(sourcePath.GetTokenPath())
		if err != nil {
			return nil, err
		}
		tokens.Sources = append(tokens.Sources, &EvsSourceTokenPath{Epoch: sourcePath.GetEpoch(), TokenPath: tokenPath})
	}
	return tokens, nil
}

// A creating push's overlay base: the head of the ref section 16 names, at least at the version it names when it has
// one, and the base versions of the chain from it, k first then the base ref's own chain. A base ref with no head
// answers a placeholder and no chain, which 5c refuses.
func (self *pushAttempt) readOverlayBase(base *protocol.EvsOverlay) (*protocol.EvsHead, []uint64, error) {
	engine := self.engine
	baseRefId, err := sidecar.IdFromBytes(base.GetRefId())
	if err != nil {
		return nil, nil, err
	}
	// the cluster's head, whose current epoch and block an overlay's first push is held to (DESIGN-DETAILS 9.2.6)
	baseHead, err := engine.heads.ReadCluster(self.ctx, self.cluster, self.repoId, baseRefId)
	if err != nil {
		return nil, nil, err
	}
	if baseHead.Absent() {
		return &protocol.EvsHead{}, nil, nil
	}
	chain, err := engine.overlays.BaseVersions(self.ctx, self.cluster, self.repoId, baseRefId, baseHead)
	if err != nil {
		return nil, nil, err
	}
	return baseHead.Head, append([]uint64{base.GetVersion()}, chain...), nil
}

// One reuse source: its ref's head, then the version committed in that ref's entry or, with its statement, in its
// window (§11.8 step 4's reuse). A ref or version step 4 finds none of leaves EntryVersion nil, which 5h refuses. The
// head comes from the cache when cached allows it, a cache entry serving only within 10 min of its own write
// (DESIGN-DETAILS 10.2.7's cache stamp), and from the cluster on a rerun after a refusal; at a format-2 instance its
// fence comes with it (push_drop.go), and the entry's drop mark and epoch, for 5h's fence.
func (self *pushAttempt) readReuse(reuse *sidecar.EvsReuse, cached bool, format2 bool) (*ReuseRead, *EvsDropFence, []*metDrop, error) {
	engine := self.engine
	read := &ReuseRead{Reuse: reuse}
	var refHead *EvsStoredHead
	var err error
	if cached {
		refHead, err = engine.heads.ReadCached(self.ctx, self.cluster, self.repoId, reuse.RefId, 0, false)
	} else {
		refHead, err = engine.heads.ReadCluster(self.ctx, self.cluster, self.repoId, reuse.RefId)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	readAt := engine.clock.Now()
	read.HeadCached = refHead.Cached
	var fence *EvsDropFence
	var met []*metDrop
	if format2 {
		if fence, met, err = self.readDropFence(reuse.RefId, refHead, readAt); err != nil {
			return nil, nil, nil, err
		}
	}
	if refHead.Absent() || refHead.Version() == 0 {
		return read, fence, met, nil
	}
	read.Epoch = EvsHeadCurrentEpoch(refHead.Head)
	read.SourcesStand = len(refHead.Head.GetPathEpoch().GetSources()) != 0
	entryRead, err := ReadEntry(self.ctx, self.cluster, self.repoId, reuse.RefId, read.Epoch, reuse.TokenPath, refHead.Head.GetFoldedThrough())
	if err != nil {
		return nil, nil, nil, err
	}
	read.DropMark = entryRead.Entry.GetDropMark()
	for _, version := range entryRead.Entry.GetVersions() {
		entryVersion, err := parseEvsEntryVersion(version.GetEntryVersion())
		if err == nil && entryVersion.GetVersion() == reuse.EntryVersion && !version.GetElided() {
			read.EntryVersion = entryVersion
			return read, fence, met, nil
		}
	}
	window, err := EvsHeadWindow(refHead.Head)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrEvsHeadInvalid, err)
	}
	pushes := NewRecordPushSource(engine.records, engine.locator, self.cluster, self.repoId, reuse.RefId)
	first := EvsHeadWindowFirstVersion(refHead.Head)
	pathBits := sidecar.NewEvsPathBits(reuse.TokenPath)
	for i := len(window) - 1; 0 <= i; i -= 1 {
		if !window[i].PathsDigest.MayChangeBits(pathBits) {
			continue
		}
		changes, err := pushes.ChangesAt(self.ctx, first+uint64(i), window[i], reuse.TokenPath)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, change := range changes {
			if !change.TokenPath.Equal(reuse.TokenPath) || change.Removes() {
				continue
			}
			entryVersion, err := parseEvsEntryVersion(change.EntryVersion)
			if err == nil && entryVersion.GetVersion() == reuse.EntryVersion {
				read.EntryVersion = entryVersion
				return read, fence, met, nil
			}
		}
	}
	return read, fence, met, nil
}

// The view step 5 checks, over self.head and what step 4 read. again asks for step 4 again from the cluster.
func (self *pushAttempt) buildView() (*pushOutcome, bool) {
	engine := self.engine
	reads := self.reads
	head := self.head
	push := self.statement.Push
	request := self.request
	view := &PushView{
		Stage:               self.stage(),
		RepoId:              self.repoId,
		Statement:           self.statement,
		Payload:             self.payload,
		TokenSidecarId:      request.SidecarId,
		TokenClientId:       sidecar.Id(request.Principal.ClientId),
		Rights:              request.Rights,
		Repo:                reads.repo.Object,
		Head:                head.Head,
		Now:                 engine.clock.Now(),
		TimeBound:           self.timeBound(),
		Auth:                self.gateView,
		Generation:          reads.generation,
		Paths:               map[string]*PathRead{},
		OverlayBaseVersions: reads.overlayBaseVersions,
		OverlayBase:         reads.overlayBase,
		Receipts:            self.receipts,
		Reuses:              reads.reuses,
		NetworkId:           self.networkId,
		InstanceFormat:      self.settings.InstanceFormat,
		NeedsFormat2:        self.needsFormat2,
		Format2Rules:        engine.deps.Format2Rules,
	}
	if self.payload == nil {
		// a format-2 payload at a format-1 instance, or a seal's before its parts: only 5a and its refusal run
		reads.view = view
		return nil, false
	}
	if uploads := engine.deps.Uploads; uploads != nil {
		view.ReceiptKeys = uploads.Keys
		if uploads.Quota != nil {
			view.Quota = uploads.Quota
		}
		// §19.9's cohort limit, read once per round of steps 4 and 5 from the cluster's last allowance
		view.ClusterFull = uploads.ClusterLimit.Full(self.cluster.ClusterId())
		view.ClusterFullRetryAfter = uploads.ClusterLimit.RetryAfter()
	}
	flags, err := self.headFlags(head.Head)
	if err != nil {
		return self.unavailableOn(err), false
	}
	view.HeadFlags = flags
	baseChain, err := self.claimedBaseChain(head.Head, push.GetBaseVersion(), push.GetBaseChain())
	if err != nil {
		return self.unavailableOn(err), false
	}
	view.BaseChain = baseChain

	for _, change := range self.payload.Changes {
		key := change.TokenPath.KeyString()
		read := reads.entries[key]
		if read == nil {
			return self.unavailableOn(fmt.Errorf("a changed path step 4 did not read")), false
		}
		pathRead, again, err := self.newestOf(change, read)
		if err != nil {
			return self.unavailableOn(err), false
		}
		if again {
			return nil, true
		}
		if self.streamDirectoryDelta(view, change) {
			// the entry newestOf read, again after the head when the window had moved past it
			version, err := self.directoryVersionOf(reads.entries[key], pathRead.Newest)
			if err != nil {
				return self.unavailableOn(err), false
			}
			pathRead.DirectoryVersion = version
		}
		if err := evsPathReadPlace(pathRead, change, reads.entries[key], head.Head); err != nil {
			return refusedOutcome(newEvsCheckRefusal(EvsCheckReasonInvalid, "a source path that does not parse").Reply(self.pushId)), false
		}
		view.Paths[key] = pathRead
	}
	if reads.ownFence != nil {
		// 5h's fence (check_dropped.go): the own ref's and each reuse source's ref's DROPs, the own one's on the head
		// this view is built on
		view.Fences = map[sidecar.Id]*EvsDropFence{}
		for refId, fence := range reads.reuseFences {
			view.Fences[refId] = fence
		}
		view.Fences[self.refId] = reads.ownFence
	}
	view.Drop = reads.dropReads
	due, err := self.pathEpochDueOver(head.Head)
	if err != nil {
		return self.unavailableOn(err), false
	}
	self.due = due
	self.pathEpoch = nil
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH) != 0 {
		pathEpoch, err := self.readPathEpoch(head.Head)
		if err != nil {
			return self.unavailableOn(err), false
		}
		self.pathEpoch = pathEpoch
	}
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) != 0 && self.erasureSlots == nil {
		if err := self.readErasureSlots(); err != nil {
			return self.unavailableOn(err), false
		}
	}
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) != 0 {
		// over this head: a racing completion that moved it is found on the next read
		if err := self.readCompletionNamings(); err != nil {
			return self.unavailableOn(err), false
		}
	}
	view.PathEpochRules = self.pathEpochRules
	view.ErasureRules = self.erasureRules
	reads.view = view
	return nil, false
}

// Where a changed path's newest version was read, for 5h's fence: a window version's is the head's current epoch and
// the change's token path; an entry's, the epoch it was read in and the path's token path there, a source's from the
// change's source paths; and the entry's drop mark, whichever served.
func evsPathReadPlace(pathRead *PathRead, change *sidecar.EvsCheckedChange, read *EvsPathRead, head *protocol.EvsHead) error {
	pathRead.Epoch, pathRead.TokenPath = EvsHeadCurrentEpoch(head), change.TokenPath
	if read == nil || read.EvsEntryRead == nil {
		return nil
	}
	pathRead.DropMark = read.Entry.GetDropMark()
	if pathRead.Newest == nil || pathRead.Newest.FromWindow || read.SourceEpoch == 0 {
		return nil
	}
	tokens, err := evsPathTokensOf(change)
	if err != nil {
		return err
	}
	for _, source := range tokens.Sources {
		if source.Epoch == read.SourceEpoch {
			pathRead.Epoch, pathRead.TokenPath = source.Epoch, source.TokenPath
			return nil
		}
	}
	return nil
}

// §11.7's newest for one changed path at self.head, and its listing where the push writes a directory's table. An
// entry the head's window does not reach past is read again after it; again asks for step 4 again.
func (self *pushAttempt) newestOf(change *sidecar.EvsCheckedChange, read *EvsPathRead) (*PathRead, bool, error) {
	head := self.head.Head
	for attempt := 0; attempt < 2; attempt += 1 {
		newest, err := Newest(self.ctx, read.EvsEntryRead, head, self.pushes)
		switch {
		case errors.Is(err, ErrEvsEntryBehindWindow) && attempt == 0:
			// the head moved past the entry's horizon: the entry again, after this head
			tokens, tokensErr := evsPathTokensOf(change)
			if tokensErr != nil {
				return nil, false, tokensErr
			}
			reread, readErr := ReadPathEntry(self.ctx, self.cluster, self.repoId, self.refId, head, tokens)
			if readErr != nil {
				return nil, false, readErr
			}
			self.reads.entries[change.TokenPath.KeyString()] = reread
			read = reread
			continue
		case errors.Is(err, ErrEvsEntryAheadOfHead), errors.Is(err, ErrEvsHorizonAhead):
			return nil, true, nil
		case err != nil:
			return nil, false, err
		}
		pathRead := &PathRead{Newest: newest}
		if self.writesDirectoryTable(change) {
			listing, err := Listing(self.ctx, read.EvsEntryRead, head, self.pushes)
			if err != nil {
				return nil, false, err
			}
			pathRead.Listing = listing
		}
		return pathRead, false, nil
	}
	return nil, true, nil
}

// Whether change is a directory's delta that 5c's creates-only rule holds to the directory's newest version (QD-722):
// a change writing a directory on a base, in a push on a record-class repo's owned ref that is no BASE or CLOSURE.
func (self *pushAttempt) streamDirectoryDelta(view *PushView, change *sidecar.EvsCheckedChange) bool {
	push := self.statement.Push
	adminFlags := uint32(protocol.EvsPushFlag_EVS_PUSH_BASE) | uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE)
	if protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_OWNED || view.Repo == nil ||
		!sidecar.EvsRepoKindRecordClass(view.Repo.GetKind()) || push.GetFlags()&adminFlags != 0 {
		return false
	}
	return change.Change.GetBaseEntryVersion() != 0 && self.writesDirectoryTable(change)
}

// The newest version of a directory a creates-only stream's delta writes, which 5c holds the delta's base to (QD-722):
// a window version's, as Newest gives it, or, for a table folded with nothing newer in the window, the version of its
// delta at names_through, which a table keeps none of. That push's change is found as the read route finds a table's
// (read.go's versionReply): by the path's token path when the push is of the head's current epoch, else by the leaf
// place the fold recorded. 0 for a path that does not stand as a directory; a change found nowhere is a fault.
func (self *pushAttempt) directoryVersionOf(read *EvsPathRead, newest *EvsNewest) (uint64, error) {
	switch {
	case !newest.Exists || !newest.Directory:
		return 0, nil
	case newest.Change != nil:
		return newest.Version, nil
	case read == nil || read.Entry == nil || read.Entry.GetNames() == nil:
		return 0, fmt.Errorf("%w: a standing directory with no window version and no folded table", ErrEvsIndexEntryInvalid)
	}
	head := self.head.Head
	pushes := newReadPushes(self.engine, self.ctx, self.cluster, self.repoId, self.refId, head)
	push, err := pushes.at(newest.CommitVersion)
	if err != nil {
		return 0, err
	}
	var change *sidecar.EvsCheckedChange
	place := evsLeafPlaceOfTable(read.Entry)
	switch {
	case push.statement.Push.GetPathEpoch() == EvsHeadCurrentEpoch(head):
		change, _, _, err = pushes.changeOf(push, read.TokenPath)
	case place.index != 0:
		change, _, _, err = pushes.changeAt(push, place)
	}
	if err != nil {
		return 0, err
	}
	if change == nil || !change.WritesEntry() {
		return 0, fmt.Errorf("%w: version %d writes no directory its table names", ErrEvsIndexEntryInvalid, newest.CommitVersion)
	}
	entry, err := parseEvsEntryVersion(change.EntryVersion)
	if err != nil || protocol.EvsEntryKind(entry.GetKind()) != protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
		return 0, fmt.Errorf("%w: version %d's change of a folded table's directory is no directory's", ErrEvsIndexEntryInvalid, newest.CommitVersion)
	}
	return entry.GetVersion(), nil
}

// Whether change writes a directory's entry version, whose bound 5g checks against its listing.
func (self *pushAttempt) writesDirectoryTable(change *sidecar.EvsCheckedChange) bool {
	if !change.WritesEntry() {
		return false
	}
	entry, err := parseEvsEntryVersion(change.EntryVersion)
	return err == nil && protocol.EvsEntryKind(entry.GetKind()) == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
}

// The flags of the push committed at the head's version, which say whether a git-mode ref is IMMUTABLE. 0 for a
// file-mode ref, which takes no IMMUTABLE, and for a ref with no committed head.
func (self *pushAttempt) headFlags(head *protocol.EvsHead) (uint32, error) {
	if head == nil || head.GetVersion() == 0 || protocol.EvsRefMode(head.GetRefMode()) != protocol.EvsRefMode_EVS_REF_GIT {
		return 0, nil
	}
	window, err := EvsHeadWindow(head)
	if err != nil || len(window) == 0 {
		return 0, fmt.Errorf("%w: a committed head with no window", ErrEvsHeadInvalid)
	}
	statement, err := self.pushes.statementAt(self.ctx, head.GetVersion(), window[len(window)-1])
	if err != nil {
		return 0, err
	}
	return statement.Push.GetFlags(), nil
}

// baseChainAt for the C a push names at its base b (5f). Each version read here is one record, the window holds up to
// 127, and a base is mostly a version or a few behind the head. So where fewer versions lie after b than up to it in
// the window, the claim is carried forward to v instead: C is a hash over all before it, so a claim that gives the
// head's own chain is C at b. Any other claim is held to baseChainAt, which 5f answers by.
func (self *pushAttempt) claimedBaseChain(head *protocol.EvsHead, baseVersion uint64, claimed []byte) (*[32]byte, error) {
	version, first := head.GetVersion(), EvsHeadWindowFirstVersion(head)
	chain, err := sidecar.EvsChainFromBytes(claimed)
	if err != nil || baseVersion == 0 || version <= baseVersion || baseVersion+1 < first ||
		baseVersion+1-first <= version-baseVersion {
		return self.baseChainAt(head, baseVersion)
	}
	window, err := EvsHeadWindow(head)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEvsHeadInvalid, err)
	}
	base := chain
	for next := baseVersion + 1; next <= version; next += 1 {
		entry := window[next-first]
		statement, err := self.pushes.statementAt(self.ctx, next, entry)
		if err != nil {
			return nil, err
		}
		chain = sidecar.EvsChainNext(chain, entry.PushId, statement.Sha256)
	}
	if !bytes.Equal(chain[:], head.GetChain()) {
		return self.baseChainAt(head, baseVersion)
	}
	return &base, nil
}

// C at version b as the head establishes it: its chain at v, its window from window_base_chain forward through
// each version's statement, or C_0 at 0. nil when b lies before the window, which 5f refuses on its own.
func (self *pushAttempt) baseChainAt(head *protocol.EvsHead, baseVersion uint64) (*[32]byte, error) {
	start := sidecar.EvsChainStart(self.repoId, self.refId)
	if head == nil || head.GetVersion() == 0 {
		if baseVersion == 0 {
			return &start, nil
		}
		return nil, nil
	}
	if baseVersion == 0 {
		return &start, nil
	}
	version := head.GetVersion()
	if version < baseVersion {
		return nil, nil
	}
	if baseVersion == version {
		chain, err := sidecar.EvsChainFromBytes(head.GetChain())
		if err != nil {
			return nil, fmt.Errorf("%w: a head chain of %d bytes", ErrEvsHeadInvalid, len(head.GetChain()))
		}
		return &chain, nil
	}
	first := EvsHeadWindowFirstVersion(head)
	if baseVersion+1 < first {
		return nil, nil
	}
	chain, err := sidecar.EvsChainFromBytes(head.GetWindowBaseChain())
	if err != nil {
		return nil, fmt.Errorf("%w: a window base chain of %d bytes", ErrEvsHeadInvalid, len(head.GetWindowBaseChain()))
	}
	window, err := EvsHeadWindow(head)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEvsHeadInvalid, err)
	}
	for version := first; version <= baseVersion; version += 1 {
		entry := window[version-first]
		statement, err := self.pushes.statementAt(self.ctx, version, entry)
		if err != nil {
			return nil, err
		}
		chain = sidecar.EvsChainNext(chain, entry.PushId, statement.Sha256)
	}
	return &chain, nil
}

// §11.8's fence row: whether head carries an evacuation or GC fence whose fence_ms is later than this attempt's
// arrival less PushFenceMargin. Only those fences set fence_ms, and no push writes one, so every fence_ms is from a
// write this attempt did not make.
func (self *pushAttempt) fenced(head *protocol.EvsHead) bool {
	fenceMs := head.GetFenceMs()
	return fenceMs != 0 && self.arrival.Add(-self.settings.PushFenceMargin).UnixMilli() < fenceMs
}

// 503 for a read or write that failed before anything could settle the push: unknown once a step 7 may have been
// issued. A context that ended stops the attempt the same way.
func (self *pushAttempt) unavailableOn(err error) *pushOutcome {
	if errors.Is(err, ErrEvsHeadInvalid) || errors.Is(err, ErrEvsStatementMismatch) || errors.Is(err, sidecar.ErrEvsRepoInvalid) {
		self.engine.log.Errorf("[evs] alarm push_read: repo %s ref %s: %v", sidecar.EvsKeyId(self.repoId), sidecar.EvsKeyId(self.refId), err)
		self.engine.metrics.alarms.Add(1, "push_read")
	}
	return self.unavailable()
}

// The window entry naming version in head, nil when the window does not hold it.
func windowEntryAt(head *protocol.EvsHead, version uint64) *sidecar.EvsWindowEntry {
	first := EvsHeadWindowFirstVersion(head)
	if version < first || head.GetVersion() < version {
		return nil
	}
	window, err := EvsHeadWindow(head)
	if err != nil {
		return nil
	}
	return window[version-first]
}
