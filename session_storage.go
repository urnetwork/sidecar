//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §24.10's storage view (CTXH-M11-06; R-CTXH-8, D-CTXH-8): what context history holds in the member's
// vault, by run, agent and device, blobs apart, read from the headers a sync brings and the padded sizes the stream
// listing states (RecordEntryCopy.BodyByteCount), so a phone sizes every run without fetching a body.
//
//	sizes     a session entry counts its signed header and its body file's padded size; a blob the same, apart; a body
//	          no listing holds yet, withheld by its writer past a cap or dropped, counts nothing in the vault; an erased
//	          or expired one counts its header alone (sessionEntryByteCount)
//	runs      each run of the vault holding a session entry, newest first or largest first, with its agent, the device
//	          that wrote it (an agents' enclave being one of the member's devices), its model and label from its
//	          context entries and the run it continues, so a run and its continuations show as one conversation;
//	          filtered by agent or run; with the totals by agent and by device
//	tree      a run asked with tree opens it (SessionReader.Open, its bodies fetched only now) and lists its nodes, their
//	          parents, types, states, sizes and parts not held, as `ur harness show` lists them
//	caps      the caps' state (session_cap.go): at WarningFraction of a cap, the largest runs and the one tap offered
//	expire    ExpireOldestBlobs, the warning's one tap: the person's act, confirmed in the app or on /dev/tty, never
//	          through MCP or under a harness; the vault's oldest session_blob entries by push time erased, reason
//	          person, until history is under ExpiryTargetFraction of the cap warned at; every node kept, so runs stay
//	          readable and continuable, their oldest large parts reading [pruned: <size>, sha256 <8 hex>]. On
//	          Community the store's size the fraction takes is the holder's cap, or on an unbounded store its disk, so
//	          there the tap expires until the disk is under ExpiryTargetFraction full or history holds no blob left to
//	          expire (D-CTXH-13). At the cap of a hosted network whose bytes api reports the tap offers nothing: what is
//	          erased counts there until compaction (owner decision 247)
//	switch    SetAutoExpire, the person's switch that expires so again at each cap, confirmed as the tap is, kept in
//	          the session component's sealed store
//	hold      LiveHold, what retention's expiry leaves: every node of a run open in this Harness, or live by its agent's
//	          status, and of the runs its path crosses into (§24.10's retain row: expiry keeps a node while a live
//	          run's path needs it); blobs are not held
//
// Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The switch's file in the session component's store.
const sessionStorageAutoExpireName = "caps-auto-expire"

var (
	// An expiry or a switch that is not the person's confirmed act: nothing was erased or set.
	ErrSessionStorageUnconfirmed = errors.New("session storage: the person's confirmed act alone expires history")
)

// One run's history in the vault.
type SessionRunSize struct {
	// Only a member-bound app search includes file paths. These describe
	// historical mentions. Opening one requires current read authority.
	FilePaths  []string `json:"file_paths,omitempty"`
	RunId      Id       `json:"run"`
	AgentId    *Id      `json:"agent,omitempty"`
	AgentLabel string   `json:"agent_label,omitempty"`
	Model      string   `json:"model,omitempty"`
	// The device that wrote it: an agents' enclave is one of the member's devices.
	WriterSidecarId Id `json:"device"`
	// The run it continues, from its stage-2 context entry: a run and its continuations are one conversation.
	ContinuesRunId *Id `json:"continues,omitempty"`
	// For a helper's run, the run of the agent that started it, in whose session it worked: from a context entry.
	HelperOfRunId *Id   `json:"helper_of,omitempty"`
	FirstMillis   int64 `json:"first_millis"`
	LastMillis    int64 `json:"last_millis"`
	// Its session entries and blobs, and their bytes in the vault, blobs apart.
	NodeCount     int   `json:"node_count"`
	BlobCount     int   `json:"blob_count"`
	NodeByteCount int64 `json:"node_byte_count"`
	BlobByteCount int64 `json:"blob_byte_count"`
	// Bodies not in the vault: held by their writer past a cap, or dropped; and entries erased or expired.
	WithheldCount int `json:"withheld_count,omitempty"`
	DroppedCount  int `json:"dropped_count,omitempty"`
	ErasedCount   int `json:"erased_count,omitempty"`
	// Entries and blobs whose writer's right this device could not judge (record_unchecked.go): shown, and named so.
	UncheckedCount int `json:"unchecked_count,omitempty"`
	// The device whose merge brought the run in and vouches for its writer, nil for any other run
	// (record_merge_vouched.go).
	VouchedBy *Id `json:"vouched_by,omitempty"`
	// Open in this device's Harness now.
	Open bool `json:"open,omitempty"`
	// The current verified claim, independent of Open and WriterSidecarId.
	// Without ClaimKnown neither a missing list nor an old peer means free.
	ClaimKnown bool     `json:"claim_known,omitempty"`
	ClaimedBy  []string `json:"claimed_by,omitempty"`
}

// The bytes a run's history holds in all.
func (self *SessionRunSize) ByteCount() int64 {
	return sessionSizeSum(self.NodeByteCount, self.BlobByteCount)
}

// Add nonnegative listing sizes with the same ceiling as the vault totals used by the caps.
func sessionSizeSum(total, size int64) int64 {
	if 0 < size && math.MaxInt64-size < total {
		return math.MaxInt64
	}
	return total + size
}

// History by one agent or one device.
type SessionSizeGroup struct {
	Id            Id    `json:"id"`
	RunCount      int   `json:"run_count"`
	NodeByteCount int64 `json:"node_byte_count"`
	BlobByteCount int64 `json:"blob_byte_count"`
}

// One node of a run's tree, as the run view lists it.
type SessionTreeNode struct {
	NodeId       *Id              `json:"node,omitempty"`
	ParentNodeId *Id              `json:"parent,omitempty"`
	ParentRunId  *Id              `json:"parent_run,omitempty"`
	Type         SessionNodeType  `json:"type"`
	State        RecordEntryState `json:"state"`
	ByteCount    int              `json:"byte_count"`
	Untrusted    bool             `json:"untrusted,omitempty"`
	PartCount    int              `json:"part_count,omitempty"`
	// Parts this device does not hold, each reading as its marker.
	PrunedPartCount int    `json:"pruned_part_count,omitempty"`
	Invalid         string `json:"invalid,omitempty"`
}

// What the storage view lists (§24.10's see row; the sdk's Runs).
type SessionSizesFilter struct {
	// One agent's runs, by id or by its label.
	AgentId    *Id    `json:"agent,omitempty"`
	AgentLabel string `json:"agent_label,omitempty"`
	// One run, its tree with it where Tree is set.
	RunId *Id  `json:"run,omitempty"`
	Tree  bool `json:"tree,omitempty"`
	// Largest first, rather than newest.
	BySize bool `json:"by_size,omitempty"`
}

// The storage view.
type SessionSizes struct {
	LogId Id                `json:"log"`
	Runs  []*SessionRunSize `json:"runs"`
	// History's totals by agent and by device, and in all; the vault's every entry.
	ByAgent        []*SessionSizeGroup `json:"by_agent"`
	ByDevice       []*SessionSizeGroup `json:"by_device"`
	NodeByteCount  int64               `json:"node_byte_count"`
	BlobByteCount  int64               `json:"blob_byte_count"`
	VaultByteCount int64               `json:"vault_byte_count"`
	// The caps' state, and the largest runs where it warns; nil where no caps are read here.
	Caps    *SessionCapState  `json:"caps,omitempty"`
	Largest []*SessionRunSize `json:"largest,omitempty"`
	// A run's tree, where one was asked.
	Tree []*SessionTreeNode `json:"tree,omitempty"`
}

// What the warning's one tap asks (§24.10's see row).
type SessionExpireArgs struct {
	// The cap warned at: SessionCapNetwork or SessionCapMember; empty takes the caps' warning.
	Cap string
	// The person confirmed it on /dev/tty or in the app's UI.
	Confirmed bool
	// The caller has a harness process among its ancestors: refused.
	HarnessAncestor bool
}

// What an expiry erased.
type SessionExpired struct {
	// The blobs erased, their bytes, and the bytes the tap was to free.
	BlobCount  int   `json:"blob_count"`
	ByteCount  int64 `json:"byte_count"`
	NeedCount  int64 `json:"need_count"`
	ErasureIds []Id  `json:"erasures,omitempty"`
}

// What a SessionStorage runs on.
type SessionStorageArgs struct {
	Record *SidecarRecord
	// The Harness whose open runs the view marks and retention's hold keeps, read at use; nil, or nil answered, for
	// none. A Sidecar's is read at use since its Harness reaches the session component in turn.
	Harness func() *Harness
	// The caps; nil reads no caps here.
	Caps *SessionCaps
	// SKILL's agent status, for the hold; nil holds only this Harness's open runs.
	Live SessionRunLiveness
	// The session component's sealed store, where the switch is kept; nil keeps it in memory.
	Store    SidecarStore
	Settings *SessionSettings
}

// The storage view of one network's history. See the file header.
type SessionStorage struct {
	record   *SidecarRecord
	harness  func() *Harness
	caps     *SessionCaps
	live     SessionRunLiveness
	store    SidecarStore
	settings *SessionSettings

	expireLock sync.Mutex
}

// A storage view over args, its switch read back from the store.
func NewSessionStorage(args *SessionStorageArgs) (*SessionStorage, error) {
	if args == nil || args.Record == nil {
		return nil, errors.New("session storage needs the record")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSessionSettings()
	}
	storage := &SessionStorage{record: args.Record, harness: args.Harness, caps: args.Caps, live: args.Live, store: args.Store, settings: settings}
	if storage.caps != nil {
		on, err := storage.readAutoExpire()
		if err != nil {
			return nil, err
		}
		storage.caps.setAutoExpire(on)
	}
	return storage, nil
}

// The runs open in this device's Harness.
func (self *SessionStorage) openRuns() map[Id]bool {
	open := map[Id]bool{}
	if self.harness == nil {
		return open
	}
	harness := self.harness()
	if harness == nil {
		return open
	}
	for _, agent := range harness.Agents() {
		open[agent.Run().Id()] = true
	}
	return open
}

// The view (see the file header's sizes, runs, tree and caps rows). The caps are checked first where the view has them.
func (self *SessionStorage) Sizes(ctx context.Context, filter *SessionSizesFilter) (*SessionSizes, error) {
	if filter == nil {
		filter = &SessionSizesFilter{}
	}
	reader := self.record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	sizes := &SessionSizes{LogId: vaultId, Runs: []*SessionRunSize{}, ByAgent: []*SessionSizeGroup{}, ByDevice: []*SessionSizeGroup{}}
	if self.caps != nil {
		if sizes.Caps, err = self.caps.Check(ctx); err != nil && (sizes.Caps == nil || sizes.Caps.StatusUnavailable) {
			return nil, err
		}
	} else if err := self.record.reader.Sync(ctx, vaultId); err != nil {
		return nil, err
	}
	if err := self.sizeRuns(sizes, filter); err != nil {
		return nil, err
	}
	if filter.Tree && filter.RunId != nil {
		if sizes.Tree, err = self.tree(ctx, vaultId, *filter.RunId); err != nil {
			return nil, err
		}
	}
	if self.harness != nil {
		if harness := self.harness(); harness != nil {
			harness.sessionClaims.project(ctx, sizes)
		}
	}
	return sizes, nil
}

// Compute the rows and their labels from the same resident snapshot. A reserved log
// keeps its signed lengths and context bodies separately and cannot be sized this way.
func sessionSizeSnapshot(reader *RecordReader, sizes *SessionSizes, open map[Id]bool) (map[Id]*SessionRunSize, error) {
	runs := map[Id]*SessionRunSize{}
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	log := reader.logs[sizes.LogId]
	if log == nil {
		return runs, nil
	}
	if log.payloadReserved {
		return nil, errRecordPayloadMode
	}
	entries := log.shownWithLock()
	for _, entry := range entries {
		header := entry.Header.Header
		size := sessionEntryByteCount(entry)
		sizes.VaultByteCount = sessionSizeSum(sizes.VaultByteCount, size)
		kind := entry.Kind()
		if len(header.GetRunId()) != len(Id{}) || (kind != RecordKindSessionEntry && kind != RecordKindSessionBlob) {
			continue
		}
		runId := recordIdOf(header.GetRunId())
		runs[runId] = sessionRunSizeAdd(runs[runId], runId, open[runId], entry, size)
		if kind == RecordKindSessionEntry {
			sizes.NodeByteCount = sessionSizeSum(sizes.NodeByteCount, size)
		} else {
			sizes.BlobByteCount = sessionSizeSum(sizes.BlobByteCount, size)
		}
	}
	for _, entry := range entries {
		if entry.Kind() != RecordKindContext || len(entry.Header.Header.GetRunId()) != len(Id{}) {
			continue
		}
		if run := runs[recordIdOf(entry.Header.Header.GetRunId())]; run != nil {
			sessionRunSizeContext(run, entry)
		}
	}
	return runs, nil
}

// Size and rank the runs in the local listing without fetching their bodies.
func (self *SessionStorage) sizeRuns(sizes *SessionSizes, filter *SessionSizesFilter) error {
	open := self.openRuns()
	runs, err := sessionSizeSnapshot(self.record.reader, sizes, open)
	if err != nil {
		return err
	}
	byAgent := map[Id]*SessionSizeGroup{}
	byDevice := map[Id]*SessionSizeGroup{}
	for _, run := range runs {
		if run.AgentId != nil {
			sessionSizeGroupAdd(byAgent, *run.AgentId, run)
		}
		sessionSizeGroupAdd(byDevice, run.WriterSidecarId, run)
	}
	sizes.ByAgent = sessionSizeGroups(byAgent)
	sizes.ByDevice = sessionSizeGroups(byDevice)
	all := slices.Collect(maps.Values(runs))
	slices.SortFunc(all, func(a *SessionRunSize, b *SessionRunSize) int {
		if order := cmp.Compare(b.ByteCount(), a.ByteCount()); order != 0 {
			return order
		}
		return a.RunId.Cmp(b.RunId)
	})
	if sizes.Caps != nil && sizes.Caps.Warning != "" {
		// The run list may be rearranged by recency below.
		sizes.Largest = slices.Clone(all[:min(len(all), max(0, self.settings.WarningRunCount))])
	}
	if !filter.BySize {
		slices.SortStableFunc(all, sessionRunSizeNewest)
	}
	for _, run := range all {
		if sessionRunSizeMatches(run, filter) {
			sizes.Runs = append(sizes.Runs, run)
		}
	}
	return nil
}

// Adds a session node or blob's header to its run's row.
func sessionRunSizeAdd(run *SessionRunSize, runId Id, open bool, entry *RecordReadEntry, size int64) *SessionRunSize {
	header := entry.Header.Header
	if run == nil {
		run = &SessionRunSize{RunId: runId, WriterSidecarId: recordIdOf(header.GetWriterSidecarId()), FirstMillis: header.GetTimeMillis(), Open: open}
	}
	if agentId := header.GetAgentId(); len(agentId) == len(Id{}) && run.AgentId == nil {
		id := recordIdOf(agentId)
		run.AgentId = &id
	}
	run.FirstMillis = min(run.FirstMillis, header.GetTimeMillis())
	run.LastMillis = max(run.LastMillis, header.GetTimeMillis())
	switch {
	case entry.State.KeyGone():
		run.ErasedCount += 1
	case entry.State == RecordEntryWithheld:
		run.WithheldCount += 1
	case entry.State == RecordEntryDropped:
		run.DroppedCount += 1
	}
	if entry.Right == RecordEntryRightUnchecked {
		run.UncheckedCount += 1
	}
	if vouchedBy := entry.VouchedBy; vouchedBy != (Id{}) {
		run.VouchedBy = &vouchedBy
	}
	if entry.Kind() == RecordKindSessionEntry {
		run.NodeCount += 1
		run.NodeByteCount = sessionSizeSum(run.NodeByteCount, size)
	} else {
		run.BlobCount += 1
		run.BlobByteCount = sessionSizeSum(run.BlobByteCount, size)
	}
	return run
}

// Adds the run's label, model, continuation and whose helper it is from a held context entry.
func sessionRunSizeContext(run *SessionRunSize, entry *RecordReadEntry) {
	body := &protocol.ContextBody{}
	if entry.Body == nil || proto.Unmarshal(entry.Body, body) != nil {
		return
	}
	if body.GetAgentLabel() != "" {
		run.AgentLabel = body.GetAgentLabel()
	}
	if body.GetModel() != "" {
		run.Model = body.GetModel()
	}
	if continues := body.GetContinuesRunId(); len(continues) == len(Id{}) {
		id := recordIdOf(continues)
		run.ContinuesRunId = &id
	}
	if helperOf := body.GetHelperOfRunId(); len(helperOf) == len(Id{}) {
		id := recordIdOf(helperOf)
		run.HelperOfRunId = &id
	}
}

// Orders recently active runs first, with the run id breaking ties.
func sessionRunSizeNewest(a, b *SessionRunSize) int {
	if order := cmp.Compare(b.LastMillis, a.LastMillis); order != 0 {
		return order
	}
	return a.RunId.Cmp(b.RunId)
}

// Applies the run and agent filters to a row.
func sessionRunSizeMatches(run *SessionRunSize, filter *SessionSizesFilter) bool {
	return (filter.RunId == nil || run.RunId == *filter.RunId) &&
		(filter.AgentId == nil || (run.AgentId != nil && *run.AgentId == *filter.AgentId)) &&
		(filter.AgentLabel == "" || run.AgentLabel == filter.AgentLabel)
}

// Adds run to its group.
func sessionSizeGroupAdd(groups map[Id]*SessionSizeGroup, id Id, run *SessionRunSize) {
	group, ok := groups[id]
	if !ok {
		group = &SessionSizeGroup{Id: id}
		groups[id] = group
	}
	group.RunCount += 1
	group.NodeByteCount = sessionSizeSum(group.NodeByteCount, run.NodeByteCount)
	group.BlobByteCount = sessionSizeSum(group.BlobByteCount, run.BlobByteCount)
}

// The groups, largest first.
func sessionSizeGroups(groups map[Id]*SessionSizeGroup) []*SessionSizeGroup {
	sorted := slices.Collect(maps.Values(groups))
	slices.SortFunc(sorted, func(a *SessionSizeGroup, b *SessionSizeGroup) int {
		aBytes := sessionSizeSum(a.NodeByteCount, a.BlobByteCount)
		bBytes := sessionSizeSum(b.NodeByteCount, b.BlobByteCount)
		if order := cmp.Compare(bBytes, aBytes); order != 0 {
			return order
		}
		return a.Id.Cmp(b.Id)
	})
	return sorted
}

// A run's tree, its bodies fetched only now.
func (self *SessionStorage) tree(ctx context.Context, vaultId Id, runId Id) ([]*SessionTreeNode, error) {
	parts := sessionTreeParts{}
	view, err := self.record.SessionReader().openShown(ctx, vaultId, runId, parts)
	if err != nil {
		return nil, err
	}
	return sessionTreeRows(view, parts), nil
}

// Projects the verified view into the run tree's metadata rows.
func sessionTreeOf(view *SessionRunView) []*SessionTreeNode {
	return sessionTreeRows(view, nil)
}

// The tree rows of view's nodes, with the part counts parts holds.
func sessionTreeRows(view *SessionRunView, parts sessionTreeParts) []*SessionTreeNode {
	tree := []*SessionTreeNode{}
	for _, node := range view.Nodes {
		row := &SessionTreeNode{State: node.State, Untrusted: node.Untrusted}
		if node.Invalid != nil {
			row.Invalid = node.Invalid.Error()
		}
		if body := node.Body; body != nil {
			nodeId := recordIdOf(body.GetNodeId())
			row.NodeId = &nodeId
			if parent := body.GetParentNodeId(); len(parent) == len(Id{}) {
				parentId := recordIdOf(parent)
				row.ParentNodeId = &parentId
			}
			if parentRun := body.GetParentRunId(); len(parentRun) == len(Id{}) {
				parentRunId := recordIdOf(parentRun)
				row.ParentRunId = &parentRunId
			}
			row.Type = SessionNodeType(body.GetType())
			row.ByteCount = len(body.GetItem())
			if itemNode, ok := view.itemOf(node); ok {
				row.PartCount = len(itemNode.Body.GetParts())
				for _, part := range itemNode.Body.GetParts() {
					_, held := itemNode.PartBytes[part.GetPointer()]
					if parts != nil {
						held = parts[itemNode][part.GetPointer()]
					}
					if !held && !part.GetOmitted() {
						row.PrunedPartCount += 1
					}
				}
			}
		}
		tree = append(tree, row)
	}
	return tree
}

// The warning's one tap (see the file header's expire row): the oldest blobs erased until history is under
// ExpiryTargetFraction of the cap warned at, every node kept.
func (self *SessionStorage) ExpireOldestBlobs(ctx context.Context, args *SessionExpireArgs) (*SessionExpired, error) {
	if args == nil || !args.Confirmed || args.HarnessAncestor {
		return nil, ErrSessionStorageUnconfirmed
	}
	return self.expireOldestBlobs(ctx, args.Cap)
}

// The tap's work, confirmed already: by the person, or by the person's switch at a cap.
func (self *SessionStorage) expireOldestBlobs(ctx context.Context, capName string) (*SessionExpired, error) {
	self.expireLock.Lock()
	defer self.expireLock.Unlock()
	if self.caps == nil {
		return nil, errors.New("session storage: no caps are read here")
	}
	state, err := self.caps.Check(ctx)
	if err != nil {
		return nil, err
	}
	need := state.ExpiryNeed
	if capName != "" && capName != state.Warning {
		// a cap the person named: what brings history under ExpiryTargetFraction of it
		used, base := state.expiryUsed(capName), state.MemberCap
		if capName == SessionCapNetwork {
			base = state.StorageLimit
		}
		need = 0
		if 0 <= base {
			need = max(used-int64(self.settings.ExpiryTargetFraction*float64(base)), 0)
		}
	}
	expired := &SessionExpired{NeedCount: need}
	if need <= 0 {
		return expired, nil
	}
	vaultId := self.caps.vaultIdNow()
	eraser := self.record.Eraser()
	batch := max(eraser.settings.EntryCount, 1)
	window := sessionExpiryWindow{}
	for expired.ByteCount < need {
		if err := ctx.Err(); err != nil {
			return expired, err
		}
		blobs := window.next(self.record.reader, vaultId, batch)
		if len(blobs) == 0 {
			break
		}
		chosen := make([]Id, 0, len(blobs))
		total := expired.ByteCount
		for _, blob := range blobs {
			chosen = append(chosen, blob.entryId)
			total += min(blob.size, math.MaxInt64-total)
			if need <= total {
				break
			}
		}
		if !self.caps.active(state) {
			return expired, ErrStorageMoveUnnamed
		}
		result, err := eraser.Erase(ctx, &RecordEraseArgs{LogId: vaultId, EntryIds: chosen,
			Reason: RecordErasureReasonPerson, Confirmed: true})
		if err != nil {
			return expired, err
		}
		expired.ByteCount = total
		expired.BlobCount += len(chosen)
		expired.ErasureIds = append(expired.ErasureIds, result.ErasureId)
	}
	if _, err := self.caps.Check(ctx); err != nil {
		return expired, err
	}
	return expired, nil
}

// The reader appends to ordered. Bound a confirmed expiry to the entries already present when
// it began, even if the sync at each erasure discovers new blobs.
type sessionExpiryWindow struct {
	count int
	after *sessionExpiryBlob
}

// A session_blob an expiry may erase: its entry, push time and the bytes erasing it frees.
type sessionExpiryBlob struct {
	entryId Id
	pushed  int64
	size    int64
}

// The expiry's order, oldest first: by push time, which evs bounds, then by entry id.
func sessionExpiryOrder(a, b sessionExpiryBlob) int {
	if order := cmp.Compare(a.pushed, b.pushed); order != 0 {
		return order
	}
	return a.entryId.Cmp(b.entryId)
}

// Select the next oldest batch without copying the vault or retaining a row per blob. Compact
// two batches into the oldest one as often as needed. No reader lock spans an erasure.
func (self *sessionExpiryWindow) next(reader *RecordReader, vaultId Id, batch int) []sessionExpiryBlob {
	var blobs []sessionExpiryBlob
	sessionReadVault(reader, vaultId, func(entries []*RecordReadEntry) {
		if self.after == nil {
			self.count = len(entries)
		}
		for _, entry := range entries[:min(self.count, len(entries))] {
			if entry.Kind() != RecordKindSessionBlob || entry.State.KeyGone() {
				continue
			}
			blob := sessionExpiryBlob{entryId: entry.EntryId, pushed: entry.PushTimeMillis}
			if self.after != nil && sessionExpiryOrder(blob, *self.after) <= 0 {
				continue
			}
			blob.size = sessionEntryByteCount(entry) - int64(len(entry.SignedBytes))
			blobs = append(blobs, blob)
			if len(blobs)-batch == batch {
				slices.SortFunc(blobs, sessionExpiryOrder)
				blobs = blobs[:batch]
			}
		}
	})
	slices.SortFunc(blobs, sessionExpiryOrder)
	blobs = blobs[:min(len(blobs), batch)]
	if len(blobs) != 0 {
		self.after = &blobs[len(blobs)-1]
	}
	return blobs
}

// The vault the caps last checked.
func (self *SessionCaps) vaultIdNow() Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.vaultId
}

// The person's switch, as the store keeps it.
type sessionAutoExpireDocument struct {
	Version int  `json:"version"`
	On      bool `json:"on"`
}

// The switch's state in the store; off where none was written.
func (self *SessionStorage) readAutoExpire() (bool, error) {
	if self.store == nil {
		return false, nil
	}
	reader, err := self.store.Open(sessionStorageAutoExpireName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	content, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	document := &sessionAutoExpireDocument{}
	if err := json.Unmarshal(content, document); err != nil || document.Version != 1 {
		return false, fmt.Errorf("%w: the history switch's state", ErrRecordChainCorrupt)
	}
	return document.On, nil
}

// Sets the person's switch that expires the oldest blobs again at each cap, their confirmed act; kept in the store.
func (self *SessionStorage) SetAutoExpire(on bool, confirmed bool, harnessAncestor bool) error {
	if !confirmed || harnessAncestor {
		return ErrSessionStorageUnconfirmed
	}
	if self.caps == nil {
		return errors.New("session storage: no caps are read here")
	}
	if self.store != nil {
		content, err := json.Marshal(&sessionAutoExpireDocument{Version: 1, On: on})
		if err != nil {
			return err
		}
		writer, err := self.store.Create(sessionStorageAutoExpireName)
		if err != nil {
			return err
		}
		defer writer.Close()
		if _, err := writer.Write(content); err != nil {
			return err
		}
		if err := writer.Commit(); err != nil {
			return err
		}
	}
	self.caps.setAutoExpire(on)
	return nil
}

// A check of the caps, and where the person's switch is on and history is at a cap, the tap's expiry: the session
// component's tick.
func (self *SessionStorage) Tick(ctx context.Context) (*SessionCapState, error) {
	if self.caps == nil {
		return nil, nil
	}
	state, err := self.caps.check(ctx, false)
	if err != nil {
		return state, err
	}
	if state.AutoExpire && state.Capped() {
		if _, err := self.expireOldestBlobs(ctx, ""); err != nil {
			return state, err
		}
		return self.caps.State(), nil
	}
	return state, nil
}

// An unreadable hold stops expiry. Retain the cause without printing
// backend paths in the pass error.
type sessionHoldReadError struct {
	cause error
}

// A fixed message, so no path or backend detail reaches a display.
func (self *sessionHoldReadError) Error() string {
	return "session storage could not read the current live-run dependencies"
}

// The read's cause, for errors.Is and errors.As.
func (self *sessionHoldReadError) Unwrap() error {
	return self.cause
}

// Borrow the vault once, returning only owned IDs. Never hold a reader
// lock or payload lease across a liveness callback.
func (self *RecordReader) sessionHoldInputs(ctx context.Context, vaultId Id) (*recordLiveHoldInputs, error) {
	self.stateLock.Lock()
	log := self.logs[vaultId]
	if log != nil && log.payloadReserved {
		read := log.readLiveHold
		self.stateLock.Unlock()
		if read == nil {
			return nil, errRecordPayloadMode
		}
		return read(ctx)
	}
	defer self.stateLock.Unlock()
	inputs := &recordLiveHoldInputs{agents: map[Id]Id{}, continues: map[Id][]Id{}}
	if log == nil {
		return inputs, nil
	}
	for _, entry := range log.shownWithLock() {
		header := entry.Header.Header
		if len(header.GetRunId()) != len(Id{}) {
			continue
		}
		runId := recordIdOf(header.GetRunId())
		switch entry.Kind() {
		case RecordKindSessionEntry:
			if agentId := header.GetAgentId(); len(agentId) == len(Id{}) {
				inputs.agents[runId] = recordIdOf(agentId)
			}
		case RecordKindContext:
			body := &protocol.ContextBody{}
			if entry.Body != nil && proto.Unmarshal(entry.Body, body) == nil && len(body.GetContinuesRunId()) == len(Id{}) {
				inputs.continues[runId] = append(inputs.continues[runId], recordIdOf(body.GetContinuesRunId()))
			}
		}
	}
	return inputs, nil
}

// What retention's expiry leaves of the vault (the file header's hold row): each session_entry of a run live now, open
// in this Harness or live by its agent's status, and of the runs those runs continue. Blobs are not held.
func (self *SessionStorage) LiveHold(ctx context.Context) (func(entry *RecordReadEntry) bool, error) {
	vaultId, err := self.record.SessionReader().VaultId()
	if err != nil {
		return nil, err
	}
	live := self.openRuns()
	reader := self.record.reader
	inputs, err := reader.sessionHoldInputs(ctx, vaultId)
	if err != nil {
		if err == context.Canceled || err == context.DeadlineExceeded {
			return nil, err
		}
		return nil, &sessionHoldReadError{cause: err}
	}
	if self.live != nil {
		for runId, agentId := range inputs.agents {
			if live[runId] {
				continue
			}
			state, err := self.live.RunState(ctx, agentId, runId)
			if err != nil {
				// a status that does not read holds the run, failing toward keeping
				live[runId] = true
				continue
			}
			if SessionAgentStateLive(state) || state == AgentStateIdle {
				live[runId] = true
			}
		}
	}
	// the runs a live run's path crosses into
	for changed := true; changed; {
		changed = false
		for runId := range live {
			for _, continued := range inputs.continues[runId] {
				if !live[continued] {
					live[continued] = true
					changed = true
				}
			}
		}
	}
	// A status lookup can rebind the vault, refresh or retire the owner.
	// Only the owned set of live run IDs escapes this decision.
	if inputs.current != nil {
		id, err := self.record.SessionReader().VaultId()
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if id != vaultId || reader != self.record.reader {
			return nil, errRecordPayloadMode
		}
		if err := inputs.current(); err != nil {
			return nil, &sessionHoldReadError{cause: err}
		}
	}
	return func(entry *RecordReadEntry) bool {
		if entry.Kind() != RecordKindSessionEntry {
			return false
		}
		return live[recordIdOf(entry.Header.Header.GetRunId())]
	}, nil
}
