//go:build !ios_extension

// Ingest and CONSUME (§11.12's deposits rows; EVS1-M2-29): a reader with rw reads a depositor's ref in version order,
// each deposit opened by the drop private key of its slot key's generation, which every reader derives from RK_g, and
// commits a CONSUME deleting the entries it ingested and, at evs, their slots.
//
//	read     the deposit ref's verified statements, each deposit push's creations standing until a CONSUME removes
//	         them, walked from where this device's last read reached: its cursor, the version, chain and standing
//	         deposits it keeps per ref in the sealed store, from version 0 for a ref it never read or one whose head
//	         fell below it; each standing entry read by its id in epoch 1 (a deposit ref's entries take random ids in
//	         tokens' place and stay at epoch 1, evsEpochExempt), its slot taken from the entry's cleartext slot_ids,
//	         opened with the drop private key, K_dep derived from the object key, then the body reconstructed and
//	         checked against its sealed fields' oid and size, as any file's. A CONSUME of many deposits states its
//	         list under changes_root and so names none of them in the walk: evs is then asked, with its proofs, which
//	         of the deposits the cursor holds still stand
//	consume  one CONSUME on the depositor's ref: a removal of each entry at its version, rw, path epoch 1, the
//	         consumer's generation pin from EnsureWritable, and consumed_through the caller's, the highest version at
//	         or below which its read left nothing unconsumed (EvsHead.consumed_through, never falling). A deposit
//	         already gone answers PATH_CONFLICT, which an ingester takes as consumed. One deposit's entries share a
//	         slot, so an ingester consumes a deposit's entries together. The first plan reads through evs's head
//	         cache, held to this device's own pushes (evs_read.go's own pushes row): each CONSUME it commits is noted,
//	         so a CONSUME right after another reads the entries the first removed as gone and leaves them out, where
//	         its push would have been refused PATH_CONFLICT and rebuilt. One CONSUME removes at most the entries one
//	         read may name (ReadMaxPathCount), so more go in several, consumed_through on the last
//
// A CONSUME whose answer was lost goes again under its push id, which evs answers with the commit it made. Its
// statement and payload are journaled in the sealed store before it is sent, so one cut short by a crash goes again
// unchanged, under the same push id, at the device's next ReadDeposits or Consume of that ref, and is forgotten once
// evs answers it. That evs's answer to a committed CONSUME's retry finishes its slot deletes is EVS1-M2-20's (its
// note: such a retry no longer reads the removed versions).
//
// On desktop and mobile legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One deposit as an ingester reads it, in version order.
type EvsDeposit struct {
	// Its random id, the message id.
	EntryId EvsToken
	// The deposit ref's version its push committed at, the push, its signer and time, and the auth pin it declared,
	// at which the ingester judges the depositor.
	Version         uint64
	PushId          Id
	SignerSidecarId Id
	Time            time.Time
	AuthPin         *bridge.AuthPin
	// The entry's own version, which a CONSUME removes, its size, and the slot holding its key, which an erasure of an
	// unconsumed deposit names (§11.12's closure row).
	EntryVersion uint64
	Size         uint64
	SlotId       Id
	// Whether a merge brought it in with its ref (storage_migrate_boundary.go): AuthPin then lies in the log that its store
	// left, which nothing here judges.
	movedUnjudged bool
}

// A standing deposit that did not open, so its visit never ran: which one, by its id and the version its push
// committed at, and why. An ingester reads on after it with ReadDeposits' afterVersion, and decides what a deposit
// whose slot an erasure took becomes (§15.7: consumed with no message). errors.Is and errors.As reach Err.
type EvsDepositOpenError struct {
	// Its EntryId, Version, PushId, SignerSidecarId, Time and AuthPin; nothing an open would have set.
	Deposit *EvsDeposit
	Err     error
}

// Err's text: a deposit's id is never logged (I-13).
func (self *EvsDepositOpenError) Error() string {
	return fmt.Sprintf("a deposit did not open: %v", self.Err)
}

// The failure itself.
func (self *EvsDepositOpenError) Unwrap() error {
	return self.Err
}

// Where an ingester keeps each deposit ref's cursor, and a CONSUME it sent and has not seen answered: one file a ref.
const (
	evsDepositCursorDirectory  = "deposits/cursor/"
	evsDepositConsumeDirectory = "deposits/consume/"
)

// What an ingester keeps of a deposit ref between reads: the version and chain its walk reached, and the deposits
// standing there, oldest first.
type evsDepositCursor struct {
	Version  uint64                `json:"version"`
	Chain    []byte                `json:"chain,omitempty"`
	Standing []*evsDepositStanding `json:"standing"`
}

// One deposit standing at a cursor.
type evsDepositStanding struct {
	EntryId         []byte `json:"entry_id"`
	Version         uint64 `json:"version"`
	PushId          []byte `json:"push_id"`
	SignerSidecarId []byte `json:"signer_sidecar_id"`
	TimeMs          int64  `json:"time_ms"`
	AuthPin         []byte `json:"auth_pin,omitempty"`
}

// A CONSUME sent and not yet answered: its push id and bytes, which a restart sends again unchanged.
type evsConsumeJournal struct {
	PushId    []byte `json:"push_id"`
	Statement []byte `json:"statement"`
	Payload   []byte `json:"payload"`
}

// A deposit ref's file in directory.
func (self *EvsRepo) depositFile(directory string, refId Id) string {
	return directory + self.repoId.String() + "/" + refId.String()
}

// Reads a JSON file of the sealed store into value; false when there is none.
func (self *EvsRepo) readStoreJson(name string, value any) (bool, error) {
	reader, err := self.client.args.Store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, value); err != nil {
		return false, fmt.Errorf("%w: %s does not parse", ErrSidecarStoreFailed, name)
	}
	return true, nil
}

// Writes value durably as a JSON file of the sealed store.
func (self *EvsRepo) writeStoreJson(name string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return self.writeStoreFile(name, data)
}

// The ref's cursor, an empty one for a ref this device never read.
func (self *EvsRepo) depositCursor(refId Id) (*evsDepositCursor, error) {
	cursor := &evsDepositCursor{}
	if _, err := self.readStoreJson(self.depositFile(evsDepositCursorDirectory, refId), cursor); err != nil {
		return nil, err
	}
	return cursor, nil
}

// Takes the walked statements after the cursor into its standing deposits: a deposit push's creations stand, and a
// CONSUME's removals, or any removal, end them. Answers whether a CONSUME among them removed entries it does not name,
// its list under changes_root, so that some of the standing ones may be gone.
func (self *evsDepositCursor) apply(walked []*EvsVerifiedStatement) (bool, error) {
	unnamed := false
	for _, statement := range walked {
		push := statement.Statement.Push
		consume := push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME) != 0
		if 0 < push.GetChangeCount() {
			if !consume {
				// a deposit push's list rides inline: one entry a deposit, far within 1 KiB
				return false, fmt.Errorf("%w: a deposit push with its changes under a root", ErrEvsFormatUnsupported)
			}
			unnamed = true
			continue
		}
		for _, change := range statement.Statement.Changes {
			if len(change.TokenPath) != 1 {
				return false, fmt.Errorf("%w: a deposit ref's change of %d components", ErrEvsEntryRefused, len(change.TokenPath))
			}
			entryId := change.TokenPath[0].Bytes()
			self.Standing = slices.DeleteFunc(self.Standing, func(standing *evsDepositStanding) bool {
				return bytes.Equal(standing.EntryId, entryId)
			})
			if consume || !change.WritesEntry() {
				continue
			}
			authPin, err := proto.Marshal(push.GetAuth())
			if err != nil {
				return false, err
			}
			self.Standing = append(self.Standing, &evsDepositStanding{
				EntryId: entryId, Version: statement.Version, PushId: push.GetPushId(), SignerSidecarId: push.GetSignerSidecarId(),
				TimeMs: push.GetTimeMs(), AuthPin: authPin,
			})
		}
	}
	return unnamed, nil
}

// Those of standing that evs shows present at version or later, each present or absent by its proof.
func (self *EvsRepo) stillStanding(ctx context.Context, refId Id, version uint64, standing []*evsDepositStanding) ([]*evsDepositStanding, error) {
	present := []*evsDepositStanding{}
	for batch := range slices.Chunk(standing, DefaultEvsFormatSettings().ReadMaxPathCount) {
		paths := []*evsReadPath{}
		for _, deposit := range batch {
			entryId, err := EvsTokenFromBytes(deposit.EntryId)
			if err != nil {
				return nil, fmt.Errorf("%w: a deposit cursor's entry", ErrSidecarStoreFailed)
			}
			paths = append(paths, &evsReadPath{token: EvsTokenPath{entryId}})
		}
		result, err := self.readPaths(ctx, refId, paths, true)
		if err != nil {
			return nil, err
		}
		result.objects.close()
		if result.head.Version < version {
			// a deposit newer than this head reads as absent, and would be lost as one consumed
			return nil, fmt.Errorf("%w: a deposit ref read at version %d after its version %d", ErrEvsReplyInvalid, result.head.Version, version)
		}
		for i, verified := range result.replies {
			if verified.Entry != nil {
				present = append(present, batch[i])
			}
		}
	}
	return present, nil
}

// The deposit a standing one names.
func (self *evsDepositStanding) deposit() (*EvsDeposit, error) {
	entryId, err := EvsTokenFromBytes(self.EntryId)
	if err != nil {
		return nil, fmt.Errorf("%w: a deposit cursor's entry", ErrSidecarStoreFailed)
	}
	pushId, _ := IdFromBytes(self.PushId)
	signerId, _ := IdFromBytes(self.SignerSidecarId)
	authPin := &bridge.AuthPin{}
	if err := proto.Unmarshal(self.AuthPin, authPin); err != nil {
		return nil, fmt.Errorf("%w: a deposit cursor's auth pin", ErrSidecarStoreFailed)
	}
	return &EvsDeposit{
		EntryId: entryId, Version: self.Version, PushId: pushId, SignerSidecarId: signerId, Time: evsTime(self.TimeMs), AuthPin: authPin,
	}, nil
}

// Finishes this device's outstanding CONSUME, including its slot deletes, before walking the signed creations and
// removals through the fresh head. The caller can account for a standing deposit even when its content cannot open.
func (self *EvsRepo) standingDeposits(ctx context.Context, depositorId Id) ([]*evsDepositStanding, error) {
	refId := EvsDepositRefId(self.repoId, depositorId)
	if err := self.resumeConsume(ctx, refId); err != nil {
		return nil, err
	}
	head, err := self.readHeadSummary(ctx, refId, true)
	if err != nil {
		return nil, err
	}
	if head.Version != 0 && (head.Head.GetRefKind() != protocol.EvsRefKind_EVS_REF_DEPOSIT || !bytes.Equal(head.Head.GetOwnerSidecarId(), depositorId[:])) {
		return nil, fmt.Errorf("%w: unexpected deposit ref", ErrEvsReplyInvalid)
	}
	cursor, err := self.depositCursor(refId)
	if err != nil {
		return nil, err
	}
	if head.Version < cursor.Version || (head.Version != 0 && head.Version == cursor.Version && !bytes.Equal(head.Chain[:], cursor.Chain)) {
		// A re-seed can also reach the old height on a new chain before this device reads the deposits again.
		cursor = &evsDepositCursor{}
	}
	if cursor.Version < head.Version {
		chain := EvsChainStart(self.repoId, refId)
		if cursor.Version != 0 {
			if chain, err = EvsChainFromBytes(cursor.Chain); err != nil {
				return nil, fmt.Errorf("%w: a deposit cursor's chain", ErrSidecarStoreFailed)
			}
		}
		walked, err := self.client.verifier.walkRange(ctx, self.repoId, refId, cursor.Version, chain, head.Version)
		if err != nil {
			return nil, err
		}
		if len(walked) == 0 || walked[len(walked)-1].Chain != head.Chain {
			return nil, fmt.Errorf("%w: a deposit ref's walk that does not reach its head", ErrEvsChainBroken)
		}
		unnamed, err := cursor.apply(walked)
		if err != nil {
			return nil, err
		}
		if unnamed {
			if cursor.Standing, err = self.stillStanding(ctx, refId, head.Version, cursor.Standing); err != nil {
				return nil, err
			}
		}
		cursor.Version, cursor.Chain = head.Version, head.Chain[:]
		if err := self.writeStoreJson(self.depositFile(evsDepositCursorDirectory, refId), cursor); err != nil {
			return nil, err
		}
	}
	return cursor.Standing, nil
}

// A deposit ref's standing deposits after afterVersion, oldest first, each opened and given to visit with its body.
// A CONSUME with an unknown outcome goes again first. A failed open names the deposit in an EvsDepositOpenError, unless
// another reader consumed it meanwhile: that one is read past.
func (self *EvsRepo) ReadDeposits(ctx context.Context, depositorId Id, afterVersion uint64, visit func(deposit *EvsDeposit, body io.Reader) error) error {
	return self.readDeposits(ctx, depositorId, afterVersion, nil, visit)
}

// ReadDeposits, passing over a deposit opens leaves, asked with what the walk kept of its push: nothing of one is
// fetched. A nil opens leaves none.
func (self *EvsRepo) readDeposits(ctx context.Context, depositorId Id, afterVersion uint64, opens func(deposit *EvsDeposit) bool, visit func(deposit *EvsDeposit, body io.Reader) error) error {
	refId := EvsDepositRefId(self.repoId, depositorId)
	deposits, err := self.standingDeposits(ctx, depositorId)
	if err != nil {
		return err
	}
	// the head read above took the ref's boundary
	boundary := self.client.MovedBoundary(self.repoId, refId)
	for _, standing := range deposits {
		if standing.Version <= afterVersion {
			continue
		}
		deposit, err := standing.deposit()
		if err != nil {
			return err
		}
		deposit.movedUnjudged = boundary != nil && deposit.Version <= boundary.Version
		if opens != nil && !opens(deposit) {
			continue
		}
		visited := false
		err = self.openDeposit(ctx, refId, deposit, func(deposit *EvsDeposit, body io.Reader) error {
			visited = true
			return visit(deposit, body)
		})
		if err != nil && !visited {
			if self.depositConsumed(ctx, refId, standing, err) {
				continue
			}
			// the deposit did not open: its ingester learns which, and reads on after it (EvsDepositOpenError)
			return &EvsDepositOpenError{Deposit: deposit, Err: err}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Whether standing did not open with openErr because another reader consumed it since this one listed it: its slot and
// its body go with the CONSUME, and evs then proves it absent at the ref's head. Anything it does not prove is false.
func (self *EvsRepo) depositConsumed(ctx context.Context, refId Id, standing *evsDepositStanding, openErr error) bool {
	if !errors.Is(openErr, ErrEvsSealInvalid) && !errors.Is(openErr, ErrEvsObjectMissing) && !errors.Is(openErr, ErrEvsEntryRefused) {
		return false
	}
	present, err := self.stillStanding(ctx, refId, standing.Version, []*evsDepositStanding{standing})
	return err == nil && len(present) == 0
}

// Sends again the CONSUME of refId this device journaled and saw no answer to: the same push id and bytes, which evs
// answers as it answered or would have answered the first attempt. Forgotten once evs answers, whatever it says; kept
// while nothing answers.
func (self *EvsRepo) resumeConsume(ctx context.Context, refId Id) error {
	journal := &evsConsumeJournal{}
	name := self.depositFile(evsDepositConsumeDirectory, refId)
	found, err := self.readStoreJson(name, journal)
	if err != nil || !found {
		return err
	}
	pushId, err := IdFromBytes(journal.PushId)
	if err != nil {
		return fmt.Errorf("%w: a CONSUME journal's push id", ErrSidecarStoreFailed)
	}
	reply, err := self.postPushAs(ctx, pushId, &protocol.EvsPushRequest{Statement: journal.Statement, Payload: journal.Payload}, evsScopeWrite)
	if !evsAnswered(err) {
		return err
	}
	if err == nil {
		// this device's push, which its reads of the ref are held to (evs_read.go's own pushes row)
		self.client.epochs.noteCommitted(self.repoId, refId, reply.GetVersion())
	}
	return self.client.args.Store.Remove(name)
}

// Whether err is evs's answer to a push, a 200 or a refusal that ends the attempt, as opposed to nothing answering.
func evsAnswered(err error) bool {
	if err == nil {
		return true
	}
	evsError, refused := EvsErrorOf(err)
	return refused && !evsError.RefusesNothing() && !evsError.OutcomeUnknown
}

// Reads one deposit by its id and opens it for visit: see the file header's read row.
func (self *EvsRepo) openDeposit(ctx context.Context, refId Id, deposit *EvsDeposit, visit func(deposit *EvsDeposit, body io.Reader) error) error {
	result, err := self.readPaths(ctx, refId, []*evsReadPath{{token: EvsTokenPath{deposit.EntryId}}}, false)
	if err != nil {
		return err
	}
	defer result.objects.close()
	verified := result.replies[0]
	if verified.Entry == nil {
		// consumed since the walk
		return nil
	}
	if verified.Lacking != nil {
		// a deposit a re-seed brought back without its content (evs_read_lacking.go): lost, it stands as one that does
		// not open; provisional, the read waits for it
		return self.lackingError(result, verified)
	}
	entry := verified.Entry
	if len(entry.GetSlotIds()) != 1 || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
		return fmt.Errorf("%w: a deposit that is not one file of one slot", ErrEvsEntryRefused)
	}
	if err := self.fetchMissing(ctx, result, entry); err != nil {
		return err
	}
	slotBytes, ok := result.objects.slot(entry.GetSlotIds()[0])
	if !ok {
		return ErrEvsObjectMissing
	}
	slot, err := EvsDecodeSlotObject(slotBytes)
	if err != nil {
		return err
	}
	slotKey, ok := EvsSlotKeyAt(slot, 0)
	if !ok || slotKey.GetGeneration() != verified.Statement.Push.GetGeneration() {
		return fmt.Errorf("%w: a deposit slot without its key", ErrEvsSealInvalid)
	}
	repoKey, err := result.keys.repoKey(ctx, slotKey.GetGeneration())
	if err != nil {
		return err
	}
	dropPrivateKey, err := repoKey.DropKeyPair()
	if err != nil {
		return err
	}
	objectKey, err := EvsOpenDepositSlotKey(dropPrivateKey, self.repoId, slotKey)
	if err != nil {
		self.client.alarm(self.repoId, refId, SidecarEvsAlarmTamper, "", nil)
		return err
	}
	depositKey, err := NewEvsDepositManifestKey(self.repoId, slotKey.GetGeneration(), objectKey)
	if err != nil {
		return err
	}
	slotId, err := IdFromBytes(entry.GetSlotIds()[0])
	if err != nil {
		return err
	}
	result.keys.deposit = &evsDepositKeys{slotId: slotId, generation: slotKey.GetGeneration(), objectKey: objectKey, manifest: depositKey}
	content, fields, _, err := self.reconstructContent(ctx, result, verified, nil)
	if err != nil {
		return err
	}
	defer content.Close()
	deposit.EntryVersion = entry.GetVersion()
	deposit.Size = fields.GetSize()
	deposit.SlotId = slotId
	return visit(deposit, content.Reader())
}

// Commits a CONSUME of args.EntryIds on the deposit ref args.DepositRefId: see the file header's consume row. Each
// entry is read first, by its id, for the version its removal names; one already gone is left out, and a CONSUME of
// none commits nothing. More entries than one read may name go in several, the last alone saying that nothing is left
// below args.ConsumedThrough, and the newest push's result is answered.
func (self *EvsRepo) Consume(ctx context.Context, args *EvsConsumeArgs) (*EvsConsumeResult, error) {
	if args == nil || len(args.EntryIds) == 0 {
		return nil, fmt.Errorf("%w: a CONSUME of nothing", ErrEvsWriteInvalid)
	}
	batchCount := DefaultEvsFormatSettings().ReadMaxPathCount
	var newest *EvsConsumeResult
	for start := 0; start < len(args.EntryIds); start += batchCount {
		batch := *args
		batch.EntryIds = args.EntryIds[start:min(len(args.EntryIds), start+batchCount)]
		if start+batchCount < len(args.EntryIds) {
			batch.ConsumedThrough = 0
		}
		result, err := self.consumeBatch(ctx, &batch)
		if err != nil {
			return nil, err
		}
		if newest == nil || result.PushId != (Id{}) {
			newest = result
		}
	}
	return newest, nil
}

// Consume's one push.
func (self *EvsRepo) consumeBatch(ctx context.Context, args *EvsConsumeArgs) (*EvsConsumeResult, error) {
	refId := args.DepositRefId
	if err := self.resumeConsume(ctx, refId); err != nil {
		return nil, err
	}
	for rebuild := 0; ; rebuild += 1 {
		repoKey, err := self.client.args.Gkm.EnsureWritable(ctx, self.repoId)
		if err != nil {
			return nil, err
		}
		paths := []*evsReadPath{}
		for _, entryId := range args.EntryIds {
			paths = append(paths, &evsReadPath{token: EvsTokenPath{entryId}})
		}
		result, err := self.readPaths(ctx, refId, paths, 0 < rebuild)
		if err != nil {
			return nil, err
		}
		result.objects.close()
		head := result.head
		if head.Head.GetRefKind() != protocol.EvsRefKind_EVS_REF_DEPOSIT {
			return nil, fmt.Errorf("%w: a CONSUME outside a deposit ref", ErrEvsWriteInvalid)
		}
		ownerId, err := IdFromBytes(head.Head.GetOwnerSidecarId())
		if err != nil {
			return nil, fmt.Errorf("%w: the deposit ref's owner", ErrEvsReplyInvalid)
		}
		changes := []*EvsPlannedChange{}
		for i, verified := range result.replies {
			if verified.Entry == nil {
				continue
			}
			changes = append(changes, &EvsPlannedChange{TokenPath: result.paths[i].token, BaseEntryVersion: evsVerifiedNewestVersion(verified)})
		}
		if len(changes) == 0 {
			return &EvsConsumeResult{Version: head.Version}, nil
		}
		state, err := self.client.verifier.config()
		if err != nil {
			return nil, err
		}
		identity := self.client.args.Identity()
		pushId := NewEvsPushId()
		manifest, err := NewEvsManifestKey(repoKey)
		if err != nil {
			return nil, err
		}
		metadata, err := EvsSealMetadata(manifest, &protocol.EvsSealedMetadata{Provenance: &protocol.EvsProvenance{}})
		if err != nil {
			return nil, err
		}
		built, err := NewEvsStatementBuilder(self.client.args.Sign).Build(&EvsPushPlan{
			RepoId: self.repoId, RefId: refId, RefKind: protocol.EvsRefKind_EVS_REF_DEPOSIT, RefMode: protocol.EvsRefMode_EVS_REF_FILE,
			OwnerSidecarId: &ownerId, PushId: pushId, BaseVersion: head.Version, BaseChain: head.Chain,
			Generation: repoKey.Generation(), GroupId: repoKey.GroupId(), GenerationCommitment: repoKey.Commitment(), PathEpoch: 1,
			Auth: state.Pin(), SignerSidecarId: identity.SidecarId, ClientId: identity.ClientId, TimeMs: self.client.clock.Now().UnixMilli(),
			Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME), ConsumedThrough: args.ConsumedThrough,
			SealedMetadata: metadata, Changes: changes,
		})
		if err != nil {
			return nil, err
		}
		request := &protocol.EvsPushRequest{Statement: built.Statement.Bytes, Payload: built.Payload}
		var reply *protocol.EvsPushReply
		if 0 < len(built.Parts) {
			return nil, fmt.Errorf("%w: a CONSUME past one part", ErrEvsWriteInvalid)
		}
		// journaled before it is sent, so a crash before evs answers sends it again unchanged
		journalName := self.depositFile(evsDepositConsumeDirectory, refId)
		if err := self.writeStoreJson(journalName, &evsConsumeJournal{PushId: pushId.Bytes(), Statement: request.Statement, Payload: request.Payload}); err != nil {
			return nil, err
		}
		reply, err = self.postPushAs(ctx, pushId, request, evsScopeWrite)
		if evsAnswered(err) {
			if removeErr := self.client.args.Store.Remove(journalName); removeErr != nil {
				return nil, removeErr
			}
		}
		switch {
		case err == nil:
			// the next CONSUME's first plan, through evs's head cache, is held to it (the file header's consume row)
			self.client.epochs.noteCommitted(self.repoId, refId, reply.GetVersion())
			return &EvsConsumeResult{PushId: pushId, Version: reply.GetVersion()}, nil
		case rebuild < self.client.settings.PushRebuildCount && (evsNeedsRebuild(err) || evsCreationConflict(err)):
			// a deposit consumed meanwhile, or what a rebuild answers: read again and consume what stands
		default:
			return nil, err
		}
	}
}

// Whether an error is a deposit already gone, which an ingester takes as consumed.
func IsEvsDepositConsumed(err error) bool {
	return evsCreationConflict(err) || errors.Is(err, ErrEvsPathAbsent)
}
