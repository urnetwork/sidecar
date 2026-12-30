//go:build !ios_extension && !sidecar_http

// Writes and projects program version records in the member's vault (DESIGN-COMPUTE §29.13). The store is safe for
// concurrent use, and its listeners run outside record locks.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrProgramVaultUnavailable     = errors.New("program vault unavailable")
	ErrProgramNotFound             = errors.New("program not found")
	ErrProgramConfirmationRequired = errors.New("a program change requires the person's confirmation")
	ErrProgramVersionConflict      = errors.New("program version conflicts with its history")
	// The newest text was written by a device whose right ended before this device checked it. Neither it nor an older
	// one starts until the person keeps one (ProgramList.Keep).
	ErrProgramUnchecked = errors.New("the newest version of the program was not checked")
)

// A read that crossed other work rather than found the vault unavailable: a sync that moved the definition view as it
// was read, or, with lock set, a state lock other work held for a moment. The reader waits lock out with nothing held
// and reads again (Daemon.listProgramFavorites); a caller that does not reads it as ErrProgramVaultUnavailable.
type programReadCrossed struct {
	lock *sync.Mutex
}

// The vault's error, with what the read crossed.
func (self *programReadCrossed) Error() string {
	return ErrProgramVaultUnavailable.Error() + ": the read crossed other work"
}

// ErrProgramVaultUnavailable, so the crossed read fails closed wherever it is not read again.
func (self *programReadCrossed) Unwrap() error {
	return ErrProgramVaultUnavailable
}

// A definition as written in the member's vault.
type ProgramVersion struct {
	// Private sealed state is never part of the exported definition or approval.
	health          *templateHealthRecord
	Program         *Program
	EntryId         Id
	Replaces        *Id
	WriterSidecarId Id
	Seq             uint64
	PushTimeMillis  int64
	Source          RecordSource
}

// A program that no text of starts, since its newest was not checked (ErrProgramUnchecked).
type ProgramUncheckedVersion struct {
	// The newest text. WriterSidecarId names the device it is from.
	Unchecked *ProgramVersion
	// The newest text that was checked, nil for none.
	Checked *ProgramVersion
}

// The verified definitions of one member's vault in program-id order, with their local reader revision.
type ProgramDefinitionSnapshot struct {
	Versions []*ProgramVersion
	Cursor   ProgramDefinitionCursor
	// What Versions were selected from, for a proof that needs the versions before them.
	history programHistory
}

// The program's version in the snapshot, nil for none.
func (self *ProgramDefinitionSnapshot) version(programId Id) *ProgramVersion {
	if self == nil {
		return nil
	}
	for _, version := range self.Versions {
		if version != nil && version.Program != nil && version.Program.Id == programId {
			return version
		}
	}
	return nil
}

// Identifies a definition view within one opened program store and vault.
type ProgramDefinitionCursor struct {
	storeId  Id
	scope    programVaultScope
	revision uint64
}

// Orders revisions if both cursors came from the same store, member and vault.
func (self ProgramDefinitionCursor) Compare(other ProgramDefinitionCursor) (int, bool) {
	if self.storeId == (Id{}) || self.storeId != other.storeId || self.scope != other.scope {
		return 0, false
	}
	return cmp.Compare(self.revision, other.revision), true
}

// One version to append. The first prompt supplies a missing name only when its program starts.
type ProgramPutArgs struct {
	// Set for redacted prompt captures so a retry never crosses vaults.
	expectedScope *programVaultScope
	Program       *Program
	Replaces      *Id
	Source        RecordSource
	Confirmed     bool
	FirstPrompt   string
	// Exact agent-to-model choices confirmed for this write, independent of archive input.
	PlanModels map[string]string
	// What the version saves, and the provider that is accepted with it (harness_save.go). A browser refuses one without it.
	save    HarnessSave
	accepts string
	// Refuses the write while this writer's journal holds a version of the program not yet published, so an edit on
	// the published newest, such as a star, cannot drop it.
	NoPending bool
	// Refuses the write unless Replaces names the program's newest version, where it would otherwise begin a branch: for
	// a save that nobody made over the version they saw.
	overNewest bool
	// The person saves a version again that Replaces names and that may be an unchecked one (ProgramList.Keep).
	keepsUnchecked bool
}

// The member's program view over their verified vault record.
type ProgramStore struct {
	// Only a schedule reader may resolve the daemon's verified agents'
	// incarnation. Personal views and every program edit omit this id.
	scheduleReader    Id
	record            *SidecarRecord
	settings          ProgramSettings
	definitionStoreId Id
	// The Sidecar whose person confirms a version (harness_save.go). Nil has none, so a browser saves none here.
	saver *Sidecar
}

// Opens a view over the record. The current member's vault is resolved each time it is used.
func NewProgramStore(record *SidecarRecord, settings *ProgramSettings) (*ProgramStore, error) {
	if record == nil {
		return nil, ErrProgramVaultUnavailable
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &ProgramStore{record: record, settings: *settings, definitionStoreId: NewId()}, nil
}

// Opens a program view with this device's record and settings.
func (self *Sidecar) ProgramStore() (*ProgramStore, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	store, err := NewProgramStore(record, self.settings.Program)
	if err != nil {
		return nil, err
	}
	store.saver = self
	return store, nil
}

// Appends a version to the direct journal. A first version requires a complete vault view. A confirmed edit uses a
// proved predecessor from the journal or verified history. The reader sees a version once its stream is pushed.
func (self *ProgramStore) Put(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
	// Only the personal import gate can attest to an approved kind 19 and
	// successful setup. Generic graph editors cannot supply a snapshot.
	if args != nil && args.Program != nil && args.Program.Kind == ProgramKindImport {
		return nil, ErrProgramConfirmationRequired
	}
	return self.putProgramVersion(ctx, args)
}

// Puts a version and answers once every reader has it (SidecarRecord.Land). A setting of a program's answers after this:
// a run reads published versions alone, so one started right after the answer would still take what the person replaced.
func (self *ProgramStore) PutLanded(ctx context.Context, args *ProgramPutArgs) error {
	ref, err := self.Put(ctx, args)
	if err != nil {
		return err
	}
	return self.record.Land(ctx, []*RecordEntryRef{ref})
}

// Shared storage checks for graph changes and verified import results.
func (self *ProgramStore) putProgramVersion(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
	return self.put(ctx, args, nil)
}

// What the person confirms of a version, the vault it goes to, and the program's newest version by then, zero for none.
type programSaveTerms struct {
	vaultId Id
	newest  Id
	content []byte
	facts   []*ApprovalLine
}

// An optional review checks the current member and newest signed predecessor under
// the program writer lock, immediately before the append at the captured journal head.
// Every version ends here, so what one takes of the person is asked here: with no lock
// held, once everything else allows the write, and never again after a lost race.
func (self *ProgramStore) put(ctx context.Context, args *ProgramPutArgs, review func(Id) error) (*RecordEntryRef, error) {
	ref, write, err := self.ask(ctx, args, review)
	if err != nil || write == nil {
		return ref, err
	}
	return write(ctx)
}

// put up to the person's answer: the version's entry where nothing of it is theirs to confirm, which is written by then,
// and otherwise the write of what they confirmed. That one is refused where the version comes out as another by the time
// it runs, or where the program got a newer version meanwhile, which it would cover with what stood before.
func (self *ProgramStore) ask(ctx context.Context, args *ProgramPutArgs, review func(Id) error) (*RecordEntryRef, func(context.Context) (*RecordEntryRef, error), error) {
	var saving *harnessSaving
	if args != nil && args.save != "" {
		saving = &harnessSaving{save: args.save, accepts: args.accepts}
	}
	gate, err := self.saver.openHarnessSave(saving)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrProgramConfirmationRequired, err)
	}
	ref, terms, err := self.putAtHead(ctx, args, review, gate, nil)
	if err != nil || terms == nil {
		return ref, nil, err
	}
	saving.content, saving.facts = terms.content, terms.facts
	if err := gate.confirm(ctx, terms.vaultId); err != nil {
		return nil, nil, err
	}
	return nil, func(ctx context.Context) (*RecordEntryRef, error) {
		ref, _, err := self.putAtHead(ctx, args, review, gate, terms)
		return ref, err
	}, nil
}

// putConfirmed, all of it again where another entry of this writer's, as one of a run at work, took the head between
// the check and the write: nothing was signed then, and a person's act isn't refused for it. Every repeat follows an
// entry that did get in.
func (self *ProgramStore) putAtHead(ctx context.Context, args *ProgramPutArgs, review func(Id) error, gate *harnessSaveGate, confirmed *programSaveTerms) (*RecordEntryRef, *programSaveTerms, error) {
	for {
		ref, terms, err := self.putConfirmed(ctx, args, review, gate, confirmed)
		if !errors.Is(err, errRecordHeadChanged) || ctx.Err() != nil {
			return ref, terms, err
		}
	}
}

// Appends the version, or answers what the person has to confirm of it first. confirmed is what they did confirm: a
// version that comes out as another one by then is not written.
func (self *ProgramStore) putConfirmed(ctx context.Context, args *ProgramPutArgs, review func(Id) error, gate *harnessSaveGate, confirmed *programSaveTerms) (*RecordEntryRef, *programSaveTerms, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if args == nil || args.Program == nil || args.Replaces != nil && *args.Replaces == (Id{}) {
		return nil, nil, fmt.Errorf("%w: missing program or invalid predecessor", ErrProgramInvalid)
	}
	program := *args.Program
	switch args.Source {
	case RecordSourceApprover:
		if !args.Confirmed {
			return nil, nil, ErrProgramConfirmationRequired
		}
	case RecordSourceObserved:
		if program.Kind != ProgramKindPrompt || args.Replaces != nil || program.Parent != nil || program.Favorite || program.DeclaredWork != nil || program.Deadline != 0 || program.ItemDeadline != 0 ||
			program.QuestionTimeout != 0 || program.hasReviewerChoice() {
			return nil, nil, ErrProgramConfirmationRequired
		}
		if program.Name == "" {
			program.Name = ProgramNameFromFirstPrompt(args.FirstPrompt, &self.settings)
		}
	default:
		return nil, nil, ErrProgramConfirmationRequired
	}
	if err := program.validateDefinition(&self.settings); err != nil {
		return nil, nil, err
	}
	self.record.sealBacklog(ctx)
	var previous *Program
	var priorHealth *ProgramVersion
	self.record.programWriteLock.Lock()
	defer self.record.programWriteLock.Unlock()
	writer := self.record.writer
	auth := writer.auth()
	vaultId, ok := recordProgramVault(auth, writer.sidecarId)
	if expected := args.expectedScope; expected != nil {
		member, current := auth.Member(writer.sidecarId)
		if !current || !ok || expected.memberId != member || expected.vaultId != vaultId {
			return nil, nil, ErrProgramInvalid
		}
	}
	if !ok {
		return nil, nil, recordVaultWaiting(auth, writer.sidecarId, ErrProgramVaultUnavailable)
	}
	pending, err := self.pendingJournal(vaultId)
	if err != nil {
		return nil, nil, err
	}
	// Take the journal snapshot first. A push that acknowledges one of those entries can now only move it into
	// the reader's view. The history is of what this very sync read: another's, cut off in between, would leave a
	// push unread. A disconnected writer can still use its journal and the entries it already verified.
	history, complete, syncErr := self.syncProgramHistory(ctx, vaultId, pending, nil)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if syncErr != nil {
		if history, complete, err = self.readProgramHistory(ctx, vaultId, pending, nil); err != nil {
			return nil, nil, err
		}
	}
	if history.unavailable[program.Id] {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	var content []*RecordContentRef
	newest := Id{}
	if args.Replaces == nil {
		for _, entry := range history.entries {
			if entry != nil && entry.version != nil && entry.version.Program.Id == program.Id {
				return nil, nil, fmt.Errorf("%w: the program already has a version", ErrProgramVersionConflict)
			}
		}
		if slices.ContainsFunc(history.loose, func(entry *programHistoryEntry) bool {
			return entry.version != nil && entry.version.Program.Id == program.Id
		}) {
			return nil, nil, fmt.Errorf("%w: the program already has a version", ErrProgramVersionConflict)
		}
		if syncErr != nil || !complete {
			return nil, nil, errors.Join(fmt.Errorf("%w: the program history is incomplete", ErrProgramVaultUnavailable), syncErr)
		}
		if history.journalPinned {
			return nil, nil, fmt.Errorf("%w: the program history has a gap before the writer's pin", ErrProgramVaultUnavailable)
		}
		if program.Kind == ProgramKindImport && args.expectedScope != nil {
			current := history.latestProgramVersions(programVersionLineage(history), nil)
			if err := checkNewImportName(programVersionsInOrder(current), program.Name); err != nil {
				return nil, nil, err
			}
		}
	} else {
		if args.keepsUnchecked {
			history.takeLoose(*args.Replaces)
		}
		lineage := programVersionLineage(history)
		predecessor := lineage[*args.Replaces]
		if predecessor == nil || predecessor.version.Program.Id != program.Id {
			return nil, nil, errors.Join(fmt.Errorf("%w: no such predecessor in this program", ErrProgramVersionConflict), syncErr)
		}
		if predecessor.version.Program.Kind != program.Kind {
			return nil, nil, fmt.Errorf("%w: a version changes the program's kind", ErrProgramVersionConflict)
		}
		if version := history.latestProgramVersions(lineage, &program.Id)[program.Id]; version != nil {
			newest = version.EntryId
		}
		if args.overNewest && newest != *args.Replaces {
			return nil, nil, errors.Join(fmt.Errorf("%w: the program has a newer version", ErrProgramVersionConflict), syncErr)
		}
		if program.Kind == ProgramKindTemplate && history.hasHealth(program.Id) {
			if syncErr != nil || !complete || !history.currentHealthVersion(predecessor) {
				return nil, nil, ErrProgramVersionConflict
			}
			priorHealth = predecessor.version
		}
		if program.Kind == ProgramKindImport {
			current := history.latestProgramVersions(lineage, &program.Id)[program.Id]
			if syncErr != nil || !complete || history.journalPinned || current == nil || current.EntryId != *args.Replaces ||
				!validImportTransition(current.Program.Import, program.Import) {
				return nil, nil, errors.Join(ErrProgramVersionConflict, syncErr)
			}
		}
		content = []*RecordContentRef{&predecessor.ref}
		if !predecessor.unchecked {
			// a plan's model picked in a text that was not checked is picked again
			previous = predecessor.version.Program
		}
	}
	if err := programPlanSelections(&program, previous, args.Source, args.PlanModels); err != nil {
		return nil, nil, err
	}
	body, err := programBodyOf(&program, args.Replaces, &self.settings)
	if err != nil {
		return nil, nil, err
	}
	var terms *programSaveTerms
	// a text that is kept starts to run again, also where it is the one that ran before
	savesNew := args.keepsUnchecked || !programSavesNothingNew(previous, &program, args.Replaces, &self.settings)
	if confirmed != nil || gate.waits(nil) && args.Source != RecordSourceObserved && savesNew {
		content, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		terms = &programSaveTerms{vaultId: vaultId, newest: newest, content: content, facts: programSaveFacts(&program, body)}
	}
	if priorHealth != nil {
		body.TemplateHealthJson, err = priorHealth.carryHealth(&program, false, self.settings.TemplateMaxByteCount)
		if err != nil {
			return nil, nil, err
		}
	}
	if !history.journalProved {
		return nil, nil, errors.Join(fmt.Errorf("%w: the writer's journal does not extend the verified vault history",
			ErrProgramVersionConflict), syncErr)
	}
	if args.NoPending && slices.ContainsFunc(pending.entries, func(link programJournalEntry) bool {
		return link.isProgram && (link.program == nil || link.program.version == nil || link.program.version.Program.Id == program.Id)
	}) {
		return nil, nil, fmt.Errorf("%w: a version of the program is not yet published", ErrProgramVersionConflict)
	}
	if confirmed == nil && terms != nil {
		return nil, terms, nil
	}
	if confirmed != nil && (confirmed.vaultId != terms.vaultId || !bytes.Equal(confirmed.content, terms.content)) {
		return nil, nil, fmt.Errorf("%w: the version changed after the person confirmed it", ErrProgramVersionConflict)
	}
	if confirmed != nil && confirmed.newest != terms.newest {
		return nil, nil, fmt.Errorf("%w: the program got a newer version after the person confirmed this one", ErrProgramVersionConflict)
	}
	if review != nil {
		if err := review(vaultId); err != nil {
			return nil, nil, err
		}
	}
	refs, err := writer.appendAtHead(&RecordDraft{
		Kind: RecordKindProgram, Source: args.Source, NoSession: true, Body: body, LogId: &vaultId, Content: content,
	}, &pending.head)
	if err != nil {
		return nil, nil, err
	}
	if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vaultId {
		return nil, nil, ErrProgramVaultUnavailable
	}
	return refs[0], nil, nil
}

// Whether next leaves every run as previous had it, or takes something from it alone: the star, a mentor taken away, or
// an import that was removed.
func programSavesNothingNew(previous, next *Program, replaces *Id, settings *ProgramSettings) bool {
	if previous == nil {
		return false
	}
	if next.Import != nil && next.Import.Removed {
		return true
	}
	was := previous.clone()
	was.Favorite = next.Favorite
	for i := range min(len(was.Agents), len(next.Agents)) {
		if spec := &was.Agents[i].Spec; next.Agents[i].Spec.Mentor == "" {
			spec.Mentor, spec.MentorLabelAcknowledged = "", false
		}
	}
	before, err := programBodyOf(was, replaces, settings)
	if err != nil {
		return false
	}
	after, err := programBodyOf(next, replaces, settings)
	return err == nil && proto.Equal(before, after)
}

// A signed link in the local writer's journal. Only program records contribute a definition.
type programJournalEntry struct {
	head     RecordChainHead
	previous [sha256.Size]byte
	// A program record, whether or not its definition reads.
	isProgram bool
	program   *programHistoryEntry
}

// The writer's head and pending links captured before syncing the vault.
type programJournal struct {
	head    RecordChainHead
	entries []programJournalEntry
	// The writer's session entries among the links, which programSchedulePending alone reads.
	sessions []*programJournalSession
}

// Reads the signed links that a pending program must follow, including journal entries replayed at open.
func (self *ProgramStore) pendingJournal(vaultId Id) (*programJournal, error) {
	writer := self.record.writer
	if err := writer.load(); err != nil {
		return nil, err
	}
	journal := &programJournal{}
	pending, err := func() ([]*RecordSealedEntry, error) {
		writer.sealLock.RLock()
		defer writer.sealLock.RUnlock()
		head, err := writer.chain.Head(vaultId)
		if err != nil {
			return nil, err
		}
		journal.head = head
		return writer.chain.Pending(vaultId)
	}()
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	journal.entries = make([]programJournalEntry, 0, len(pending))
	for _, sealed := range pending {
		header, signed, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(header.Header.GetWriterSidecarId(), writer.sidecarId[:]) || !bytes.Equal(signed.GetSignerId(), writer.sidecarId[:]) {
			return nil, fmt.Errorf("%w: journal entry %d names another writer", ErrRecordChainCorrupt, sealed.Seq)
		}
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgDouble, writer.identityPublicKey); err != nil {
			return nil, fmt.Errorf("%w: journal entry %d's signature", ErrRecordChainCorrupt, sealed.Seq)
		}
		link := programJournalEntry{
			head:     RecordChainHead{Seq: sealed.Seq, Leaf: sealed.Leaf},
			previous: [sha256.Size]byte(header.Header.GetPrevSha256()),
		}
		link.isProgram = header.Kind() == RecordKindProgram
		if link.isProgram {
			body, err := RecordOpen(header, sealed.SealedBody, sealed.Key, sealed.Salt)
			if err != nil {
				return nil, fmt.Errorf("%w: a program journal entry's body", ErrRecordChainCorrupt)
			}
			entry := &RecordReadEntry{LogId: vaultId, EntryId: sealed.EntryId, Header: header, State: RecordEntryLive, Body: body}
			link.program = self.programHistoryEntry(entry, true)
			clear(body)
		}
		journal.entries = append(journal.entries, link)
	}
	return journal, nil
}

// Reads the newest definition of id with a proved and unambiguous lineage.
func (self *ProgramStore) Get(ctx context.Context, id Id) (*ProgramVersion, error) {
	scope, newest, unchecked, err := self.versions(ctx, &id)
	if err != nil {
		return nil, err
	}
	version := newest[id]
	var lookupErr error
	if unchecked[id] != nil {
		lookupErr = ErrProgramUnchecked
	} else if version == nil {
		lookupErr = ErrProgramNotFound
	}
	if err := self.checkReadVault(ctx, scope.vaultId); err != nil {
		return nil, err
	}
	return version, lookupErr
}

// Reads the programs that List and DefinitionSnapshot leave out and Get refuses since their newest text was not
// checked, in program-id order, from the vault as it was synced last.
func (self *ProgramStore) Unchecked(ctx context.Context) ([]*ProgramUncheckedVersion, error) {
	scope, err := self.readableVaultScope()
	if err != nil {
		return nil, err
	}
	history, _, err := self.readProgramHistory(ctx, scope.vaultId, nil, nil)
	if err != nil {
		return nil, err
	}
	unchecked := history.uncheckedPrograms(programVersionLineage(history))
	versions := make([]*ProgramUncheckedVersion, 0, len(unchecked))
	for _, id := range slices.SortedFunc(maps.Keys(unchecked), Id.Cmp) {
		versions = append(versions, unchecked[id])
	}
	if err := self.checkReadVault(ctx, scope.vaultId); err != nil {
		return nil, err
	}
	return versions, nil
}

// Reads the newest definition of id, as Get does, and after it each proved version it came from, back to the first.
func (self *ProgramStore) versionPath(ctx context.Context, id Id) ([]*ProgramVersion, error) {
	scope, history, err := self.syncedProgramHistory(ctx, nil)
	if err != nil {
		return nil, err
	}
	if history.unavailable[id] {
		return nil, ErrProgramStandingHistoryUnproved
	}
	lineage := programVersionLineage(history)
	if history.uncheckedPrograms(lineage)[id] != nil {
		return nil, ErrProgramUnchecked
	}
	version := history.latestProgramVersions(lineage, &id)[id]
	if version == nil {
		return nil, ErrProgramNotFound
	}
	versions := []*ProgramVersion{version}
	for version.Replaces != nil && lineage[*version.Replaces] != nil {
		version = lineage[*version.Replaces].version
		versions = append(versions, version)
	}
	return versions, self.checkReadVault(ctx, scope.vaultId)
}

// Whether no version of id was ever recorded: the vault's whole history and this writer's journal were read, every
// program record in them reads, and none is id's. A gap, an erased record or an unreadable one could be, so it is no.
func (self *ProgramStore) neverRecorded(ctx context.Context, id Id) bool {
	scope, err := self.readableVaultScope()
	if err != nil {
		return false
	}
	// the journal first, as put reads it: a push after this only moves an entry into the reader's view
	pending, err := self.pendingJournal(scope.vaultId)
	if err != nil {
		return false
	}
	// the definition view is taken only where no writer's chain has a gap, a retained one and one before a pin included
	view := &programDefinitionView{}
	history, complete, err := self.syncProgramHistory(ctx, scope.vaultId, pending, view)
	if err != nil || view.log == nil || !complete || !history.journalProved || history.journalPinned ||
		len(history.unavailable) != 0 || len(history.missing) != 0 {
		return false
	}
	for _, entry := range history.entries {
		if entry == nil || entry.version == nil || entry.version.Program.Id == id {
			return false
		}
	}
	// a version that was not checked is recorded too
	for _, entry := range history.loose {
		if entry == nil || entry.version == nil || entry.version.Program.Id == id {
			return false
		}
	}
	return self.checkReadVault(ctx, scope.vaultId) == nil
}

// Reads each program's newest verified version, in program-id order.
func (self *ProgramStore) List(ctx context.Context) ([]*ProgramVersion, error) {
	scope, newest, _, err := self.versions(ctx, nil)
	if err != nil {
		return nil, err
	}
	versions := programVersionsInOrder(newest)
	if err := self.checkReadVault(ctx, scope.vaultId); err != nil {
		return nil, err
	}
	return versions, nil
}

// Reads the complete verified definition view of the current member's vault at the local reader's revision. A sync
// that began or moved the revision once the view was read (one marks the log incomplete as it reads) leaves this read
// a *programReadCrossed, which reads as ErrProgramVaultUnavailable: read it again, and its sync waits that one out.
func (self *ProgramStore) DefinitionSnapshot(ctx context.Context) (*ProgramDefinitionSnapshot, error) {
	var view programDefinitionView
	scope, history, err := self.syncedProgramHistory(ctx, &view)
	if err != nil {
		return nil, err
	}
	if view.log == nil || len(history.unavailable) != 0 {
		return nil, ErrProgramVaultUnavailable
	}
	newest, _ := history.checkedPrograms(nil)
	snapshot := &ProgramDefinitionSnapshot{
		Versions: programVersionsInOrder(newest),
		Cursor:   ProgramDefinitionCursor{storeId: self.definitionStoreId, scope: scope, revision: view.revision},
		history:  history,
	}
	reader := self.record.Reader()
	reader.stateLock.Lock()
	current := reader.logs[scope.vaultId]
	sameView := current != nil && current == view.log && current.complete && current.searchRevision == view.revision
	reader.stateLock.Unlock()
	if !sameView {
		return nil, &programReadCrossed{}
	}
	if current, err := self.readableVaultScope(); err != nil || current != scope {
		return nil, ErrProgramVaultUnavailable
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return snapshot, nil
}

// DefinitionSnapshot for a person's act or page. A read that another sync crossed found nothing wrong with their
// programs, so it is made again, tryMaxCount reads in all: its own sync waits that one out.
func (self *ProgramStore) definitions(ctx context.Context, tryMaxCount int) (*ProgramDefinitionSnapshot, error) {
	for try := 1; ; try++ {
		view, err := self.DefinitionSnapshot(ctx)
		if err == nil || !errors.As(err, new(*programReadCrossed)) || tryMaxCount <= try {
			return view, err
		}
	}
}

// Orders the selected versions as the native definition list exposes them.
func programVersionsInOrder(newest map[Id]*ProgramVersion) []*ProgramVersion {
	versions := make([]*ProgramVersion, 0, len(newest))
	for _, id := range slices.SortedFunc(maps.Keys(newest), Id.Cmp) {
		versions = append(versions, newest[id])
	}
	return versions
}

// Subscribes to changes of the current vault. The listener can read the new view and remove itself. The returned
// function ends the subscription. Register again after changing the record's stream binding.
func (self *ProgramStore) AddListener(listener func()) (func(), error) {
	if listener == nil {
		return nil, fmt.Errorf("%w: no listener", ErrProgramInvalid)
	}
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	changed := make(chan struct{}, 1)
	stopped := make(chan struct{})
	remove := self.record.writer.boundStreams().Subscribe(vaultId, func(Id) {
		select {
		case <-stopped:
		case changed <- struct{}{}:
		default:
		}
	})
	go func() {
		for {
			select {
			case <-stopped:
				return
			case <-changed:
				select {
				case <-stopped:
					return
				default:
				}
				if current, err := self.readableVault(); err == nil && current == vaultId {
					listener()
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopped)
			remove()
		})
	}, nil
}

// Resolves the member's own vault and checks its current read rights.
func (self *ProgramStore) readableVault() (Id, error) {
	scope, err := self.readableVaultScope()
	return scope.vaultId, err
}

// Holds the member and vault selected by one authorization view.
type programVaultScope struct {
	memberId Id
	vaultId  Id
}

// An attended launch is the sponsor's own untagged person device.
// Neither a container, another sponsor nor a sibling enclave qualifies.
func (self programVaultScope) permitsEntry(auth RecordAuthView, peer Id) bool {
	if auth == nil || peer == (Id{}) || self.memberId == (Id{}) || self.vaultId == (Id{}) {
		return false
	}
	member, ok := auth.Member(peer)
	if !ok || member != self.memberId {
		return false
	}
	vault, ok := auth.Vault(member)
	return ok && vault == self.vaultId && auth.Consented(vault, peer) && auth.Reads(vault, peer)
}

// Samples current membership, ownership, vault consent and read permission together.
func (self *ProgramStore) readableVaultScope() (programVaultScope, error) {
	writer := self.record.writer
	auth := writer.auth()
	memberId, member := auth.Member(writer.sidecarId)
	if !member && self.scheduleReader != (Id{}) && self.scheduleReader == writer.sidecarId {
		if owner, vault, ok := recordProgramRunnerVault(auth, self.scheduleReader); ok {
			return programVaultScope{memberId: owner, vaultId: vault}, nil
		}
	}
	if member {
		vaultId, ok := auth.Vault(memberId)
		if ok && !recordIsTeamLog(auth, vaultId) && auth.Consented(vaultId, writer.sidecarId) && auth.Reads(vaultId, writer.sidecarId) {
			return programVaultScope{memberId: memberId, vaultId: vaultId}, nil
		}
	}
	return programVaultScope{}, recordVaultWaiting(auth, writer.sidecarId, ErrProgramVaultUnavailable)
}

// Checks the original vault and the caller's context after the read result has been assembled.
func (self *ProgramStore) checkReadVault(ctx context.Context, vaultId Id) error {
	if current, err := self.readableVault(); err != nil || current != vaultId {
		return ErrProgramVaultUnavailable
	}
	return ctx.Err()
}

// Captures and syncs the current vault, then selects the newest version of each linked program in it, apart from the
// programs whose newest was not checked.
func (self *ProgramStore) versions(ctx context.Context, id *Id) (programVaultScope, map[Id]*ProgramVersion, map[Id]*ProgramUncheckedVersion, error) {
	scope, history, err := self.syncedProgramHistory(ctx, nil)
	if err != nil {
		return programVaultScope{}, nil, nil, err
	}
	if id != nil && history.unavailable[*id] {
		return programVaultScope{}, nil, nil, ErrProgramStandingHistoryUnproved
	}
	newest, unchecked := history.checkedPrograms(id)
	return scope, newest, unchecked, nil
}

// The newest version of each linked program, or of id alone, apart from the programs whose newest was not checked, and
// those.
func (history programHistory) checkedPrograms(id *Id) (map[Id]*ProgramVersion, map[Id]*ProgramUncheckedVersion) {
	lineage := programVersionLineage(history)
	newest := history.latestProgramVersions(lineage, id)
	unchecked := history.uncheckedPrograms(lineage)
	for programId := range unchecked {
		delete(newest, programId)
	}
	return newest, unchecked
}

// The history of the member's readable vault, synced first.
func (self *ProgramStore) syncedProgramHistory(ctx context.Context, view *programDefinitionView) (programVaultScope, programHistory, error) {
	scope, err := self.readableVaultScope()
	if err != nil {
		return programVaultScope{}, programHistory{}, err
	}
	history, _, err := self.syncProgramHistory(ctx, scope.vaultId, nil, view)
	if err != nil {
		return programVaultScope{}, programHistory{}, err
	}
	if current, err := self.readableVaultScope(); err != nil || current.vaultId != scope.vaultId ||
		(view != nil && current.memberId != scope.memberId) {
		return programVaultScope{}, programHistory{}, ErrProgramVaultUnavailable
	}
	return scope, history, nil
}

// Readers and the import writer precondition select the same winning
// signed entry under the per-writer sequence and push-time rules.
func (history programHistory) latestProgramVersions(lineage map[Id]*programHistoryEntry, id *Id) map[Id]*ProgramVersion {
	byWriter := map[Id]map[Id]*ProgramVersion{}
	for _, entry := range lineage {
		version := entry.version
		programId := version.Program.Id
		if history.unavailable[programId] || id != nil && programId != *id {
			continue
		}
		if byWriter[programId] == nil {
			byWriter[programId] = map[Id]*ProgramVersion{}
		}
		versions := byWriter[programId]
		if held := versions[version.WriterSidecarId]; held == nil || held.Seq < version.Seq {
			versions[version.WriterSidecarId] = version
		}
	}
	// Each writer's newest by sequence represents that writer. Across writers the latest signed push wins, then
	// the higher writer id (RECORD.md §5.5).
	newest := make(map[Id]*ProgramVersion, len(byWriter))
	for programId, versions := range byWriter {
		for _, version := range versions {
			held := newest[programId]
			if held == nil || held.PushTimeMillis < version.PushTimeMillis ||
				(held.PushTimeMillis == version.PushTimeMillis && held.WriterSidecarId.Cmp(version.WriterSidecarId) < 0) {
				newest[programId] = version
			}
		}
	}
	return newest
}

// A verified definition, or the signed header that remains after its body has been erased or expired.
type programHistoryEntry struct {
	ref            RecordContentRef
	writer         Id
	seq            uint64
	pushTimeMillis int64
	pending        bool
	source         RecordSource
	version        *ProgramVersion
	replaces       *Id
	content        *protocol.ContentRef
	// Its writer's right was not judged (record_unchecked.go).
	unchecked bool
}

// The entries and gaps used to select a program's first definition and its proved versions.
type programHistory struct {
	unavailable map[Id]bool
	entries     map[Id]*programHistoryEntry
	// A gap in verified history or an existing erasure can leave this predecessor unavailable.
	missing map[Id]bool
	// The writer can append at the head captured for this audit.
	journalProved bool
	// An existing reader pin anchors the journal past a gap. Only a committed program can be edited there.
	journalPinned bool
	// Versions whose writer's right was not judged and that no judged one goes back to: none is among entries. The
	// newest of a program, where nothing later is judged, keeps the program from starting in any text.
	loose []*programHistoryEntry
}

// The reader log and revision sampled with a complete definition history.
type programDefinitionView struct {
	log      *recordReadLog
	revision uint64
}

// Reads program entries and completeness atomically. A verified disposition, including an erasure or fork, takes
// precedence over a journal copy captured before the sync. A definition view additionally requires pinned linkage.
func (self *ProgramStore) readProgramHistory(ctx context.Context, vaultId Id, pending *programJournal, view *programDefinitionView) (
	programHistory, bool, error) {
	return self.programHistoryIn(ctx, vaultId, pending, view, self.record.Reader().viewPinned)
}

// readProgramHistory of what a sync of its own reads.
func (self *ProgramStore) syncProgramHistory(ctx context.Context, vaultId Id, pending *programJournal, view *programDefinitionView) (
	programHistory, bool, error) {
	return self.programHistoryIn(ctx, vaultId, pending, view, self.record.Reader().syncPinned)
}

// readProgramHistory over the view that read takes of the vault.
func (self *ProgramStore) programHistoryIn(ctx context.Context, vaultId Id, pending *programJournal, view *programDefinitionView,
	read func(ctx context.Context, logId Id, view func(log *recordReadLog, pins *recordPins)) error) (programHistory, bool, error) {
	history := programHistory{entries: map[Id]*programHistoryEntry{}}
	// Only a verified prefix can admit a health transition. Keep the
	// immutable authorization snapshot separate from the reader lock.
	var auth RecordAuthView
	if self.record.writer != nil {
		auth = self.record.writer.auth()
	}
	var unreadable []*RecordReadEntry
	complete := false
	err := read(ctx, vaultId, func(log *recordReadLog, pins *recordPins) {
		mayHaveMissingEntries := true
		if log != nil {
			complete = log.complete
			mayHaveMissingEntries = !complete
			for _, chain := range log.writerChains {
				if chain.head < uint64(len(chain.seqLeafs)) {
					mayHaveMissingEntries = true
					break
				}
			}
			if log.pinIndex != nil {
				mayHaveMissingEntries = mayHaveMissingEntries || log.pinIndex.retainedGap
			} else if pins != nil && !mayHaveMissingEntries {
				for writer, pin := range pins.writerHeads {
					if chain := log.writerChains[writer]; chain == nil || chain.head < pin.Seq {
						mayHaveMissingEntries = true
						break
					}
				}
			}
			if view != nil && (mayHaveMissingEntries || !programDefinitionChainsComplete(log, pins)) {
				return
			}
			for _, entry := range log.shownWithLock() {
				if !programScheduleHasHeader(entry) {
					complete = false
					clear(history.entries)
					return
				}
				if entry.Kind() != RecordKindProgram {
					continue
				}
				if entry.Right != RecordEntryRightJudged {
					if view != nil && entry.State.BodyAway() {
						return
					}
					if version := self.programHistoryEntry(entry, false); version != nil && entry.State != RecordEntryForked {
						version.unchecked = true
						history.loose = append(history.loose, version)
					}
					continue
				}
				if view != nil && !entry.State.KeyGone() && (entry.State.BodyAway() || entry.BodyInvalid || entry.BodyGeneric) {
					return
				}
				id := entry.EntryId
				writer := recordIdOf(entry.Header.Header.GetWriterSidecarId())
				chain := log.writerChains[writer]
				_, seen := history.entries[id]
				if seen || entry.State == RecordEntryForked || chain != nil && chain.forkedLeafs[entry.Leaf] {
					history.entries[id] = nil
				} else {
					history.entries[id] = self.programHistoryEntry(entry, false)
				}
				if history.entries[id] == nil && (len(entry.Header.Header.GetContent()) != 0 || templateHealthPresent(entry)) {
					unreadable = append(unreadable, entry)
				}
			}
			if view != nil {
				*view = programDefinitionView{log: log, revision: log.searchRevision}
			}
		}
		if pending != nil {
			history.journalProved = history.addJournal(log, self.record.writer.sidecarId, pending)
		}
		history.takeLine()
		for _, entry := range history.entries {
			if entry == nil || entry.replaces == nil {
				continue
			}
			id := *entry.replaces
			if _, seen := history.entries[id]; !seen && (mayHaveMissingEntries || log != nil && log.erasedEntryIds[id]) {
				if history.missing == nil {
					history.missing = make(map[Id]bool)
				}
				history.missing[id] = true
			}
		}
		if log != nil && len(history.missing) != 0 {
			for _, entry := range log.ordered {
				delete(history.missing, entry.EntryId)
			}
		}
		for _, entry := range unreadable {
			history.blockUnknownHealth(entry)
		}
		// a journal entry or an unreadable one is no part of what the log's revision names
		proof, whole := programHealthProofOf(log, pins, auth, self.settings.TemplateMaxByteCount)
		whole = whole && len(unreadable) == 0 && (pending == nil || len(pending.entries) == 0)
		if whole && log.programHealth == proof {
			return
		}
		history.verifyHealth(log, pins, auth, &self.settings)
		if whole && len(history.unavailable) == 0 {
			log.programHealth = proof
		}
	})
	return history, complete, err
}

// Moves the unchecked versions a judged one goes back to from loose to entries.
func (self *programHistory) takeLine() {
	if len(self.loose) == 0 {
		return
	}
	versions := slices.Clone(self.loose)
	for _, entry := range self.entries {
		if entry != nil {
			versions = append(versions, entry)
		}
	}
	line, loose := recordVersionLines(versions, func(entry *programHistoryEntry) recordVersionLink {
		link := recordVersionLink{entryId: entry.ref.EntryId, unchecked: entry.unchecked}
		if entry.replaces != nil {
			link.replaces = *entry.replaces
		}
		return link
	})
	for _, entry := range line {
		if _, seen := self.entries[entry.ref.EntryId]; !seen {
			self.entries[entry.ref.EntryId] = entry
		} else if entry.unchecked {
			// its id is one that did not read
			loose = append(loose, entry)
		}
	}
	self.loose = loose
}

// Takes the loose version under id and those it goes back to for the line, since a person's own next version replaces
// it. False where there is none, or it carries what a runner saw of its template, which only a judged line proves.
func (self *programHistory) takeLoose(id Id) bool {
	taken := map[Id]*programHistoryEntry{}
	for {
		index := slices.IndexFunc(self.loose, func(entry *programHistoryEntry) bool { return entry.ref.EntryId == id })
		if index < 0 || taken[id] != nil || self.entries[id] != nil {
			break
		}
		entry := self.loose[index]
		if entry.version != nil && entry.version.health != nil {
			return false
		}
		taken[id] = entry
		if entry.replaces == nil {
			break
		}
		id = *entry.replaces
	}
	maps.Copy(self.entries, taken)
	self.loose = slices.DeleteFunc(self.loose, func(entry *programHistoryEntry) bool { return taken[entry.ref.EntryId] == entry })
	return len(taken) != 0
}

// The programs an unchecked version keeps from starting, by id: those whose newest text in lineage is one, and those with
// a loose one that a person has not saved since. A runner's note of a template's checks is no person's act.
func (self *programHistory) uncheckedPrograms(lineage map[Id]*programHistoryEntry) map[Id]*ProgramUncheckedVersion {
	judged := map[Id]*programHistoryEntry{}
	personMillis := map[Id]int64{}
	for id, entry := range lineage {
		if entry.unchecked {
			continue
		}
		judged[id] = entry
		if entry.source == RecordSourceApprover {
			programId := entry.version.Program.Id
			personMillis[programId] = max(personMillis[programId], entry.pushTimeMillis)
		}
	}
	if len(judged) == len(lineage) && len(self.loose) == 0 {
		return nil
	}
	stopped := map[Id]*ProgramUncheckedVersion{}
	hold := func(version *ProgramVersion) {
		id := version.Program.Id
		if held := stopped[id]; held == nil {
			stopped[id] = &ProgramUncheckedVersion{Unchecked: version}
		} else if cmp.Or(cmp.Compare(held.Unchecked.PushTimeMillis, version.PushTimeMillis),
			held.Unchecked.EntryId.Cmp(version.EntryId)) < 0 {
			held.Unchecked = version
		}
	}
	for _, version := range self.latestProgramVersions(lineage, nil) {
		if judged[version.EntryId] == nil {
			hold(version)
		}
	}
	for _, entry := range self.loose {
		if entry.version != nil && !self.unavailable[entry.version.Program.Id] &&
			personMillis[entry.version.Program.Id] <= entry.pushTimeMillis {
			hold(entry.version)
		}
	}
	for id, version := range self.latestProgramVersions(judged, nil) {
		if held := stopped[id]; held != nil {
			held.Checked = version
		}
	}
	return stopped
}

// Rechecks the links through each writer's pinned head. Seeing all sequence numbers alone cannot prove their links.
// pins are the whole pins of log (viewPinned): beside an index, log.pins names this device alone.
func programDefinitionChainsComplete(log *recordReadLog, pins *recordPins) bool {
	if pins == nil {
		return false
	}
	for writerId, chain := range log.writerChains {
		if len(chain.forkedLeafs) != 0 {
			return false
		}
		head := programVerifiedHead(log, chain, RecordChainHead{})
		if head.Seq != uint64(len(chain.seqLeafs)) || len(chain.unjudged) == 0 && pins.writerHeads[writerId] != head {
			return false
		}
	}
	return true
}

// Extends the verified writer chain in journal order. A gap or fork cannot vouch for a later pending record,
// even when the records across that gap or fork are of other kinds. Reports whether it reaches the writer's head.
func (self *programHistory) addJournal(log *recordReadLog, writer Id, journal *programJournal) bool {
	var chain *recordReadChain
	var head RecordChainHead
	var pin RecordChainHead
	var highest uint64
	pinMatches := true
	if log != nil {
		chain = log.writerChains[writer]
		if chain != nil {
			head = programVerifiedHead(log, chain, head)
			highest = chain.highest()
		}
		if log.pins != nil {
			pin = log.pins.writerHeads[writer]
			// A still-live verified leaf can confirm the reader's prior contiguous head even after BASE removed
			// earlier files. The pin can anchor the writer's journal without supplying a program definition.
			if chain != nil && programLivePinAgrees(log, chain, head, pin) {
				head = programVerifiedHead(log, chain, pin)
				self.journalPinned = true
			}
			pinMatches = pin.Seq == 0
		}
	}
	for _, link := range journal.entries {
		forked := false
		if chain != nil {
			leaf, held := chain.seqLeafs[link.head.Seq]
			forked = held && leaf != link.head.Leaf || chain.forkedLeafs[link.head.Leaf] || chain.forkedLeafs[link.previous] ||
				chain.forksUpTo(link.head.Seq)
		}
		extends := !forked && head.Seq == link.head.Seq-1 && head.Leaf == link.previous
		if extends {
			head = link.head
			if head.Seq == pin.Seq {
				pinMatches = head == pin
			}
			if chain != nil {
				head = programVerifiedHead(log, chain, head)
			}
		}
		// A pin can anchor the writer's append position after BASE. An edit in that case uses only
		// committed program entries at every step of its definition's lineage.
		entry := link.program
		if entry == nil || self.journalPinned {
			continue
		}
		id := entry.ref.EntryId
		if _, seen := self.entries[id]; seen || log != nil && log.erasedEntryIds[id] {
			continue
		}
		if !extends {
			entry = nil
		}
		self.entries[id] = entry
	}
	if !pinMatches && chain != nil && pin.Seq <= head.Seq {
		pinMatches = chain.seqLeafs[pin.Seq] == pin.Leaf
	}
	return pinMatches && highest <= head.Seq && head == journal.head && (chain == nil || !chain.forksUpTo(head.Seq))
}

// Only an exact digest can extend a verified chain. A short slice would
// panic on conversion and a longer one could conceal a changed link.
func programChainHeader(entry *RecordReadEntry) bool {
	return programScheduleHasHeader(entry) && len(entry.Header.Header.GetPrevSha256()) == sha256.Size
}

// Checks the pin against the remaining writer headers. A missing file can explain a hole, but the exact pinned
// leaf must survive, the chain must not fork at or below it, and every retained adjacent pair must still link,
// including pairs that arrived out of order.
func programLivePinAgrees(log *recordReadLog, chain *recordReadChain, head RecordChainHead, pin RecordChainHead) bool {
	if pin.Seq <= head.Seq || chain.seqLeafs[pin.Seq] != pin.Leaf || chain.forkedLeafs[pin.Leaf] || chain.forksUpTo(pin.Seq) {
		return false
	}
	if _, held := chain.seqLeafs[head.Seq+1]; held {
		// This is a known link that the ordinary walk could not follow.
		return false
	}
	entry := log.leafEntries[pin.Leaf]
	if !programChainHeader(entry) || entry.State != RecordEntryLive {
		return false
	}
	for seq, leaf := range chain.seqLeafs {
		if seq <= head.Seq || pin.Seq < seq {
			continue
		}
		entry := log.leafEntries[leaf]
		if !programChainHeader(entry) || entry.State == RecordEntryForked || chain.forkedLeafs[leaf] {
			return false
		}
		previous := [sha256.Size]byte(entry.Header.Header.GetPrevSha256())
		if known, held := chain.seqLeafs[seq-1]; chain.forkedLeafs[previous] || held && previous != known {
			return false
		}
	}
	return true
}

// Follows each available verified header from head, rechecking its link even when the reader saw it before
// its predecessor. This can continue from a surviving pin past BASE or a journal entry that landed during the read.
func programVerifiedHead(log *recordReadLog, chain *recordReadChain, head RecordChainHead) RecordChainHead {
	for seq := head.Seq + 1; seq != 0; seq++ {
		leaf, held := chain.seqLeafs[seq]
		entry := log.leafEntries[leaf]
		if !held || chain.forkedLeafs[leaf] || chain.forkedLeafs[head.Leaf] || !programChainHeader(entry) || entry.State == RecordEntryForked ||
			[sha256.Size]byte(entry.Header.Header.GetPrevSha256()) != head.Leaf {
			break
		}
		head = RecordChainHead{Seq: seq, Leaf: leaf}
	}
	return head
}

// Matches a live version's predecessor to its signed content reference. An erased entry has only the signed
// reference. Older body-only links still work when the predecessor's definition is readable.
func (self *ProgramStore) programHistoryEntry(entry *RecordReadEntry, pending bool) *programHistoryEntry {
	header := entry.Header.Header
	commitment := header.GetBodyCommitment()
	if len(commitment) != sha256.Size || !bytes.Equal(header.GetLogId(), entry.LogId[:]) ||
		!bytes.Equal(header.GetEntryId(), entry.EntryId[:]) {
		return nil
	}
	source := RecordSource(header.GetSource())
	if source != RecordSourceObserved && source != RecordSourceApprover {
		return nil
	}
	candidate := &programHistoryEntry{
		ref:    RecordContentRef{LogId: entry.LogId, EntryId: entry.EntryId, Commitment: [sha256.Size]byte(commitment)},
		writer: recordIdOf(header.GetWriterSidecarId()), seq: header.GetSeq(),
		pushTimeMillis: entry.PushTimeMillis, pending: pending, source: source,
	}
	// a redacted entry whose replacement went as well reads as an erased one
	redacted := entry.State == RecordEntryRedacted && len(entry.Body) != 0
	if redacted || !entry.State.KeyGone() {
		version, err := programVersionOf(entry, &self.settings)
		if err != nil || redacted && !programShown(version) {
			return nil
		}
		candidate.version = version
		candidate.replaces = version.Replaces
	}
	if refs := header.GetContent(); len(refs) != 0 {
		if len(refs) != 1 || source != RecordSourceApprover && (candidate.version == nil || candidate.version.health == nil) {
			return nil
		}
		ref := refs[0]
		id, err := IdFromBytes(ref.GetObjectId())
		if err != nil || id == (Id{}) || !bytes.Equal(ref.GetRepoId(), entry.LogId[:]) ||
			len(ref.GetCommitment()) != sha256.Size {
			return nil
		}
		if candidate.version != nil && (candidate.replaces == nil || *candidate.replaces != id) {
			return nil
		}
		candidate.replaces = &id
		candidate.content = ref
	}
	if candidate.version != nil && candidate.version.health != nil &&
		(candidate.content == nil || source == RecordSourceObserved && !recordProgramRunnerHeader(entry.Header)) {
		return nil
	}
	return candidate
}

// Finds the fully verified descendants of each unambiguous first definition.
func programVersionLineage(history programHistory) map[Id]*programHistoryEntry {
	type path struct {
		entry   *programHistoryEntry
		root    *programHistoryEntry
		program *Program
		kind    ProgramKind
		proved  bool
	}
	children := map[Id][]*programHistoryEntry{}
	queue := []path{}
	for _, entry := range history.entries {
		if entry == nil {
			continue
		}
		if entry.replaces == nil {
			first := path{entry: entry, root: entry, proved: entry.version != nil}
			if !first.proved && entry.source == RecordSourceApprover {
				// An erased approver body may have carried a legacy predecessor.
				first.root = nil
			}
			queue = append(queue, first)
			continue
		}
		parent := history.entries[*entry.replaces]
		if parent == nil {
			if history.missing[*entry.replaces] {
				queue = append(queue, path{entry: entry})
			}
			continue
		}
		if parent.writer == entry.writer && parent.seq >= entry.seq {
			continue
		}
		if entry.content != nil && !bytes.Equal(entry.content.GetCommitment(), parent.ref.Commitment[:]) {
			continue
		}
		children[parent.ref.EntryId] = append(children[parent.ref.EntryId], entry)
	}

	type writerProgram struct {
		programId Id
		writerId  Id
	}
	firstByWriter := map[writerProgram]*programHistoryEntry{}
	reachable := map[Id]path{}
	for len(queue) != 0 {
		step := queue[0]
		queue[0] = path{}
		queue = queue[1:]
		step.proved = step.proved && step.entry.version != nil
		var kind ProgramKind
		if step.entry.source == RecordSourceObserved && step.entry.replaces == nil {
			// An initial observation remains limited to a Prompt.
			kind = ProgramKindPrompt
		} else if step.entry.version != nil {
			kind = step.entry.version.Program.Kind
		}
		if kind != "" {
			if step.kind != "" && step.kind != kind {
				continue
			}
			step.kind = kind
		}
		if version := step.entry.version; version != nil {
			program := version.Program
			if step.program != nil && step.program.Id != program.Id {
				continue
			}
			if step.proved && program.Kind == ProgramKindImport {
				if step.program == nil {
					if program.Import == nil || program.Import.Removed || program.Import.Fields.UpdateOf != "" {
						continue
					}
				} else if !validImportTransition(step.program.Import, program.Import) {
					continue
				}
			}
			step.program = program
			reachable[version.EntryId] = step
			if step.proved {
				key := writerProgram{programId: program.Id, writerId: step.root.writer}
				if held := firstByWriter[key]; held == nil || step.root.seq < held.seq {
					firstByWriter[key] = step.root
				}
			}
		}
		for _, child := range children[step.entry.ref.EntryId] {
			queue = append(queue, path{entry: child, root: step.root, program: step.program, kind: step.kind, proved: step.proved})
		}
	}
	roots := map[Id]*programHistoryEntry{}
	for key, version := range firstByWriter {
		id := key.programId
		if root := roots[id]; root == nil || programRootBefore(version, root) {
			roots[id] = version
		}
	}
	// A possible earlier root prevents the apparent first definition from taking over its program.
	for _, step := range reachable {
		id := step.program.Id
		chosen := roots[id]
		if step.proved || chosen == nil || step.root == chosen {
			continue
		}
		if step.root == nil {
			delete(roots, id)
			continue
		}
		earlier := firstByWriter[writerProgram{programId: id, writerId: step.root.writer}]
		if earlier != nil && earlier.seq < step.root.seq {
			continue
		}
		if step.root.writer == chosen.writer || programRootBefore(step.root, chosen) {
			delete(roots, id)
		}
	}
	linked := make(map[Id]*programHistoryEntry, len(reachable))
	for id, step := range reachable {
		if step.proved && roots[step.program.Id] == step.root {
			linked[id] = step.entry
		}
	}
	return linked
}

// Orders different writers' first versions by their effective publication order.
func programRootBefore(a *programHistoryEntry, b *programHistoryEntry) bool {
	if a.pending != b.pending {
		return !a.pending
	}
	if a.pushTimeMillis != b.pushTimeMillis {
		return a.pushTimeMillis < b.pushTimeMillis
	}
	return a.writer.Cmp(b.writer) < 0
}

// Encodes a validated definition, including the manifest digest and the predecessor's entry id.
func programBodyOf(program *Program, replaces *Id, settings *ProgramSettings) (*protocol.ProgramBody, error) {
	work, err := programWorkBytes(program, settings)
	if err != nil {
		return nil, err
	}
	hash, err := programManifestSha256WithWork(program, work)
	if err != nil {
		return nil, err
	}
	body := &protocol.ProgramBody{
		ProgramId: program.Id.Bytes(), Kind: programKindNumber(program.Kind), Name: program.Name,
		Description: program.Description, Source: program.Source, Entry: program.Entry, Trusted: program.Trusted,
		Favorite: program.Favorite, ManifestSha256: hash[:], WorkJson: work, StartingPrompt: program.startingPrompt,
		DeadlineSeconds:        uint64(program.Deadline / time.Second),
		ItemDeadlineSeconds:    uint64(program.ItemDeadline / time.Second),
		QuestionTimeoutSeconds: uint64(program.QuestionTimeout / time.Second),
	}
	body.ImportJson, err = program.importBytes()
	if err != nil {
		return nil, err
	}
	body.TemplateJson, err = program.templateBytes(settings)
	if err != nil {
		return nil, err
	}
	if replaces != nil {
		body.Replaces = replaces.Bytes()
	}
	if program.Parent != nil {
		body.Parent = program.Parent.Bytes()
	}
	for _, agent := range program.Agents {
		definition, err := programAgentSpecOf(agent.Spec)
		if err != nil {
			return nil, err
		}
		spec, err := programCanonicalJson(definition)
		if err != nil {
			return nil, err
		}
		body.Agents = append(body.Agents, &protocol.ProgramAgentBody{SpecJson: spec, Role: agent.Role, PlanModelPicked: agent.planModelPicked})
	}
	for _, edge := range program.Edges {
		body.Edges = append(body.Edges, &protocol.ProgramEdgeBody{From: edge.From, To: edge.To, Kind: edge.Kind})
	}
	for _, input := range program.Inputs {
		body.Inputs = append(body.Inputs, &protocol.ProgramInputBody{Name: input.Name, Kind: input.Kind, Prompt: input.Prompt})
	}
	return body, nil
}

// Check these optional members on the exact stored wire bytes.
const (
	programWorkField           = 15
	programTemplateField       = 16
	programImportField         = 17
	programStartingPromptField = 18
	programHealthField         = 21
	programQuestionField       = 22
)

// Checks presence, type and cardinality on the stored bytes before protobuf can merge a known field: a repeated
// field would otherwise merge to its last value, and an empty one would read as absent.
func programStoredWorkPresent(stored []byte, settings *ProgramSettings) (bool, error) {
	present, prompt := false, false
	hasTemplate, hasHealth := false, false
	hasImport := false
	hasDeadline, hasQuestion := false, false
	for len(stored) != 0 {
		number, wireType, size := protowire.ConsumeField(stored)
		if size < 0 {
			return false, ErrProgramInvalid
		}
		if number == programStartingPromptField {
			if prompt || wireType != protowire.BytesType {
				return false, ErrProgramInvalid
			}
			_, _, tagSize := protowire.ConsumeTag(stored)
			value, _ := protowire.ConsumeBytes(stored[tagSize:size])
			if len(value) == 0 || settings.RunInputMaxByteCount < len(value) {
				return false, ErrProgramInvalid
			}
			prompt = true
		}
		if number == programImportField {
			if hasImport || hasTemplate || hasHealth || wireType != protowire.BytesType {
				return false, ErrProgramInvalid
			}
			_, _, tagSize := protowire.ConsumeTag(stored)
			definition, _ := protowire.ConsumeBytes(stored[tagSize:size])
			if len(definition) == 0 || int64(len(definition)) > settings.ExpandedMaxByteCount {
				return false, ErrProgramInvalid
			}
			hasImport = true
		}
		if number == programHealthField {
			if hasHealth || hasImport || wireType != protowire.BytesType {
				return false, ErrProgramInvalid
			}
			_, _, tagSize := protowire.ConsumeTag(stored)
			value, _ := protowire.ConsumeBytes(stored[tagSize:size])
			if len(value) == 0 || len(value) > settings.TemplateMaxByteCount {
				return false, ErrProgramInvalid
			}
			hasHealth = true
		}
		if number == programTemplateField {
			if hasTemplate || hasImport || wireType != protowire.BytesType {
				return false, ErrProgramInvalid
			}
			_, _, tagSize := protowire.ConsumeTag(stored)
			definition, _ := protowire.ConsumeBytes(stored[tagSize:size])
			if len(definition) == 0 || len(definition) > settings.TemplateMaxByteCount {
				return false, ErrProgramInvalid
			}
			hasTemplate = true
		}
		if number == 19 || number == 20 || number == programQuestionField {
			// one window a program, and its questions' wait beside it
			held := &hasDeadline
			if number == programQuestionField {
				held = &hasQuestion
			}
			if *held || wireType != protowire.VarintType {
				return false, ErrProgramInvalid
			}
			_, _, tagSize := protowire.ConsumeTag(stored)
			seconds, n := protowire.ConsumeVarint(stored[tagSize:size])
			if seconds == 0 || tagSize != protowire.SizeTag(number) || n != protowire.SizeVarint(seconds) {
				return false, ErrProgramInvalid
			}
			*held = true
		}
		if number == programWorkField {
			if present || wireType != protowire.BytesType {
				return false, ErrProgramInvalid
			}
			_, _, tagSize := protowire.ConsumeTag(stored)
			work, _ := protowire.ConsumeBytes(stored[tagSize:size])
			if len(work) == 0 || settings.DeclaredWorkMaxByteCount < len(work) {
				return false, ErrProgramInvalid
			}
			present = true
		}
		stored = stored[size:]
	}
	return present, nil
}

// Reads a program version and its verified record provenance.
func programVersionOf(entry *RecordReadEntry, settings *ProgramSettings) (*ProgramVersion, error) {
	if entry.BodyInvalid {
		return nil, ErrProgramInvalid
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	hasWork, err := programStoredWorkPresent(entry.Body, settings)
	body := &protocol.ProgramBody{}
	if err != nil || proto.Unmarshal(entry.Body, body) != nil || protoMessageHoldsUnknown(body.ProtoReflect()) {
		return nil, ErrProgramInvalid
	}
	header := entry.Header.Header
	source := RecordSource(header.GetSource())
	switch source {
	case RecordSourceObserved:
		if body.GetKind() == programKindNumber(ProgramKindTemplate) {
			if len(body.GetTemplateHealthJson()) == 0 || len(body.GetReplaces()) != len(Id{}) {
				return nil, ErrProgramInvalid
			}
		} else if slices.ContainsFunc(body.GetAgents(), func(agent *protocol.ProgramAgentBody) bool { return agent.GetPlanModelPicked() }) || body.GetKind() != programKindNumber(ProgramKindPrompt) || len(body.GetReplaces()) != 0 || body.GetFavorite() ||
			hasWork || body.GetDeadlineSeconds() != 0 || body.GetItemDeadlineSeconds() != 0 || body.GetQuestionTimeoutSeconds() != 0 {
			return nil, ErrProgramInvalid
		}
	case RecordSourceApprover:
	default:
		return nil, ErrProgramInvalid
	}
	program, err := programFromBody(body, settings)
	if err != nil {
		return nil, err
	}
	// A check observation must replay the owner's complete installed version,
	// including the existing reviewer, before history can admit it. A prompt
	// observation can never choose its own reviewer.
	if source == RecordSourceObserved && program.Kind != ProgramKindTemplate && program.hasReviewerChoice() {
		return nil, ErrProgramInvalid
	}
	version := &ProgramVersion{
		Program: program, EntryId: entry.EntryId, WriterSidecarId: recordIdOf(header.GetWriterSidecarId()),
		Seq: header.GetSeq(), PushTimeMillis: entry.PushTimeMillis, Source: source,
	}
	if len(body.GetReplaces()) != 0 {
		replaces, err := IdFromBytes(body.GetReplaces())
		if err != nil || replaces == (Id{}) {
			return nil, ErrProgramInvalid
		}
		version.Replaces = &replaces
	}
	if raw := body.GetTemplateHealthJson(); raw != nil {
		version.health, err = readTemplateHealth(raw, program.Template, settings.TemplateMaxByteCount)
		if err != nil || version.health == nil || version.health.Observed == nil || version.Replaces == nil ||
			program.Kind != ProgramKindTemplate || program.Template == nil || program.Template.Selection == nil {
			return nil, ErrProgramInvalid
		}
		// No unknown or discarded member of the signed definition can be
		// silently changed when this version is replayed or edited.
		restored, err := programBodyOf(program, version.Replaces, settings)
		if err != nil {
			return nil, err
		}
		restored.TemplateHealthJson = raw
		if !proto.Equal(body, restored) {
			return nil, ErrProgramInvalid
		}
	}
	return version, nil
}

// Decodes a definition, enforcing settings and the stored manifest binding.
func programFromBody(body *protocol.ProgramBody, settings *ProgramSettings) (*Program, error) {
	program, err := programDefinitionOf(body, settings)
	if err != nil {
		return nil, err
	}
	hash, err := programManifestSha256WithWork(program, body.GetWorkJson())
	if err != nil || !bytes.Equal(hash[:], body.GetManifestSha256()) {
		return nil, ErrProgramInvalid
	}
	return program, nil
}

// Decodes a definition, enforcing settings but not the manifest digest beside it.
func programDefinitionOf(body *protocol.ProgramBody, settings *ProgramSettings) (*Program, error) {
	if len(body.GetAgents()) > settings.AgentMaxCount || len(body.GetEdges()) > settings.EdgeMaxCount ||
		len(body.GetInputs()) > settings.InputMaxCount {
		return nil, ErrProgramInvalid
	}
	id, err := IdFromBytes(body.GetProgramId())
	if err != nil {
		return nil, ErrProgramInvalid
	}
	program := &Program{
		Id: id, Name: body.GetName(), Description: body.GetDescription(), Source: body.GetSource(), Entry: body.GetEntry(),
		Trusted: body.GetTrusted(), Favorite: body.GetFavorite(), startingPrompt: body.GetStartingPrompt(),
	}
	switch body.GetKind() {
	case 1:
		program.Kind = ProgramKindPrompt
	case 2:
		program.Kind = ProgramKindImported
	case 3:
		program.Kind = ProgramKindDerived
	case 4:
		program.Kind = ProgramKindTemplate
	case 5:
		program.Kind = ProgramKindImport
	default:
		return nil, ErrProgramInvalid
	}
	if raw := body.GetImportJson(); len(raw) != 0 {
		if int64(len(raw)) > settings.ExpandedMaxByteCount || json.Unmarshal(raw, &program.Import) != nil || program.Import == nil {
			return nil, ErrProgramInvalid
		}
		encoded, err := json.Marshal(program.Import)
		if err != nil {
			return nil, ErrProgramInvalid
		}
		canonical, err := CanonicalJson(encoded)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrProgramInvalid
		}
	}
	if raw := body.GetTemplateJson(); len(raw) > 0 {
		if len(raw) > settings.TemplateMaxByteCount || json.Unmarshal(raw, &program.Template) != nil || program.Template == nil {
			return nil, ErrProgramInvalid
		}
		canonical, err := programCanonicalJson(program.Template)
		if err != nil || !bytes.Equal(raw, canonical) {
			return nil, ErrProgramInvalid
		}
	}
	if len(body.GetParent()) != 0 {
		parent, err := IdFromBytes(body.GetParent())
		if err != nil {
			return nil, ErrProgramInvalid
		}
		program.Parent = &parent
	}
	for _, agent := range body.GetAgents() {
		raw := agent.GetSpecJson()
		var definition programAgentSpec
		if err := json.Unmarshal(raw, &definition); err != nil || definition.Tools == nil {
			return nil, ErrProgramInvalid
		}
		canonical, err := programCanonicalJson(definition)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrProgramInvalid
		}
		spec := HarnessAgentSpec{
			Hedge: definition.Hedge, Name: definition.Name, Model: definition.Model, Profile: definition.Profile,
			Task: definition.Task, SingleAttempt: definition.SingleAttempt, PlanFirst: definition.PlanFirst, Mentor: definition.Mentor, Fallback: definition.Fallback, Test: definition.Test, MentorLabelAcknowledged: definition.MentorLabelAcknowledged,
			Tools: definition.Tools, Budget: definition.Budget, Instructions: definition.Instructions, Reviewer: definition.Reviewer, ReviewerDisclosure: definition.ReviewerDisclosure,
		}
		if agent.GetPlanModelPicked() && !ProgramPlanModel(spec.Model) {
			return nil, ErrProgramInvalid
		}
		program.Agents = append(program.Agents, ProgramAgent{Spec: spec, Role: agent.GetRole(), planModelPicked: agent.GetPlanModelPicked()})
	}
	for _, edge := range body.GetEdges() {
		program.Edges = append(program.Edges, ProgramEdge{From: edge.GetFrom(), To: edge.GetTo(), Kind: edge.GetKind()})
	}
	for _, input := range body.GetInputs() {
		program.Inputs = append(program.Inputs, ProgramInput{Name: input.GetName(), Kind: input.GetKind(), Prompt: input.GetPrompt()})
	}
	// A stored declaration must already be in its one canonical form, so the body and the digest name the same bytes.
	work := body.GetWorkJson()
	if len(work) != 0 {
		plan, canonical, err := decodeProgramDeclaredWork(work, settings.declaredWorkSettings())
		if err != nil || !bytes.Equal(canonical, work) {
			return nil, ErrProgramInvalid
		}
		program.DeclaredWork = plan
	}
	if err := program.setDeadlineSeconds(body.GetDeadlineSeconds(), body.GetItemDeadlineSeconds(), body.GetQuestionTimeoutSeconds()); err != nil {
		return nil, err
	}
	if err := program.validateDefinition(settings); err != nil {
		return nil, err
	}
	return program, nil
}
