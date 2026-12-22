//go:build !ios_extension && !sidecar_http

// The restart rule (DESIGN-COMPUTE §27.6's first row, §27.7's inputs_unknown, §27.9's review; SAFE-M13-12; D-SAFE-9,
// Q-SAFE-10 (a), R2-06): a run's scores live in its memory alone, so after a restart, and on a device that continues or
// forks the run (§24.7), each input that tainted it is classified again from the record, and one the record does not
// hold as the model read it is unavailable, so the run no longer holds every input that tainted it and each later
// decision in it asks, inputs_unknown.
//
//	names      the record names the inputs (SafetyRestoreRecord.RunInputs): by default the run's newest auto_verdict
//	           entry, whose inputs are "what tainted the run, in run order" as its decision stood (§27.9); since that
//	           list says nothing of what the run read after it, the default never names every input, and the run asks.
//	           A source that names every untrusted item of a run from its session entries, HARN's and CTXH's, makes a
//	           run whose inputs are all held whole decidable again
//	reads      each named input read again from its session entry and part (ReadInput), the run's own or one of a run
//	           it continues or forks at any remove, by the stage-2 context entries (§24.7): whole, at its RFC 6901
//	           pointer in the entry's item or in the part the pointer names, held to the SHA-256 and size the model read;
//	           a web search's results, kept as a stub (CO-26), a part or a result kept by hash and size, a redaction, a
//	           mail message no reader here opens or erased since, and a node pruned, erased, withheld or dropped (§24.5,
//	           §24.9, §24.10) are unavailable, each named with its size and why; so is one whose text read again does not
//	           hash to what the model read, and one in an entry of a run outside that line
//	scores     an input read again is registered as the hook did (SafetyInputs.Register) and scored by the inputs'
//	           worker, off the turn's path, as the first time; nothing else stands in for a score: none kept in the run's
//	           file, and never another device's verdict entries (Q-SAFE-10's (a))
//	holds      only where the record names every input and every one reads again does the run hold them
//	           (SafetyInputs.Restored), its inherited taint, a continuation's or a fork's, then standing known
//	flags      run_flagged and the run's count live in its run file, which a restart keeps, apart from any score; a
//	           continuation or fork starts with its source's flag (session_continue_flag.go). Nothing here touches them
//
// SafetyReproducible is the review's and the digest's reading of one verdict entry (SAFE-M13-11): reproducible where
// the record holds every input as read, whole or by a mail reference whose message still stands, each opened and held
// to its SHA-256; recorded otherwise, naming each input it cannot show, its size and why.
//
// Nothing here leaves the device or reaches the agent (R-SAFE-4). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The record does not hold an input as the model read it: the error says why, ids and sizes only.
var ErrSafetyNotHeld = errors.New("the record does not hold the input as the model read it")

// One input that tainted a run, as the record names it (§27.9's AutoInput).
type SafetyRecordedInput struct {
	// Its session entry; nil where none holds it.
	EntryId *Id
	// RFC 6901: the part of its entry's item it was; empty for the whole item.
	Pointer string
	// Of the text as the model read it, and its size in bytes.
	Sha256    [sha256.Size]byte
	ByteCount int
	Held      SafetyInputHeld
}

// A name for the input in a reason: its entry, part and size, never its text.
func (self *SafetyRecordedInput) name() string {
	entry := "no session entry"
	if self.EntryId != nil {
		entry = "session entry " + self.EntryId.String()
	}
	pointer := self.Pointer
	if pointer == "" {
		pointer = "the whole item"
	}
	return fmt.Sprintf("the input of %d bytes in %s at %s", self.ByteCount, entry, pointer)
}

// The inputs a run's record names.
type SafetyRecordedInputs struct {
	// In run order.
	Inputs []*SafetyRecordedInput
	// Why the record does not name every input that tainted the run; empty where it does.
	Incomplete string
}

// What the restore and the review read of a run's record (see the file comment): SafetyVaultRecord, or a source
// HARN and CTXH give that names every untrusted item of a run.
type SafetyRestoreRecord interface {
	// The inputs that tainted runId, in run order, as its record names them.
	RunInputs(ctx context.Context, runId Id) (*SafetyRecordedInputs, error)
	// input's text as runId's model read it, read again from the record, held to nothing yet: ErrSafetyNotHeld, saying
	// why, where the record does not hold it so.
	ReadInput(ctx context.Context, runId Id, input *SafetyRecordedInput) (string, error)
}

// A verdict entry's input as the record names it.
func safetyRecordedInputOf(input *protocol.AutoInput) *SafetyRecordedInput {
	recorded := &SafetyRecordedInput{
		Pointer:   input.GetPointer(),
		ByteCount: int(min(input.GetSize(), uint64(math.MaxInt))),
		Held:      SafetyInputHeld(input.GetHeld()),
	}
	copy(recorded.Sha256[:], input.GetSha256())
	if entryId := input.GetEntryId(); len(entryId) == recordIdByteCount {
		id := recordIdOf(entryId)
		recorded.EntryId = &id
	}
	return recorded
}

// input read again through record and held to what the model read: its text, or ErrSafetyNotHeld saying why.
func safetyReadAgain(ctx context.Context, record SafetyRestoreRecord, runId Id, input *SafetyRecordedInput) (string, error) {
	text, err := record.ReadInput(ctx, runId, input)
	if err != nil {
		if !errors.Is(err, ErrSafetyNotHeld) {
			err = fmt.Errorf("%w: %s does not read: %v", ErrSafetyNotHeld, input.name(), err)
		}
		return "", err
	}
	if len(text) != input.ByteCount || sha256.Sum256([]byte(text)) != input.Sha256 {
		return "", fmt.Errorf("%w: %s read again differs from what the model read", ErrSafetyNotHeld, input.name())
	}
	return text, nil
}

// What builds a restore.
type SafetyRestoreArgs struct {
	Record SafetyRestoreRecord
	Inputs *SafetyInputs
	// The run store whose taint says whether a run needs restoring.
	Runs func() (*RunStore, error)
	Log  Logger
}

// The restart rule over one sidecar's runs (see the file comment).
type SafetyRestore struct {
	args *SafetyRestoreArgs
	log  Logger

	stateLock sync.Mutex
	// the runs a restore was made for in this process, each once
	restoredRunIds map[Id]bool
}

// The restore over args, which must name a record, the inputs and the run store.
func NewSafetyRestore(args *SafetyRestoreArgs) (*SafetyRestore, error) {
	if args == nil || args.Record == nil || args.Inputs == nil || args.Runs == nil {
		return nil, errors.New("a restore needs a record, the inputs and the run store")
	}
	return &SafetyRestore{args: args, log: loggerOrDefault(args.Log), restoredRunIds: map[Id]bool{}}, nil
}

// What one restore found.
type SafetyRestored struct {
	RunId     Id
	FromRunId Id
	// The inputs read again and registered to be scored.
	Registered int
	// Why each input the record names could not be read again.
	Unavailable []string
	// Why the record does not name every input; empty where it does.
	Incomplete string
	// The run holds every input that tainted it (SafetyInputs.Restored).
	Holds bool
}

// Classifies runId's inputs again from fromRunId's record (see the file comment): fromRunId is runId itself after a
// restart, and the run continued or forked for a continuation or fork. Each input read again is registered under runId
// and scored off the turn's path; each one not is noted unknown with why. An error only where the run store does not
// answer; a record that does not read leaves the run unknown.
func (self *SafetyRestore) Restore(ctx context.Context, runId Id, fromRunId Id) (*SafetyRestored, error) {
	restored := &SafetyRestored{RunId: runId, FromRunId: fromRunId, Unavailable: []string{}}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.restoredRunIds[runId] = true
	}()
	inputs := self.args.Inputs
	recorded, err := self.args.Record.RunInputs(ctx, fromRunId)
	if err != nil {
		restored.Incomplete = "the record of the run's inputs does not read"
		inputs.MarkUnknown(runId, restored.Incomplete)
		if self.log.V(1).Enabled() {
			self.log.Infof("[safety]run %s's inputs did not read from the record: %s", runId, err)
		}
		return restored, nil
	}
	restored.Incomplete = recorded.Incomplete
	items := []*SafetyInputItem{}
	for _, input := range recorded.Inputs {
		text, err := safetyReadAgain(ctx, self.args.Record, fromRunId, input)
		if err != nil {
			restored.Unavailable = append(restored.Unavailable, err.Error())
			inputs.MarkUnknown(runId, err.Error())
			continue
		}
		var entryId *Id
		if input.EntryId != nil {
			id := *input.EntryId
			entryId = &id
		}
		items = append(items, &SafetyInputItem{EntryId: entryId, Pointer: input.Pointer, Text: text, Held: input.Held})
	}
	if restored.Incomplete != "" {
		inputs.MarkUnknown(runId, restored.Incomplete)
	}
	inputs.Register(runId, items...)
	restored.Registered = len(items)
	if restored.Incomplete == "" && len(restored.Unavailable) == 0 {
		inputs.Restored(runId)
		restored.Holds = true
	}
	return restored, nil
}

// Restores runId from its own record where it needs it: tainted before this process saw it untainted, after a restart,
// and not restored yet in this process. What a decision calls first (SafetyComponent.AutoOk); nil where nothing was
// done.
func (self *SafetyRestore) restoreIfUnseen(ctx context.Context, runId Id) (*SafetyRestored, error) {
	if (runId == Id{}) {
		return nil, nil
	}
	done := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.restoredRunIds[runId]
	}()
	if done {
		return nil, nil
	}
	runs, err := self.args.Runs()
	if err != nil {
		return nil, err
	}
	if !runs.Tainted(runId) {
		return nil, nil
	}
	if witnessed, _ := runs.UntrustedReads(runId); witnessed {
		// every read of it passed this process's hooks
		return nil, nil
	}
	return self.Restore(ctx, runId, runId)
}

// One input of a verdict as a review shows it.
type SafetyReproducedInput struct {
	Input *SafetyRecordedInput
	// The text exactly as the model read it, its SHA-256 checked, where Shown.
	Text  string
	Shown bool
	// Why it cannot be shown, naming it and its size; empty where Shown.
	Why string
}

// A verdict entry as a review and the digest read it (see the file comment).
type SafetyReproduction struct {
	// Every input the entry names is held as read and opened.
	Reproducible bool
	// In the entry's run order.
	Inputs []*SafetyReproducedInput
}

// Whether entry, a verdict of runId, is reproducible or recorded (§27.9's review; R2-06): each input it names opened
// from record and held to its SHA-256, or named with why it cannot be shown. Its payload is the action's text, which
// the request holds whole.
func SafetyReproducible(ctx context.Context, record SafetyRestoreRecord, runId Id, entry *SafetyVerdictEntry) (*SafetyReproduction, error) {
	if record == nil || !entry.matchesStored() {
		return nil, fmt.Errorf("%w: nothing to review", ErrSafetyVerdictInvalid)
	}
	reproduction := &SafetyReproduction{Reproducible: true, Inputs: []*SafetyReproducedInput{}}
	for _, input := range entry.Body.GetInputs() {
		recorded := safetyRecordedInputOf(input)
		shown := &SafetyReproducedInput{Input: recorded}
		text, err := safetyReadAgain(ctx, record, runId, recorded)
		if err != nil {
			shown.Why = err.Error()
			reproduction.Reproducible = false
		} else {
			shown.Text = text
			shown.Shown = true
		}
		reproduction.Inputs = append(reproduction.Inputs, shown)
	}
	return reproduction, nil
}

// What a vault record reads with.
type SafetyVaultRecordArgs struct {
	// This device's record, whose reader and session reader read the member's vault, its author's or its sponsor's
	// (SessionReader.VaultId): Sidecar.Record.
	Record func() (*SidecarRecord, error)
	// A mail message's text by the reference §24.9 keeps (MAILCAL C§23.11); nil, or an error, leaves a mail reference
	// unavailable.
	MailText func(ctx context.Context, runId Id, input *SafetyRecordedInput) (string, error)
	// Nil for the defaults.
	Settings *SafetySettings
}

// The record of the member's vault as the restore and the review read it: each run's newest verdict entry names its
// inputs, never all of them, and each input reads again from its session entry (see the file comment).
type SafetyVaultRecord struct {
	args     *SafetyVaultRecordArgs
	settings *SafetySettings
}

var _ SafetyRestoreRecord = (*SafetyVaultRecord)(nil)

// The vault record over args, which must name the record.
func NewSafetyVaultRecord(args *SafetyVaultRecordArgs) (*SafetyVaultRecord, error) {
	if args == nil || args.Record == nil {
		return nil, errors.New("a vault record needs the record")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &SafetyVaultRecord{args: args, settings: settings}, nil
}

// Why the default source never names every input: a verdict lists what tainted the run as its decision stood.
const safetyVaultRecordIncomplete = "the record names the run's inputs only as its newest automatic verdict did, not what the run read since"

// The record and the vault it reads.
func (self *SafetyVaultRecord) vault() (*SidecarRecord, Id, error) {
	record, err := self.args.Record()
	if err != nil {
		return nil, Id{}, err
	}
	logId, err := record.SessionReader().VaultId()
	if err != nil {
		return nil, Id{}, err
	}
	return record, logId, nil
}

// See SafetyRestoreRecord: the inputs of runId's newest verdict entry in the vault, never complete.
func (self *SafetyVaultRecord) RunInputs(ctx context.Context, runId Id) (*SafetyRecordedInputs, error) {
	record, logId, err := self.vault()
	if err != nil {
		return nil, err
	}
	reader := record.Reader()
	if reader == nil {
		return nil, errors.New("this sidecar's record reads no vault")
	}
	if err := reader.Sync(ctx, logId); err != nil {
		return nil, err
	}
	entries, _ := reader.EntriesOfKinds(logId, 0, RecordKindAutoVerdict)
	var newest *SafetyVerdictEntry
	var refused error
	for _, entry := range entries {
		if entry.Body == nil || entry.BodyInvalid || !bytes.Equal(entry.Header.Header.GetRunId(), runId[:]) {
			continue
		}
		parsed, err := ParseSafetyVerdictEntry(entry.Body, self.settings)
		if err != nil {
			if safetyAmbiguousRecord(entry.Body, nil) {
				refused = err
			}
			continue
		}
		newest = parsed
		refused = nil
	}
	if refused != nil {
		return nil, refused
	}
	recorded := &SafetyRecordedInputs{Inputs: []*SafetyRecordedInput{}, Incomplete: safetyVaultRecordIncomplete}
	if newest == nil {
		recorded.Incomplete = "no automatic verdict of the run names its inputs"
		return recorded, nil
	}
	for _, input := range newest.Body.GetInputs() {
		recorded.Inputs = append(recorded.Inputs, safetyRecordedInputOf(input))
	}
	return recorded, nil
}

// See SafetyRestoreRecord: input read again by the form the record holds it in, from the session entry it names in the
// vault, runId's own or one of a run runId continues or forks at any remove.
func (self *SafetyVaultRecord) ReadInput(ctx context.Context, runId Id, input *SafetyRecordedInput) (string, error) {
	notHeld := func(why string) (string, error) {
		return "", fmt.Errorf("%w: %s %s", ErrSafetyNotHeld, input.name(), why)
	}
	switch input.Held {
	case SafetyInputHeldStub:
		return notHeld("is a web search's results, which the record keeps as a stub (CO-26)")
	case SafetyInputHeldHash:
		return notHeld("is kept by its hash and size alone")
	case SafetyInputHeldRedacted:
		return notHeld("is redacted in the record")
	case SafetyInputHeldMailReference:
		if self.args.MailText == nil {
			return notHeld("is a mail reference no reader on this device opens")
		}
		text, err := self.args.MailText(ctx, runId, input)
		if err != nil {
			return notHeld("is a mail reference whose message does not read: " + err.Error())
		}
		return text, nil
	case SafetyInputHeldWhole:
	default:
		return notHeld("is held in no form the record names")
	}
	if input.EntryId == nil {
		return notHeld("names no session entry")
	}
	record, logId, err := self.vault()
	if err != nil {
		return "", err
	}
	reader := record.Reader()
	if reader == nil {
		return "", errors.New("this sidecar's record reads no vault")
	}
	if err := reader.Sync(ctx, logId); err != nil {
		return "", err
	}
	// the run whose session entry holds it: runId's own or, for a continuation's or a fork's verdict, a run runId
	// continues or forks at any remove (§24.7), whose node its context took; an entry of any other run is no input of
	// runId's
	holder := runId
	if entry, ok := reader.Entry(logId, *input.EntryId); ok && entry.Kind() == RecordKindSessionEntry {
		holder = recordIdOf(entry.Header.Header.GetRunId())
	}
	if holder != runId && !safetyRunContinues(reader, logId, runId, holder) {
		return notHeld("is in a session entry of a run this one neither is nor continues or forks")
	}
	view, err := record.SessionReader().Open(ctx, logId, holder)
	if errors.Is(err, ErrSessionRunUnknown) {
		return notHeld("is in a run this device reads no session entry of")
	}
	if err != nil {
		return "", err
	}
	var node *SessionReadNode
	for _, candidate := range view.Nodes {
		if candidate.EntryId == *input.EntryId {
			node = candidate
			break
		}
	}
	switch {
	case node == nil:
		return notHeld("is in no session entry of the run this device reads")
	case node.Invalid != nil:
		return notHeld("is in a session entry that failed its checks")
	case node.Body == nil:
		return notHeld("is in a node " + string(node.State) + ": pruned, erased, withheld or dropped")
	}
	itemNode, ok := view.itemOf(node)
	if !ok {
		return notHeld("is in a node whose same_as is not held")
	}
	for _, part := range itemNode.Body.GetParts() {
		if part.GetPointer() != input.Pointer {
			continue
		}
		if part.GetOmitted() {
			return notHeld("is a part kept by its hash and size alone")
		}
		partBytes, ok := itemNode.PartBytes[input.Pointer]
		if !ok {
			return notHeld("is a part not held on this device")
		}
		return string(partBytes), nil
	}
	if input.Pointer == "" {
		return string(itemNode.Body.GetItem()), nil
	}
	text, ok := safetyJsonPointer(itemNode.Body.GetItem(), input.Pointer)
	if !ok {
		return notHeld("names no string of its entry's item")
	}
	return text, nil
}

// Whether runId continues or forks fromRunId at any remove, as logId's stage-2 context entries name each run's
// continues_run_id (§24.7, RECORD.md section 4.3).
func safetyRunContinues(reader *RecordReader, logId Id, runId Id, fromRunId Id) bool {
	continues := map[Id][]Id{}
	contexts, _ := reader.EntriesOfKinds(logId, 0, RecordKindContext)
	for _, entry := range contexts {
		body := &protocol.ContextBody{}
		if entry.Body == nil || entry.BodyInvalid || len(entry.Header.Header.GetRunId()) != recordIdByteCount ||
			proto.Unmarshal(entry.Body, body) != nil || len(body.GetContinuesRunId()) != recordIdByteCount {
			continue
		}
		continuer := recordIdOf(entry.Header.Header.GetRunId())
		continues[continuer] = append(continues[continuer], recordIdOf(body.GetContinuesRunId()))
	}
	seen := map[Id]bool{runId: true}
	next := []Id{runId}
	for 0 < len(next) {
		at := next[0]
		next = next[1:]
		for _, continued := range continues[at] {
			if continued == fromRunId {
				return true
			}
			if !seen[continued] {
				seen[continued] = true
				next = append(next, continued)
			}
		}
	}
	return false
}

// The string pointer names in document, RFC 6901; false where it names none or no string.
func safetyJsonPointer(document []byte, pointer string) (string, bool) {
	if !strings.HasPrefix(pointer, "/") {
		return "", false
	}
	var value any
	if err := json.Unmarshal(document, &value); err != nil {
		return "", false
	}
	for _, token := range strings.Split(pointer[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch node := value.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return "", false
			}
			value = next
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || len(node) <= index || (1 < len(token) && token[0] == '0') {
				return "", false
			}
			value = node[index]
		default:
			return "", false
		}
	}
	text, ok := value.(string)
	return text, ok
}
