// The person's redaction list (DESIGN-COMPUTE §37.6, §37.7; R-SCRUB-3, D-SCRUB-2, D-SCRUB-3, D-SCRUB-4, D-SCRUB-9):
// each value the redactor met or the person named, remembered by its whole keyed hash, never the value, with its
// decision, so a value is asked about once and handled the same way everywhere it is met again.
//
//	entry     one a value: its rule and class; HMAC-SHA256(K_r, value), whole, as its id; for a value no rule finds
//	          again (a string the person gave `redact`, a secret-named variable's value), its length and a keyed
//	          64-bit rolling fingerprint, so a window of that length slides over text to find it, each hit confirmed
//	          by the HMAC; when and where it was first seen and the runs it was seen again in; its state, asked,
//	          redact or kept by you; who decided, how and when; for a vendor token of at least 20 characters its last
//	          4, for the person's Settings alone; the surroundings a card shows, every match in them masked; and
//	          each model call it went to as written, for the card and the caveat
//	key       K_r: 32 random bytes with an epoch, numbered from the key itself; rotating starts a new epoch for new
//	          entries and keeps each old epoch's key to match the entries made under it. A value two devices listed under
//	          their own keys, before they shared one (scrub_key.go), stands under both, its strongest decision holding
//	marker    [REDACTED:<rule>:<8 hex>], the 8 hex the first of HMAC(K_r, value) under the newest epoch: only a
//	          pointer, the list matching by the whole HMAC
//	ask       one open question a run (or, for text no run names, one loose question), listing every new value
//	          found there, later ones joining it; a value seen again in another run joins its open question; no
//	          expiry and no default: it stays open until the person answers or drops it (CO-75)
//	decide    only the person answers: Decide and Drop take the caller's word that it is the person's act, which
//	          the daemon's methods and the apps check (scrub_daemon.go); no agent tool, MCP tool or classifier
//	          reaches them
//	never     the value itself: no entry, file or log holds it
//
// RedactionListStore is where a device keeps its own copy (D-SCRUB-2): NewRedactionListLocalStore keeps the list and K_r
// in this device's sealed store. K_r reaches the person's other devices in their owner-bound `secret` repo
// (scrub_key.go), and each decision in their vault, as record kind 62 (scrub_share.go).
//
// testHookSecret runs where K_r is drawn or read. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// A list entry's state.
type RedactionState string

// The states (§37.6's entry row). Format values.
const (
	RedactionStateAsked  RedactionState = "asked"
	RedactionStateRedact RedactionState = "redact"
	RedactionStateKept   RedactionState = "kept"
)

// How a decision was made (§37.6's entry row). Format values.
const (
	// the person's answer to the run's ask, in its card, the review or `ur redactions`
	RedactionDecidedCard = "card"
	// the person's `redact`
	RedactionDecidedRedact = "redact"
	// ur's formats and private keys, by rule, with no ask
	RedactionDecidedRule = "rule"
	// the review's Drop, which keeps the values as written (Q-SCRUB-15)
	RedactionDecidedDropped = "dropped"
)

// Who decided. Format values.
const (
	RedactionDeciderYou  = "you"
	RedactionDeciderRule = "rule"
)

// How an ask closed. Format values.
const (
	RedactionCloseAnswered = "answered"
	RedactionCloseDropped  = "dropped"
)

// The list file's format. Version and name are format values.
const (
	redactionListVersion  = 1
	redactionListName     = "list"
	redactionKeyByteCount = 32
	// the loose ask's id, for values met where no run is named
	redactionLooseAskId = "loose"
)

var (
	// The list could not be read or kept: the redactor fails closed, redacting every match.
	ErrRedactionListUnavailable = errors.New("redaction list unavailable")
	// No entry or ask has the id given.
	ErrRedactionUnknown = errors.New("redaction: no such entry or question")
	// Some entry of earlier history still holds a redacted value: not read whole yet, or of a kind no replacement takes.
	ErrRedactionHistoryLeft = errors.New("redaction: earlier history still holds a redacted value")
	// An answer that is neither redact nor keep.
	ErrRedactionAnswer = errors.New("redaction: an answer is redact or keep")
	// The person decides on their own devices: a tagged sidecar holds no list of theirs, or follows it as their agents'
	// enclave does (RedactionList.follow).
	ErrRedactionsTagged = errors.New("redaction: a tagged sidecar decides nothing of a person's redaction list; every match they have not kept is redacted there")
)

// Where the redactor met a value: the run, where it knows one, and the place, such as prompt or tool_result.
type RedactWhere struct {
	RunId *Id
	Place string
	// Whether a value nobody answered for is its marker here whatever ScrubSettings.KeepNewValuesUntilAnswered says: in
	// what no later answer takes it out of, and in what is refused whole for one.
	Masked bool
}

// Each destination's kind. Format values.
const (
	RedactionSentToModel = "model"
	// an attached harness's own model, which read its session before the capture did
	RedactionSentToHarness = "harness"
	// a git remote outside EVS
	RedactionSentToPush = "push"
	// a copy of a session a harness's vendor keeps in the person's account with it
	RedactionSentToSync = "synced"
	// what a harness's feedback command sent its vendor
	RedactionSentToFeedback = "feedback"
)

// A model call or other place a value went as written, from the live check or an attached session's capture (§37.10's
// reads row).
type RedactionSentTo struct {
	// model for a model call, harness for an attached harness's own model, push for a git remote outside EVS, synced
	// and feedback for what a harness's vendor holds of a session
	Kind string `json:"kind"`
	// the model's provider, the harness's company, or the remote as host and path
	Provider string `json:"provider,omitempty"`
	// the model, or the harness as a person reads it
	Model string `json:"model,omitempty"`
	// the model's label at the time: local, A1, A2, AP or none (§4.3)
	Label string `json:"label,omitempty"`
	RunId *Id    `json:"run_id,omitempty"`
	AtMs  int64  `json:"at_ms"`
	// it may not have gone: the harness does this by default, or at a command the person could still have left
	Possible bool `json:"possible,omitempty"`
}

// Whether other names the same destination, reached from the same run.
func (self *RedactionSentTo) goesWith(other RedactionSentTo) bool {
	return other.Kind == self.Kind && other.Provider == self.Provider && other.Model == self.Model &&
		other.Label == self.Label && ((other.RunId == nil) == (self.RunId == nil)) &&
		(other.RunId == nil || *other.RunId == *self.RunId)
}

// One entry of the list (the file's comment). Never the value.
type RedactionEntry struct {
	// hex of HMAC-SHA256(K_r of Epoch, value), whole
	Id    string     `json:"id"`
	Epoch int64      `json:"epoch"`
	Rule  string     `json:"rule"`
	Class ScrubClass `json:"class"`
	// for a value no rule finds again: its length and its keyed fingerprint, hex
	Length      int    `json:"length,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// when and where first seen
	FirstSeenMs    int64  `json:"first_seen_ms"`
	FirstSeenRunId *Id    `json:"first_seen_run_id,omitempty"`
	FirstSeenPlace string `json:"first_seen_place,omitempty"`
	// the other runs it was seen in, newest last, at most ScrubSettings.SeenAgainCount
	SeenAgainRunIds []Id `json:"seen_again_run_ids,omitempty"`
	// the ask it belongs to, while it was asked
	AskId string         `json:"ask_id,omitempty"`
	State RedactionState `json:"state"`
	// who decided, how and when; empty while asked
	DecidedBy  string `json:"decided_by,omitempty"`
	DecidedHow string `json:"decided_how,omitempty"`
	DecidedMs  int64  `json:"decided_ms,omitempty"`
	// a long vendor token's last characters, for the person's Settings alone (Q-SCRUB-6)
	LastCharacters string `json:"last_characters,omitempty"`
	// the text either side where it was first seen, the value and every other match masked
	Surroundings string `json:"surroundings,omitempty"`
	// where it went as written
	SentTo []RedactionSentTo `json:"sent_to,omitempty"`
	// a scan of earlier history met it there as written, so a rule that redacted it at first sight redacts more than
	// what comes
	InHistory bool `json:"in_history,omitempty"`
	// when a scan last met a redacted value there, until a version of this device's says so to the others
	HistoryMs int64 `json:"history_ms,omitempty"`
}

// Whether the entry's card recommends Redact: a vendor format's, and ur's own (§37.7's choices row).
func (self *RedactionEntry) RedactRecommended() bool {
	return self.Class == ScrubClassVendor || self.Class == ScrubClassAlways
}

// One run's question about its new values (§37.7's ask row).
type RedactionAsk struct {
	// Independent of the entries. Only the sealed list links this id to their values.
	ThreadId *Id      `json:"thread_id,omitempty"`
	Id       string   `json:"id"`
	RunId    *Id      `json:"run_id,omitempty"`
	EntryIds []string `json:"entry_ids"`
	OpenedMs int64    `json:"opened_ms"`
	// opened on another of the person's devices, whose review holds its thread; answered on any (scrub_share.go)
	Remote bool `json:"remote,omitempty"`
	// 0 while open
	ClosedMs int64  `json:"closed_ms,omitempty"`
	Close    string `json:"close,omitempty"`
}

// Whether the ask is still open.
func (self *RedactionAsk) Open() bool {
	return self.ClosedMs == 0
}

// The card's line: "2 new secrets in run fix-login: redact them from history?" (§37.7's card row). runName names the
// run as the person reads it; empty names none.
func (self *RedactionAsk) CardTitle(runName string) string {
	count := len(self.EntryIds)
	noun := "secrets"
	pronoun := "them"
	if count == 1 {
		noun, pronoun = "secret", "it"
	}
	where := ""
	if runName != "" {
		where = " in run " + runName
	}
	return fmt.Sprintf("%d new %s%s: redact %s from history?", count, noun, where, pronoun)
}

// One answer the person gives about an entry: redact or keep.
type RedactionDecision struct {
	EntryId string `json:"entry_id"`
	Answer  string `json:"answer"`
}

// The answers. Format values.
const (
	RedactionAnswerRedact = "redact"
	RedactionAnswerKeep   = "keep"
)

// What no program reaches once a value is redacted (§37.11's named row). A display text.
const RedactionUnreached = "Earlier main-screen output, terminal logs and saved windows, multiplexer history and paste buffers, " +
	"notifications, screenshots, and pasted copies may still contain the text."

// What a decision or a `redact` did.
type RedactionDecided struct {
	EntryIds []string `json:"entry_ids"`
	// the asks the decisions closed
	ClosedAskIds []string `json:"closed_ask_ids,omitempty"`
	// true where a value turned to redact: it is redacted from now on, and earlier history that holds it as written is
	// rewritten behind the answer, device by device (§37.9, scrub_rewrite.go; RedactionListView.Progress)
	HistoryRewritePending bool `json:"history_rewrite_pending,omitempty"`
	// The affected files keep their actual names. Only the repo is shown.
	FileRepositories []string `json:"file_repositories,omitempty"`
	// RedactionUnreached where a value turned to redact: the places its result names, on whichever screen the person
	// answered.
	Unreached string `json:"unreached,omitempty"`
	// Where the value had gone by the time it was redacted, which redacting it cannot take back (§37.10).
	Caveats []RedactionCaveat `json:"caveats,omitempty"`
	// As RedactionPreview's.
	NeverLeft bool `json:"never_left,omitempty"`
	// The exports and packets that may still hold it, from the record alone (§37.9).
	Exports []RedactionExport `json:"exports,omitempty"`
	// Each file an attached harness keeps itself that holds it, offered to the person (§37.13): none is changed by the
	// redaction. Nil where every file known here was read and none holds it.
	Stores *RedactionStoresView `json:"stores,omitempty"`
}

// What `redact` would do with a string, before the person confirms (§37.12): nothing of the string itself.
type RedactionPreview struct {
	Length int `json:"length"`
	// under ScrubSettings.SampleUnderByteCount: a sample of its matches is shown first (Q-SCRUB-12)
	Sample bool `json:"sample,omitempty"`
	// under ScrubSettings.StandaloneUnderByteCount: matched only where it stands alone
	Standalone bool `json:"standalone,omitempty"`
	// the state of the entry it already has, or empty
	Listed RedactionState `json:"listed,omitempty"`
	// true when every local body in the current vault could be checked
	PlacesCounted bool `json:"places_counted"`
	// the record's entries that hold it
	PlaceCount int `json:"place_count,omitempty"`
	// Where it stands, as the question counts it (Found): each run that holds it, however often, each of the person's
	// memory's notes and each thread, then each entry that is of neither.
	RunCount    int `json:"run_count,omitempty"`
	MemoryCount int `json:"memory_count,omitempty"`
	ThreadCount int `json:"thread_count,omitempty"`
	OtherCount  int `json:"other_count,omitempty"`
	// A sample of matching places, never the matched text.
	Places []RedactionPlace `json:"places,omitempty"`
	// Prior disclosures whose export filters include a matching entry, or whose packet names one.
	Exports []RedactionExport `json:"exports,omitempty"`
	Caveats []RedactionCaveat `json:"caveats,omitempty"`
	// Every local body was checked, the string stands in some, and none of them says that it left the person's devices
	// in the clear, or could have (§37.10's not left row).
	NeverLeft bool `json:"never_left,omitempty"`
	// A file link whose spelling or resolved path includes this value.
	FileRepositories []string `json:"file_repositories,omitempty"`
	fileNames        map[Id]bool
}

// The list as the person reads it: every entry, and the asks, open first.
type RedactionListView struct {
	RulesVersion int               `json:"rules_version"`
	Entries      []*RedactionEntry `json:"entries"`
	Asks         []*RedactionAsk   `json:"asks"`
	// whether some of the list holds only on this device: an epoch it has entries under is not in the shared key record
	// yet, so no other device of the person's could match them (scrub_key.go)
	DeviceOnly bool `json:"device_only"`
	// Whether some redacted value is not yet known gone from every device's history. Reloading a list never implies
	// other holders have purged their copies: only their own confirmations do (Progress).
	HistoryRewritePending bool `json:"history_rewrite_pending,omitempty"`
	// The current detector applies even while older private history awaits a complete scan.
	RescanPending bool `json:"rescan_pending,omitempty"`
	// Whether a Team's Owners and Admins, or another entry's author, are still to be told of an entry of the Team's record
	// that holds a value redacted here (§37.21). No recipient, field or member id crosses with this.
	TeamDeliveryPending bool `json:"team_delivery_pending,omitempty"`
	// How many entries of the Team's record this device flags to others now, delivered or pending.
	TeamNoticeCount int `json:"team_notice_count,omitempty"`
	// The entries of the Team's record flagged to this person: their own to erase where they are an Owner or Admin, or
	// theirs as its author. None says what the value is or whose list holds it but for the member who redacted it.
	TeamFlags []*RedactionTeamFlag `json:"team_flags,omitempty"`
	// Flagged entries past those of TeamFlags, which follow once some are erased.
	TeamFlagMoreCount int `json:"team_flag_more_count,omitempty"`
	// How far the redaction of each value came, by its entry's id; none for a value no device has answered for yet.
	Progress map[string]*RedactionProgress `json:"progress,omitempty"`
	// The name of the agent that ran each run the questions and entries name, by the run's id: none for a run this
	// device no longer keeps, or whose name is a value the list redacts.
	RunNames map[string]string `json:"run_names,omitempty"`
	// The attached harnesses' own files the person had redacted there too, waiting or finished (§37.13).
	Stores []*RedactionStore `json:"stores,omitempty"`
}

// A run as the person reads it: its agent's name, or its id where the view knows none.
func (self *RedactionListView) RunName(runId Id) string {
	return cmp.Or(self.RunNames[runId.String()], runId.String())
}

// Where the list is kept.
type RedactionListStore interface {
	// The list file, ErrSidecarStoreAbsent where none is kept.
	ReadList() ([]byte, error)
	// Replaces the list file, durably.
	WriteList(data []byte) error
	// Whether the store holds the list for this device alone.
	DeviceOnly() bool
}

// A list store over a directory of this device's sealed store (the file's comment).
type redactionListLocalStore struct {
	store func() (SidecarStore, error)
}

// A list store over store, a directory of this device's sealed store, read at each use.
func NewRedactionListLocalStore(store func() (SidecarStore, error)) RedactionListStore {
	return &redactionListLocalStore{store: store}
}

// See RedactionListStore.
func (self *redactionListLocalStore) ReadList() ([]byte, error) {
	store, err := self.store()
	if err != nil {
		return nil, err
	}
	reader, err := store.Open(redactionListName)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// See RedactionListStore.
func (self *redactionListLocalStore) WriteList(data []byte) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	writer, err := store.Create(redactionListName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

// See RedactionListStore.
func (self *redactionListLocalStore) DeviceOnly() bool {
	return true
}

// One epoch of K_r.
type redactionEpoch struct {
	// the number its key gives it (redactionEpochNumber), so every device names one key alike
	Epoch int64  `json:"epoch"`
	Key   []byte `json:"key"`
	// whether the member's shared key record holds it, so another device can match what is made under it (scrub_key.go)
	Shared bool `json:"shared,omitempty"`
	// started by Rotate and not yet the shared record's current one
	Rotated bool `json:"rotated,omitempty"`
	// derived at load, never kept
	fingerprint *scrubFingerprint
}

// The list file.
type redactionListFile struct {
	// A new mandatory rule can mask history despite an earlier Keep.
	MandatoryHistory bool `json:"mandatory_history,omitempty"`
	// The person has decided about a value on this device, which lets it make the repo the shared key lives in.
	ShareConfirmed bool `json:"share_confirmed,omitempty"`
	// By value, the notes of the person's memory this device's rewrite met it in, of the vault that memory is in
	// (scrub_rewrite_memory.go): once a note is written again nothing in the vault says that it held the value.
	MemoryVaultId *Id             `json:"memory_vault_id,omitempty"`
	MemoryNotes   map[string][]Id `json:"memory_notes,omitempty"`
	Version       int             `json:"version"`
	RulesVersion  int             `json:"rules_version"`
	// Evs's time for the newest push of the vault that the rescan which ended with RulesVersion met, 0 for none made here.
	RulesReadMillis int64             `json:"rules_read_ms,omitempty"`
	RulesVaultId    *Id               `json:"rules_vault_id,omitempty"`
	Epochs          []*redactionEpoch `json:"epochs"`
	Entries         []*RedactionEntry `json:"entries"`
	Asks            []*RedactionAsk   `json:"asks"`
}

// A secret-named variable's value, matched exactly for a session: its length, fingerprint and HMAC under the list's
// variablesEpoch, never the value.
type redactionVariable struct {
	length      int
	fingerprint uint64
	id          string
}

// What a list is built from.
type RedactionListArgs struct {
	// Where the list is kept; nil keeps it in memory alone, for this process.
	Store RedactionListStore
	// Nil takes DefaultScrubSettings.
	Settings *ScrubSettings
	// Nil reads real time.
	Clock Clock
	// Where K_r is drawn from; nil takes crypto/rand.
	Random io.Reader
}

// One cut between two pieces of a session part (scrub_rescan_cut.go): of which part, in which run, and after how many of its pieces.
type scrubRescanCutKey struct {
	runId      Id
	partSha256 [sha256.Size]byte
	count      uint32
	after      uint32
}

// The two ends at a cut, nil for the one whose piece was not looked through yet.
type scrubRescanCut struct {
	before []byte
	after  []byte
	// whether before starts, and after ends, where the part does
	starts bool
	ends   bool
}

// The person's redaction list (the file's comment).
type RedactionList struct {
	store    RedactionListStore
	settings *ScrubSettings
	clock    Clock
	random   io.Reader
	// see follow
	following atomic.Bool

	stateLock sync.Mutex
	loaded    bool
	// An answered question invalidates open history reads, including their counts.
	historyRevision uint64
	// What a rescan of rescanVaultId under way need not read here (scrub_rescan.go): up to when another of the person's
	// devices had read the vault it looked through with these rules or newer ones, by evs's time, and the entries whose
	// words this device fetched for it, of which rescannedNews says that the review has some to take yet. rescanCover
	// counts what the review was told.
	rescanVaultId    Id
	rescanReadMillis int64
	rescanned        map[Id]bool
	rescannedNews    bool
	rescanCover      int
	// The ends of the pieces of session parts it looked through, until the pieces beside them are too (scrub_rescan_cut.go).
	rescanCuts map[scrubRescanCutKey]*scrubRescanCut
	// A wake after a durable change. It carries no private list data.
	historyWake chan<- struct{}
	// the same for the pass that shares the list with the person's other devices (scrub_share.go)
	shareWake           chan<- struct{}
	teamDeliveryPending bool
	// The flags of the Team's record (scrub_flag.go): how many entries this device flags to others, those for this person
	// from their own review, and those other members' devices sent, with how many more those have.
	teamNoticeCount   int
	teamFlagsOwn      []*RedactionTeamFlag
	teamFlagsReceived []*RedactionTeamFlag
	teamFlagMoreCount int
	historyRedacted   bool
	file              *redactionListFile
	// by id, every entry of every epoch
	entries map[string]*RedactionEntry
	// by epoch, length and fingerprint: the entries a window finds
	windows map[int64]map[int]map[uint64][]*RedactionEntry
	// by id: every ask
	asks map[string]*RedactionAsk
	// A successful change wakes the local monitor. No vault call under stateLock.
	askChanged chan<- struct{}
	asksDirty  bool
	// how far each value's redaction came across the devices that hold its history, by entry id (scrub_confirm.go)
	progress map[string]*RedactionProgress
	// told of each value the person redacts, by registration; called with no lock held
	redactedCallbacks map[int]func()
	redactedNext      int
	// how often tellRedacted was called
	redactedCount int
	// called with the runs that met a value whose decision changed (record_run_private.go)
	answeredCallbacks map[int]func(runIds []Id)
	answeredNext      int
	// the session's secret-named variables, by length and fingerprint, all under variablesEpoch, the newest when the
	// first was noted
	variables      map[int]map[uint64][]*redactionVariable
	variablesEpoch *redactionEpoch
	dirty          bool
}

// A list over args, read from its store at first use.
func NewRedactionList(args *RedactionListArgs) (*RedactionList, error) {
	if args == nil {
		args = &RedactionListArgs{}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultScrubSettings()
	}
	if err := settings.validate(); err != nil {
		return nil, err
	}
	random := args.Random
	if random == nil {
		random = cryptorand.Reader
	}
	return &RedactionList{store: args.Store, settings: settings, clock: clockOrReal(args.Clock), random: random}, nil
}

// The list's settings.
func (self *RedactionList) Settings() *ScrubSettings {
	return self.settings
}

// Reads the list from its store, or starts one with a fresh K_r where none is kept. ErrRedactionListUnavailable
// where the store cannot be read or the file does not parse, so the caller fails closed.
func (self *RedactionList) loadWithLock() error {
	if self.loaded {
		return nil
	}
	file := &redactionListFile{Version: redactionListVersion, RulesVersion: ScrubRulesVersion}
	fresh := true
	if self.store != nil {
		data, err := self.store.ReadList()
		switch {
		case err == nil:
			if int64(len(data)) > self.settings.ListByteCount {
				return fmt.Errorf("%w: the list file is past its cap", ErrRedactionListUnavailable)
			}
			file.RulesVersion = 0
			if err := json.Unmarshal(data, file); err != nil || file.Version != redactionListVersion ||
				file.RulesVersion < 0 || file.RulesVersion > ScrubRulesVersion || len(file.Epochs) == 0 {
				return fmt.Errorf("%w: the list file does not read", ErrRedactionListUnavailable)
			}
			fresh = false
		case errors.Is(err, ErrSidecarStoreAbsent):
		default:
			return fmt.Errorf("%w: %w", ErrRedactionListUnavailable, err)
		}
	}
	if fresh {
		key := make([]byte, redactionKeyByteCount)
		if _, err := io.ReadFull(self.random, key); err != nil {
			return fmt.Errorf("%w: no randomness for a redaction key", ErrRedactionListUnavailable)
		}
		file.Epochs = []*redactionEpoch{{Epoch: redactionEpochNumber(key), Key: key}}
	}
	// the number a list kept its epoch under before epochs were shared, by the number its key gives it
	numbers := map[int64]int64{}
	for _, epoch := range file.Epochs {
		if epoch == nil || epoch.Epoch <= 0 || len(epoch.Key) != redactionKeyByteCount {
			return fmt.Errorf("%w: a redaction key is not %d bytes", ErrRedactionListUnavailable, redactionKeyByteCount)
		}
		testHookSecret("K_r", epoch.Key)
		epoch.fingerprint = newScrubFingerprint(epoch.Key)
		number := redactionEpochNumber(epoch.Key)
		if _, twice := numbers[epoch.Epoch]; twice {
			return ErrRedactionListUnavailable
		}
		numbers[epoch.Epoch], epoch.Epoch = number, number
	}
	for _, entry := range file.Entries {
		if entry != nil {
			if number, held := numbers[entry.Epoch]; held {
				entry.Epoch = number
			}
		}
	}
	self.file = file
	self.entries = map[string]*RedactionEntry{}
	self.windows = map[int64]map[int]map[uint64][]*RedactionEntry{}
	self.asks = map[string]*RedactionAsk{}
	for _, entry := range file.Entries {
		if entry == nil || len(entry.Id) != 2*sha256.Size || self.entries[entry.Id] != nil ||
			(entry.State != RedactionStateAsked && entry.State != RedactionStateKept && entry.State != RedactionStateRedact) ||
			!slices.ContainsFunc(file.Epochs, func(epoch *redactionEpoch) bool { return epoch.Epoch == entry.Epoch }) {
			return ErrRedactionListUnavailable
		}
		if _, err := hex.DecodeString(entry.Id); err != nil {
			return ErrRedactionListUnavailable
		}
		if entry.Length != 0 || entry.Fingerprint != "" {
			if _, err := strconv64(entry.Fingerprint); err != nil || entry.Length <= 0 {
				return ErrRedactionListUnavailable
			}
		}
		self.indexWithLock(entry)
	}
	for _, ask := range file.Asks {
		if ask == nil || ask.Id == "" || self.asks[ask.Id] != nil {
			return ErrRedactionListUnavailable
		}
		self.asks[ask.Id] = ask
	}
	if self.variables == nil {
		self.variables = map[int]map[uint64][]*redactionVariable{}
	}
	self.historyRedacted = self.historyRedacted || file.MandatoryHistory
	self.loaded = true
	self.dirty = fresh
	return self.flushWithLock()
}

// The normal threshold avoids trying ordinary words as encoded data.
// An exact known value can be shorter, especially a one-time code.
// Try every run long enough for the shortest value's unpadded base64.
// The settings are shared by callers, so adjust only a local copy.
func (self *RedactionList) decodeSettingsWithLock() *ScrubSettings {
	settings := *self.settings
	for _, byLength := range self.windows {
		for length := range byLength {
			settings.includeLength(length)
		}
	}
	for length := range self.variables {
		settings.includeLength(length)
	}
	return &settings
}

// Adds entry to the indexes.
func (self *RedactionList) indexWithLock(entry *RedactionEntry) {
	if entry.State == RedactionStateRedact {
		self.historyRedacted = true
		self.historyRevision++
	}
	self.entries[entry.Id] = entry
	if entry.Length <= 0 || entry.Fingerprint == "" {
		return
	}
	fingerprint, err := strconv64(entry.Fingerprint)
	if err != nil {
		return
	}
	byLength := self.windows[entry.Epoch]
	if byLength == nil {
		byLength = map[int]map[uint64][]*RedactionEntry{}
		self.windows[entry.Epoch] = byLength
	}
	byFingerprint := byLength[entry.Length]
	if byFingerprint == nil {
		byFingerprint = map[uint64][]*RedactionEntry{}
		byLength[entry.Length] = byFingerprint
	}
	byFingerprint[fingerprint] = append(byFingerprint[fingerprint], entry)
}

// Has a window find entry's value from now on, whatever found it first: its length and fingerprint, which an entry from
// another device leaves out where the value's own form finds it (scrub_share.go). Answers whether it was indexed.
func (self *RedactionList) windowWithLock(entry *RedactionEntry, value []byte) bool {
	for _, epoch := range self.file.Epochs {
		if epoch.Epoch == entry.Epoch {
			entry.Length, entry.Fingerprint = len(value), hex64(epoch.fingerprint.of(value))
			self.indexWithLock(entry)
			return true
		}
	}
	return false
}

// Writes the list where it changed. An in-memory list keeps it in memory.
func (self *RedactionList) flushWithLock() error {
	if !self.dirty {
		return nil
	}
	self.file.Entries = make([]*RedactionEntry, 0, len(self.entries))
	for _, entry := range self.entries {
		self.file.Entries = append(self.file.Entries, entry)
	}
	slices.SortFunc(self.file.Entries, func(a *RedactionEntry, b *RedactionEntry) int {
		if a.FirstSeenMs != b.FirstSeenMs {
			return int(a.FirstSeenMs - b.FirstSeenMs)
		}
		return strings.Compare(a.Id, b.Id)
	})
	self.file.Asks = make([]*RedactionAsk, 0, len(self.asks))
	for _, ask := range self.asks {
		self.file.Asks = append(self.file.Asks, ask)
	}
	slices.SortFunc(self.file.Asks, func(a *RedactionAsk, b *RedactionAsk) int {
		if a.OpenedMs != b.OpenedMs {
			return int(a.OpenedMs - b.OpenedMs)
		}
		return strings.Compare(a.Id, b.Id)
	})
	if self.store != nil {
		data, err := json.Marshal(self.file)
		if err != nil {
			return err
		}
		defer clear(data)
		if int64(len(data)) > self.settings.ListByteCount {
			return ErrRedactionListUnavailable
		}
		if err := self.store.WriteList(data); err != nil {
			return fmt.Errorf("%w: %w", ErrRedactionListUnavailable, err)
		}
	}
	self.dirty = false
	select {
	case self.historyWake <- struct{}{}:
	default:
	}
	select {
	case self.shareWake <- struct{}{}:
	default:
	}
	if self.asksDirty {
		self.asksDirty = false
		select {
		case self.askChanged <- struct{}{}:
		default:
		}
	}
	return nil
}

// The newest epoch.
func (self *RedactionList) newestWithLock() *redactionEpoch {
	return self.file.Epochs[len(self.file.Epochs)-1]
}

// The number of key's epoch: 53 bits of HMAC-SHA256(key, "epoch"), never 0. Taken from the key, it is the same on every
// device that holds the key, two devices' own keys never share one, and it says nothing of the key.
func redactionEpochNumber(key []byte) int64 {
	return max(1, int64(binary.BigEndian.Uint64(redactionMac(key, []byte("epoch"))[:8])>>11))
}

// HMAC-SHA256(key, value).
func redactionMac(key []byte, value []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(value)
	return mac.Sum(nil)
}

// Every entry value has, one an epoch at most, the newest epoch's first.
func (self *RedactionList) entriesOfWithLock(value []byte) []*RedactionEntry {
	entries := []*RedactionEntry{}
	for i := len(self.file.Epochs) - 1; 0 <= i; i -= 1 {
		if entry := self.entries[hex.EncodeToString(redactionMac(self.file.Epochs[i].Key, value))]; entry != nil {
			entries = append(entries, entry)
		}
	}
	return entries
}

// A state's rank: a redaction holds over a value kept, and a decision over a question.
func (self RedactionState) rank() int {
	switch self {
	case RedactionStateRedact:
		return 3
	case RedactionStateKept:
		return 2
	case RedactionStateAsked:
		return 1
	}
	return 0
}

// The entry that decides value, nil for none: the highest rank's of its entries under any epoch, the newest epoch's
// among equals. Two devices that listed a value before they shared a key hold it under two.
func (self *RedactionList) lookupWithLock(value []byte) *RedactionEntry {
	return redactionDeciding(self.entriesOfWithLock(value))
}

// The entry of one value's entries, the newest epoch's first, that decides it.
func redactionDeciding(entries []*RedactionEntry) *RedactionEntry {
	var found *RedactionEntry
	for _, entry := range entries {
		if found == nil || found.State.rank() < entry.State.rank() {
			found = entry
		}
	}
	return found
}

// The entry that decides value, its other entries still asked about taking its decision, so what the person answered on
// one device is asked about on none.
func (self *RedactionList) settleWithLock(value []byte, now time.Time) *RedactionEntry {
	entries := self.entriesOfWithLock(value)
	found := redactionDeciding(entries)
	if found == nil || found.State == RedactionStateAsked {
		return found
	}
	settled := false
	for _, entry := range entries {
		if entry.State == RedactionStateAsked && entry.Class != ScrubClassAlways {
			entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs = found.State, found.DecidedBy, found.DecidedHow, found.DecidedMs
			settled = true
		}
	}
	if settled {
		self.historyRevision++
		if found.State == RedactionStateRedact {
			self.historyRedacted = true
			self.redactSurroundingsWithLock()
		}
		self.closeAnsweredWithLock(now)
		self.dirty = true
	}
	return found
}

// Whether a value is redacted that earlier history may hold.
func (self *RedactionList) redactsHistory() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.historyRedacted
}

// Whether this list only follows what the person's devices decided, as on their agents' enclave (DESIGN-COMPUTE §37.6):
// a value the person redacts is its marker there too, one they keep goes as written, and every other match is redacted
// at seal, as on any tagged sidecar (§37.5's tagged row). It asks nothing, remembers no value of its own, refuses every
// decision, and never makes or writes the shared key's record.
func (self *RedactionList) follow(follows bool) {
	self.following.Store(follows)
}

// The marker for value under the newest epoch.
func (self *RedactionList) markerWithLock(rule string, value []byte) string {
	sum := redactionMac(self.newestWithLock().Key, value)
	return fmt.Sprintf("[REDACTED:%s:%s]", rule, hex.EncodeToString(sum[:redactMarkerHashByteCount]))
}

// What the redactor does with one candidate. live is the check before a model call, where a value asked about or
// kept goes as written; else seal, where a value asked about goes as written only under KeepNewValuesUntilAnswered, and
// nowhere that where says Masked.
// Answers whether to redact, the marker, and the entry, nil where none is kept (PII, a full list).
func (self *RedactionList) considerWithLock(candidate *scrubCandidate, where *RedactWhere, live bool, now time.Time) (bool, string, *RedactionEntry) {
	if candidate.class == ScrubClassPii {
		// record.redact.pii's: hashed at seal, never listed, and never kept from a model
		return !live, self.markerWithLock(candidate.rule, candidate.value), nil
	}
	marker := self.markerWithLock(candidate.rule, candidate.value)
	// a value two devices listed under their own keys stands under both: the strongest decision holds
	entry := self.settleWithLock(candidate.value, now)
	if entry == nil {
		entry = candidate.entry
	}
	if entry == nil {
		if self.following.Load() || self.settings.ListEntryCount <= len(self.entries) {
			// here, or past the cap, nothing new is remembered: redacted at seal, failing closed, and ur's formats always
			return !live || candidate.class == ScrubClassAlways, marker, nil
		}
		entry = self.newEntryWithLock(candidate, where, now)
	} else {
		self.seenWithLock(entry, where)
		if entry.Length == 0 && self.windowWithLock(entry, candidate.value) {
			self.dirty = true
		}
	}
	if candidate.class == ScrubClassAlways || entry.Class == ScrubClassAlways {
		return true, marker, entry
	}
	switch entry.State {
	case RedactionStateRedact:
		return true, marker, entry
	case RedactionStateKept:
		return false, marker, entry
	}
	if live {
		return false, marker, entry
	}
	return self.following.Load() || !self.settings.KeepNewValuesUntilAnswered || where != nil && where.Masked, marker, entry
}

// A new entry for candidate: redact by rule for ur's formats, asked and in its run's ask for every other.
func (self *RedactionList) newEntryWithLock(candidate *scrubCandidate, where *RedactWhere, now time.Time) *RedactionEntry {
	epoch := self.newestWithLock()
	entry := &RedactionEntry{
		Id:           hex.EncodeToString(redactionMac(epoch.Key, candidate.value)),
		Epoch:        epoch.Epoch,
		Rule:         candidate.rule,
		Class:        candidate.class,
		FirstSeenMs:  now.UnixMilli(),
		State:        RedactionStateAsked,
		Surroundings: candidate.surroundings,
	}
	if where != nil {
		entry.FirstSeenRunId, entry.FirstSeenPlace = where.RunId, where.Place
	}
	if candidate.class == ScrubClassVendor && self.settings.LastCharacterMinByteCount <= len(candidate.value) &&
		0 < self.settings.LastCharacterCount {
		entry.LastCharacters = string(candidate.value[len(candidate.value)-min(self.settings.LastCharacterCount, len(candidate.value)):])
	}
	// A rule may need surrounding words (for example a cookie header). A
	// later bare echo must follow the same decision even without them.
	entry.Length = len(candidate.value)
	entry.Fingerprint = hex64(epoch.fingerprint.of(candidate.value))
	if candidate.class == ScrubClassAlways {
		entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs = RedactionStateRedact, RedactionDeciderRule,
			RedactionDecidedRule, now.UnixMilli()
	} else {
		self.askWithLock(entry, where, now)
	}
	self.indexWithLock(entry)
	self.dirty = true
	return entry
}

// Files entry in its run's open ask, opening one where none is.
func (self *RedactionList) askWithLock(entry *RedactionEntry, where *RedactWhere, now time.Time) {
	askId := redactionLooseAskId
	var runId *Id
	if where != nil && where.RunId != nil {
		askId, runId = "run:"+where.RunId.String(), where.RunId
	}
	ask := self.openAskWithLock(askId, runId, now.UnixMilli())
	if ask.ThreadId == nil && ask.RunId != nil {
		id := NewId()
		ask.ThreadId = &id
	}
	self.asksDirty = true
	ask.EntryIds = append(ask.EntryIds, entry.Id)
	entry.AskId = ask.Id
}

// The open question base names, opened at openedMs where there is none.
func (self *RedactionList) openAskWithLock(base string, runId *Id, openedMs int64) *RedactionAsk {
	// Reuse the open question even after an earlier one closed. Sequence
	// numbers also distinguish new questions on the same clock tick.
	askId := base
	ask := self.asks[askId]
	for sequence := 1; ask != nil && !ask.Open(); sequence++ {
		askId = fmt.Sprintf("%s:%d", base, sequence)
		ask = self.asks[askId]
	}
	if ask == nil {
		ask = &RedactionAsk{Id: askId, RunId: runId, OpenedMs: openedMs}
		self.asks[askId] = ask
	}
	return ask
}

// Notes that entry was met again where: a run other than its first joins its seen-again runs.
func (self *RedactionList) seenWithLock(entry *RedactionEntry, where *RedactWhere) {
	if where == nil || where.RunId == nil {
		return
	}
	runId := *where.RunId
	if entry.FirstSeenRunId != nil && *entry.FirstSeenRunId == runId {
		return
	}
	if slices.Contains(entry.SeenAgainRunIds, runId) {
		return
	}
	entry.SeenAgainRunIds = append(entry.SeenAgainRunIds, runId)
	if over := len(entry.SeenAgainRunIds) - max(self.settings.SeenAgainCount, 1); 0 < over {
		entry.SeenAgainRunIds = slices.Clone(entry.SeenAgainRunIds[over:])
	}
	self.dirty = true
}

// The entries a window of data finds, each confirmed by its HMAC, and the session's variables, as candidates; a
// value shorter than StandaloneUnderByteCount only where it stands alone.
func (self *RedactionList) windowCandidatesWithLock(data []byte) []scrubCandidate {
	candidates := []scrubCandidate{}
	for _, epoch := range self.file.Epochs {
		for length, byFingerprint := range self.windows[epoch.Epoch] {
			for _, hit := range epoch.fingerprint.scan(data, length, func(fingerprint uint64) bool { return byFingerprint[fingerprint] != nil }) {
				window := data[hit : hit+length]
				if length < self.settings.StandaloneUnderByteCount && !scrubStandsAlone(data, hit, hit+length) {
					continue
				}
				id := hex.EncodeToString(redactionMac(epoch.Key, window))
				for _, entry := range byFingerprint[epoch.fingerprint.of(window)] {
					if entry.Id == id {
						candidates = append(candidates, scrubCandidate{start: hit, end: hit + length, rule: entry.Rule,
							class: entry.Class, value: window, entry: entry})
						break
					}
				}
			}
		}
	}
	noted := self.variablesEpoch
	for length, byFingerprint := range self.variables {
		for _, hit := range noted.fingerprint.scan(data, length, func(fingerprint uint64) bool { return byFingerprint[fingerprint] != nil }) {
			window := data[hit : hit+length]
			id := hex.EncodeToString(redactionMac(noted.Key, window))
			for _, variable := range byFingerprint[noted.fingerprint.of(window)] {
				if variable.id == id {
					candidates = append(candidates, scrubCandidate{start: hit, end: hit + length, rule: scrubRuleVariable,
						class: ScrubClassExact, value: window})
					break
				}
			}
		}
	}
	return candidates
}

// The bytes of the longest value a window finds. The caller holds stateLock and has loaded.
func (self *RedactionList) longestWithLock() int {
	longest := 0
	for _, windows := range self.windows {
		for length := range windows {
			longest = max(longest, length)
		}
	}
	for length := range self.variables {
		longest = max(longest, length)
	}
	return longest
}

// Whether data[start:end] has no letter or digit on either side.
func scrubStandsAlone(data []byte, start int, end int) bool {
	alnum := func(b byte) bool {
		return ('0' <= b && b <= '9') || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || b == '_'
	}
	return (start == 0 || !alnum(data[start-1])) && (end == len(data) || !alnum(data[end]))
}

// Hashes the values of the secret-named variables in environment, NAME=VALUE lines, at a session's start, so they are
// matched exactly for this process's life (§37.5's exact row). Only their lengths, fingerprints and HMACs are kept.
func (self *RedactionList) NoteVariables(environment []string) error {
	if self.following.Load() {
		// a tagged sidecar's environment is not the person's
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	if self.variablesEpoch == nil {
		self.variablesEpoch = self.newestWithLock()
	}
	noted := self.variablesEpoch
	for _, line := range environment {
		name, value, ok := strings.Cut(line, "=")
		if !ok || len(value) < max(self.settings.ExactMinByteCount, 1) {
			continue
		}
		upper := strings.ToUpper(name)
		if !slices.ContainsFunc(self.settings.ExactVariableSuffixes, func(suffix string) bool { return strings.HasSuffix(upper, suffix) }) {
			continue
		}
		valueBytes := []byte(value)
		variable := &redactionVariable{length: len(valueBytes), fingerprint: noted.fingerprint.of(valueBytes),
			id: hex.EncodeToString(redactionMac(noted.Key, valueBytes))}
		byFingerprint := self.variables[variable.length]
		if byFingerprint == nil {
			byFingerprint = map[uint64][]*redactionVariable{}
			self.variables[variable.length] = byFingerprint
		}
		if !slices.ContainsFunc(byFingerprint[variable.fingerprint], func(other *redactionVariable) bool { return other.id == variable.id }) {
			byFingerprint[variable.fingerprint] = append(byFingerprint[variable.fingerprint], variable)
		}
		clear(valueBytes)
	}
	return nil
}

// The list as the person reads it: copies, the asks open first and newest first within each.
func (self *RedactionList) List() (*RedactionListView, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	view := &RedactionListView{RulesVersion: ScrubRulesVersion, Entries: []*RedactionEntry{}, Asks: []*RedactionAsk{},
		DeviceOnly: (self.store == nil || self.store.DeviceOnly()) && !self.sharedWithLock(), RescanPending: self.file.RulesVersion < ScrubRulesVersion,
		HistoryRewritePending: self.historyPendingWithLock(), TeamDeliveryPending: self.teamDeliveryPending,
		TeamNoticeCount: self.teamNoticeCount, TeamFlags: scrubFlagsMerged(self.teamFlagsOwn, self.teamFlagsReceived),
		TeamFlagMoreCount: self.teamFlagMoreCount}
	for id, progress := range self.progress {
		if self.entries[id] == nil {
			continue
		}
		if view.Progress == nil {
			view.Progress = map[string]*RedactionProgress{}
		}
		view.Progress[id] = progress.clone()
	}
	for _, entry := range self.entries {
		copied := *entry
		copied.Fingerprint = ""
		copied.SeenAgainRunIds = slices.Clone(entry.SeenAgainRunIds)
		copied.SentTo = slices.Clone(entry.SentTo)
		view.Entries = append(view.Entries, &copied)
	}
	slices.SortFunc(view.Entries, func(a *RedactionEntry, b *RedactionEntry) int {
		if a.FirstSeenMs != b.FirstSeenMs {
			return int(b.FirstSeenMs - a.FirstSeenMs)
		}
		return strings.Compare(a.Id, b.Id)
	})
	for _, ask := range self.asks {
		copied := *ask
		copied.ThreadId = nil
		copied.EntryIds = slices.Clone(ask.EntryIds)
		view.Asks = append(view.Asks, &copied)
	}
	slices.SortFunc(view.Asks, func(a *RedactionAsk, b *RedactionAsk) int {
		if a.Open() != b.Open() {
			if a.Open() {
				return -1
			}
			return 1
		}
		return int(b.OpenedMs - a.OpenedMs)
	})
	return view, nil
}

// Whether the shared key record holds every epoch the list has entries under, its newest among them.
func (self *RedactionList) sharedWithLock() bool {
	unshared := map[int64]bool{}
	for _, epoch := range self.file.Epochs {
		unshared[epoch.Epoch] = !epoch.Shared
	}
	if unshared[self.newestWithLock().Epoch] {
		return false
	}
	for _, entry := range self.entries {
		if unshared[entry.Epoch] {
			return false
		}
	}
	return true
}

// The entry whose id starts with prefix, at least 8 hex characters, where it is the only one.
func (self *RedactionList) entryByPrefixWithLock(prefix string) (*RedactionEntry, error) {
	prefix = strings.ToLower(strings.TrimSpace(prefix))
	if len(prefix) < 8 {
		return nil, fmt.Errorf("%w: an entry is named by at least 8 characters of its id", ErrRedactionUnknown)
	}
	var found *RedactionEntry
	for id, entry := range self.entries {
		if strings.HasPrefix(id, prefix) {
			if found != nil {
				return nil, fmt.Errorf("%w: %s names more than one entry", ErrRedactionUnknown, prefix)
			}
			found = entry
		}
	}
	if found == nil {
		return nil, ErrRedactionUnknown
	}
	return found, nil
}

// Records the person's answers (§37.7's redact and keep rows), each entry named by its id or a prefix of 8 or more:
// redact turns it to redact, keep to kept by you, the person's choice and never proof the value isn't secret. An ask
// whose every value is decided closes, answered. The caller has checked that this is the person's own act.
func (self *RedactionList) Decide(decisions []*RedactionDecision) (*RedactionDecided, error) {
	decided, err := self.decide(decisions)
	if err == nil && decided.HistoryRewritePending {
		self.tellRedacted()
	}
	if err == nil {
		self.tellAnswered(decided.EntryIds)
	}
	return decided, err
}

// Decide, before anyone is told.
func (self *RedactionList) decide(decisions []*RedactionDecision) (*RedactionDecided, error) {
	if self.following.Load() {
		return nil, ErrRedactionsTagged
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	now := self.clock.Now()
	type answered struct {
		entry  *RedactionEntry
		answer string
	}
	if len(decisions) == 0 {
		return nil, ErrRedactionAnswer
	}
	answers := []answered{}
	seenIds := map[string]bool{}
	for _, decision := range decisions {
		if decision == nil || (decision.Answer != RedactionAnswerRedact && decision.Answer != RedactionAnswerKeep) {
			return nil, ErrRedactionAnswer
		}
		entry, err := self.entryByPrefixWithLock(decision.EntryId)
		if err != nil {
			return nil, err
		}
		// Keep applies only to a pending question or a repeated Keep. A
		// previous Redact and an always-redacted rule cannot be undone.
		if seenIds[entry.Id] || (decision.Answer == RedactionAnswerKeep && (entry.State == RedactionStateRedact || entry.Class == ScrubClassAlways)) {
			return nil, ErrRedactionAnswer
		}
		seenIds[entry.Id] = true
		answers = append(answers, answered{entry: entry, answer: decision.Answer})
	}
	decided := &RedactionDecided{EntryIds: []string{}}
	for _, answer := range answers {
		entry := answer.entry
		state := RedactionStateKept
		if answer.answer == RedactionAnswerRedact {
			state = RedactionStateRedact
			decided.HistoryRewritePending, decided.Unreached = true, RedactionUnreached
			decided.Caveats = append(decided.Caveats, entry.Caveats()...)
		}
		entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs = state, RedactionDeciderYou, RedactionDecidedCard, now.UnixMilli()
		decided.EntryIds = append(decided.EntryIds, entry.Id)
	}
	self.historyRevision++
	if decided.HistoryRewritePending {
		self.historyRedacted = true
		self.redactSurroundingsWithLock()
	}
	decided.ClosedAskIds = self.closeAnsweredWithLock(now)
	self.asksDirty = true
	self.file.ShareConfirmed = true
	self.dirty = true
	if err := self.flushWithLock(); err != nil {
		return nil, err
	}
	return decided, nil
}

// Closes, answered, each open ask whose every value is decided; answers their ids.
func (self *RedactionList) closeAnsweredWithLock(now time.Time) []string {
	closed := []string{}
	for _, ask := range self.asks {
		if !ask.Open() {
			continue
		}
		if slices.ContainsFunc(ask.EntryIds, func(id string) bool {
			entry := self.entries[id]
			return entry != nil && entry.State == RedactionStateAsked
		}) {
			continue
		}
		self.asksDirty = true
		ask.ClosedMs, ask.Close = now.UnixMilli(), RedactionCloseAnswered
		closed = append(closed, ask.Id)
	}
	slices.Sort(closed)
	return closed
}

// The review's Drop (Q-SCRUB-15): closes the ask, dropped, and keeps each value still asked about as written, kept by
// you, so none is asked about again. The caller has checked that this is the person's own act.
func (self *RedactionList) Drop(askId string) (*RedactionDecided, error) {
	decided, err := self.drop(askId)
	if err == nil {
		self.tellAnswered(decided.EntryIds)
	}
	return decided, err
}

// Drop, before anyone is told.
func (self *RedactionList) drop(askId string) (*RedactionDecided, error) {
	if self.following.Load() {
		return nil, ErrRedactionsTagged
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	ask := self.asks[askId]
	if ask == nil || !ask.Open() {
		return nil, ErrRedactionUnknown
	}
	now := self.clock.Now()
	decided := &RedactionDecided{EntryIds: []string{}, ClosedAskIds: []string{ask.Id}}
	for _, id := range ask.EntryIds {
		entry := self.entries[id]
		if entry == nil || entry.State != RedactionStateAsked {
			continue
		}
		self.historyRevision++
		entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs = RedactionStateKept, RedactionDeciderYou,
			RedactionDecidedDropped, now.UnixMilli()
		decided.EntryIds = append(decided.EntryIds, entry.Id)
	}
	self.asksDirty = true
	ask.ClosedMs, ask.Close = now.UnixMilli(), RedactionCloseDropped
	self.file.ShareConfirmed = true
	self.dirty = true
	if err := self.flushWithLock(); err != nil {
		return nil, err
	}
	return decided, nil
}

// What `redact` would do with value (§37.12), before the person confirms. Nothing of value is kept.
func (self *RedactionList) Preview(value []byte) (*RedactionPreview, error) {
	if len(value) == 0 {
		return nil, errors.New("redaction: there is nothing to redact")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	preview := &RedactionPreview{
		Length:     len(value),
		Sample:     len(value) < self.settings.SampleUnderByteCount,
		Standalone: len(value) < self.settings.StandaloneUnderByteCount,
	}
	entries := self.entriesOfWithLock(value)
	if entry := redactionDeciding(entries); entry != nil {
		preview.Listed = entry.State
		preview.Caveats = redactionCaveats(entries)
	}
	return preview, nil
}

// `redact` (§37.12's list row): value joins the list as redact, by its HMAC, length and fingerprint, decided by you,
// so it is redacted wherever it is met from then on; an entry it already has turns to redact. The caller has checked
// that this is the person's own act; value is neither kept nor logged.
func (self *RedactionList) Redact(value []byte) (*RedactionDecided, error) {
	decided, err := self.redact(value)
	if err == nil {
		self.tellRedacted()
		self.tellAnswered(decided.EntryIds)
	}
	return decided, err
}

// Has redacted called after each redaction the person makes, until the answer is called. The list is not locked then.
func (self *RedactionList) onRedacted(redacted func()) (remove func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.redactedCallbacks == nil {
		self.redactedCallbacks = map[int]func(){}
	}
	id := self.redactedNext
	self.redactedNext += 1
	self.redactedCallbacks[id] = redacted
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.redactedCallbacks, id)
	}
}

// Has answered called after each decision the person makes, with the runs that met one of its values, until the answer
// is called. The list is not locked then.
func (self *RedactionList) onAnswered(answered func(runIds []Id)) (remove func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.answeredCallbacks == nil {
		self.answeredCallbacks = map[int]func([]Id){}
	}
	id := self.answeredNext
	self.answeredNext += 1
	self.answeredCallbacks[id] = answered
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.answeredCallbacks, id)
	}
}

// Tells every onAnswered callback of the decision on entryIds.
func (self *RedactionList) tellAnswered(entryIds []string) {
	callbacks, runIds := func() ([]func([]Id), []Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		callbacks, runIds := []func([]Id){}, []Id{}
		for _, answered := range self.answeredCallbacks {
			callbacks = append(callbacks, answered)
		}
		for _, id := range entryIds {
			entry := self.entries[id]
			if entry == nil {
				continue
			}
			met := entry.SeenAgainRunIds
			if entry.FirstSeenRunId != nil {
				met = append([]Id{*entry.FirstSeenRunId}, met...)
			}
			for _, runId := range met {
				if !slices.Contains(runIds, runId) {
					runIds = append(runIds, runId)
				}
			}
		}
		return callbacks, runIds
	}()
	if len(runIds) == 0 {
		return
	}
	for _, answered := range callbacks {
		answered(slices.Clone(runIds))
	}
}

// Tells every onRedacted callback.
func (self *RedactionList) tellRedacted() {
	callbacks := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.redactedCount += 1
		callbacks := []func(){}
		for _, redacted := range self.redactedCallbacks {
			callbacks = append(callbacks, redacted)
		}
		return callbacks
	}()
	for _, redacted := range callbacks {
		redacted()
	}
}

// How often every onRedacted callback was told since the list was made.
func (self *RedactionList) redactedTold() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.redactedCount
}

// Redact, before anyone is told.
func (self *RedactionList) redact(value []byte) (*RedactionDecided, error) {
	if self.following.Load() {
		return nil, ErrRedactionsTagged
	}
	if len(value) == 0 {
		return nil, errors.New("redaction: there is nothing to redact")
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	now := self.clock.Now()
	epoch := self.newestWithLock()
	entries := self.entriesOfWithLock(value)
	entry := redactionDeciding(entries)
	if entry == nil {
		if self.settings.ListEntryCount <= len(self.entries) {
			return nil, fmt.Errorf("%w: the list is full", ErrRedactionListUnavailable)
		}
		entry = &RedactionEntry{Id: hex.EncodeToString(redactionMac(epoch.Key, value)), Epoch: epoch.Epoch, Rule: scrubRuleRedact,
			Class: ScrubClassRedact, FirstSeenMs: now.UnixMilli()}
	}
	entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs = RedactionStateRedact, RedactionDeciderYou,
		RedactionDecidedRedact, now.UnixMilli()
	if entry.Length == 0 {
		self.windowWithLock(entry, value)
	}
	entry.LastCharacters = ""
	for _, other := range entries {
		// the same value under another epoch takes the decision too
		if other != entry {
			other.State, other.DecidedBy, other.DecidedHow, other.DecidedMs = entry.State, entry.DecidedBy, entry.DecidedHow, entry.DecidedMs
			other.LastCharacters = ""
		}
	}
	// who was sent it is the list's own knowledge, which the answer keeps where the history does not read (RedactValue)
	decided := &RedactionDecided{EntryIds: []string{entry.Id}, HistoryRewritePending: true, Unreached: RedactionUnreached, Caveats: redactionCaveats(entries)}
	self.historyRevision++
	if decided.HistoryRewritePending {
		self.historyRedacted = true
		self.redactSurroundingsWithLock()
	}
	self.asksDirty = entry.AskId != "" || self.asksDirty
	decided.ClosedAskIds = self.closeAnsweredWithLock(now)
	self.file.ShareConfirmed = true
	self.dirty = true
	if err := self.flushWithLock(); err != nil {
		return nil, err
	}
	return decided, nil
}

// Notes that each entry went as written to sentTo (§37.10's reads row): the card says so, and the caveat reads it.
func (self *RedactionList) noteSentWithLock(entries []*RedactionEntry, sentTo *RedactionSentTo) {
	if sentTo == nil {
		return
	}
	for _, entry := range entries {
		if slices.ContainsFunc(entry.SentTo, sentTo.goesWith) {
			continue
		}
		entry.SentTo = append(entry.SentTo, *sentTo)
		self.dirty = true
	}
}

// Starts a new epoch of K_r after a suspected leak (§37.6's epochs row): new entries take it, and each old epoch's key
// stays to match the entries made under it.
func (self *RedactionList) Rotate() error {
	if self.following.Load() {
		return ErrRedactionsTagged
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	key := make([]byte, redactionKeyByteCount)
	if _, err := io.ReadFull(self.random, key); err != nil {
		return fmt.Errorf("%w: no randomness for a redaction key", ErrRedactionListUnavailable)
	}
	testHookSecret("K_r", key)
	epoch := &redactionEpoch{Epoch: redactionEpochNumber(key), Key: key, Rotated: true, fingerprint: newScrubFingerprint(key)}
	for _, other := range self.file.Epochs {
		other.Rotated = false
	}
	// the session's variables stay matched under the epoch they were noted in, which this device keeps
	self.file.Epochs = append(self.file.Epochs, epoch)
	self.dirty = true
	return self.flushWithLock()
}

// The keyed rolling fingerprint (§37.6's entry row): each byte read through a table and a base drawn from K_r, so the
// fingerprint says nothing without the key, and a window slides over text in one pass.
type scrubFingerprint struct {
	table [256]uint64
	base  uint64
}

// The fingerprint under key.
func newScrubFingerprint(key []byte) *scrubFingerprint {
	self := &scrubFingerprint{}
	for i := 0; i < 256; i += 1 {
		sum := redactionMac(key, []byte{'f', 'p', byte(i)})
		self.table[i] = binary.BigEndian.Uint64(sum[:8])
	}
	self.base = binary.BigEndian.Uint64(redactionMac(key, []byte("fp-base"))[:8]) | 1
	return self
}

// The fingerprint of value.
func (self *scrubFingerprint) of(value []byte) uint64 {
	fingerprint := uint64(0)
	for _, b := range value {
		fingerprint = fingerprint*self.base + self.table[b]
	}
	return fingerprint
}

// The starts of every window of data, length long, whose fingerprint wanted takes.
func (self *scrubFingerprint) scan(data []byte, length int, wanted func(uint64) bool) []int {
	if length <= 0 || len(data) < length {
		return nil
	}
	top := uint64(1)
	for i := 1; i < length; i += 1 {
		top *= self.base
	}
	hits := []int{}
	fingerprint := self.of(data[:length])
	for start := 0; ; start += 1 {
		if wanted(fingerprint) {
			hits = append(hits, start)
		}
		if start+length == len(data) {
			return hits
		}
		fingerprint = (fingerprint-self.table[data[start]]*top)*self.base + self.table[data[start+length]]
	}
}

// value as 16 hex characters.
func hex64(value uint64) string {
	return fmt.Sprintf("%016x", value)
}

// 16 hex characters as their value.
func strconv64(text string) (uint64, error) {
	data, err := hex.DecodeString(text)
	if err != nil || len(data) != 8 {
		return 0, errors.New("not a fingerprint")
	}
	return binary.BigEndian.Uint64(data), nil
}
