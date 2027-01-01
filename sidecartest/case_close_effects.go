// What a case says happened, and what the stores, ledgers, records and screens show of it (INTEGRATION.md 10.3's
// checks 3 to 6). Each part takes the case's own account as the case acts, and a reader of the product's: the two are
// compared at the close, never one read against itself.

package sidecartest

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/caseexample"
)

// Reads every effect of one kind that landed, each by its key, one landed twice twice.
type CaseEffectRead func(ctx context.Context) ([]string, error)

// The writes, messages, charges and approvals of a case, each of which lands exactly once whatever the case crashes,
// retries, duplicates or reorders (check 3). Safe for concurrent use.
type CaseEffects struct {
	log *CaseLog

	stateLock sync.Mutex
	// how many times each key must have landed, by kind and key: one done, none refused
	kindKeyCounts map[string]map[string]int
	kindReads     map[string]CaseEffectRead
}

func newCaseEffects(log *CaseLog) *CaseEffects {
	return &CaseEffects{
		log:           log,
		kindKeyCounts: map[string]map[string]int{},
		kindReads:     map[string]CaseEffectRead{},
	}
}

func (self *CaseEffects) want(call string, kind string, key string, count int) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		keyCounts := self.kindKeyCounts[kind]
		if keyCounts == nil {
			keyCounts = map[string]int{}
			self.kindKeyCounts[kind] = keyCounts
		}
		if before, ok := keyCounts[key]; ok && before != count {
			keyCounts[key] = -1
			return &CaseUnscriptedError{Piece: "effects", Call: call, Why: "the case says it was both done and refused"}
		}
		keyCounts[key] = count
		return nil
	}()
	self.log.Add("effects", call, kind+" "+key, err)
}

// The person did it, once or through any number of retries: it must have landed once.
func (self *CaseEffects) Did(kind string, key string) {
	self.want("did", kind, key, 1)
}

// The person took back what the case Did: a branch deleted, a share ended. Nothing of it may still stand.
func (self *CaseEffects) Undid(kind string, key string) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.kindKeyCounts[kind][key] != 1 {
			return &CaseUnscriptedError{Piece: "effects", Call: "undid", Why: "the case never said it did it"}
		}
		self.kindKeyCounts[kind][key] = 0
		return nil
	}()
	if err != nil {
		// kept as a contradiction, which the close reports
		self.want("undid", kind, key, 0)
		self.want("undid", kind, key, 1)
		return
	}
	self.log.Add("effects", "undid", kind+" "+key, nil)
}

// The product refused it, or the person declined it: it must not have landed.
func (self *CaseEffects) Refused(kind string, key string) {
	self.want("refused", kind, key, 0)
}

// Where kind's effects are read. A kind the case did and nothing reads is a finding, as is an effect read that the
// case did not do.
func (self *CaseEffects) Read(kind string, read CaseEffectRead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.kindReads[kind] = read
}

func (self *CaseEffects) read(ctx context.Context) (*CaseReading, error) {
	kindKeyCounts, kindReads := func() (map[string]map[string]int, map[string]CaseEffectRead) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		copied := map[string]map[string]int{}
		for kind, keyCounts := range self.kindKeyCounts {
			copied[kind] = maps.Clone(keyCounts)
		}
		return copied, maps.Clone(self.kindReads)
	}()
	reading := NewCaseReading()
	reading.Looked("kinds", len(kindReads))
	for _, kind := range slices.Sorted(maps.Keys(kindKeyCounts)) {
		if kindReads[kind] == nil {
			reading.Findf("the case did %d %s, and nothing reads where they land", len(kindKeyCounts[kind]), kind)
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(kindReads)) {
		keyCounts := kindKeyCounts[kind]
		reading.Looked(kind+" the case did", len(keyCounts))
		landedKeys, err := kindReads[kind](ctx)
		if err != nil {
			reading.Findf("%s did not read: %v", kind, err)
			continue
		}
		landedKeyCounts := map[string]int{}
		for _, key := range landedKeys {
			landedKeyCounts[key] += 1
		}
		for _, key := range slices.Sorted(maps.Keys(keyCounts)) {
			switch want, landed := keyCounts[key], landedKeyCounts[key]; {
			case want < 0:
				reading.Findf("%s %s: the case contradicts itself on whether it was done", kind, key)
			case want != landed:
				reading.Findf("%s %s landed %d times, want %d", kind, key, landed, want)
			}
		}
		for _, key := range slices.Sorted(maps.Keys(landedKeyCounts)) {
			if _, ok := keyCounts[key]; !ok {
				reading.Findf("%s %s landed %d times, and the case never did it", kind, key, landedKeyCounts[key])
			}
		}
	}
	return reading, nil
}

// One line of a ledger, as the product wrote it.
type CaseLedgerLine struct {
	// The line's own id, and what caused it: a payment, a call, a push.
	Id    string
	Cause string
	// The network or account it moves, and by how much: bytes or nanodollars, a debit negative.
	Account string
	Amount  int64
}

// A ledger as the product holds it now.
type CaseLedgerState struct {
	Lines []*CaseLedgerLine
	// What each account held before the case, and holds now.
	OpeningAmounts map[string]int64
	Amounts        map[string]int64
	// What a cause drew, by cause, as another part of the product than the ledger's writer counted it where it passed: a
	// meter that counts twice, or that loses what a service held as it stopped, moves its line and its balance alike, and
	// only this tells.
	CauseDraws map[string]int64
}

type CaseLedgerRead func(ctx context.Context) (*CaseLedgerState, error)

type caseLedgerWant struct {
	account string
	amount  int64
	// amount is the least the cause drew, and not all of it
	atLeast bool
	// amount is the most the cause may have drawn, in one line or in none
	atMost bool
}

// One ledger of the case: transfer in bytes, compute in nanodollars.
type CaseLedger struct {
	name string
	unit string
	log  *CaseLog
	// read once everything the case opened has closed
	after bool

	stateLock sync.Mutex
	read      CaseLedgerRead
	// what each cause must have moved, by cause: an amount of zero is a cause that moved nothing
	causeWants map[string]*caseLedgerWant
	// the causes the case said two different things of
	contradictions []string
}

// cause moved amount on account, once: a credit, or a debit when negative.
func (self *CaseLedger) Moves(cause string, account string, amount int64) {
	self.want("moves", cause, account, amount)
}

// cause was refused, or was free: no line of the ledger may name it.
func (self *CaseLedger) MovesNothing(cause string, account string) {
	self.want("moves nothing", cause, account, 0)
}

// cause drew on account once, and at least least: for a meter that counts what carried the person's bytes, sealed and
// framed, where the case knows only the bytes themselves. The account must still come to its lines exactly.
func (self *CaseLedger) DrawsAtLeast(cause string, account string, least int64) {
	if least <= 0 {
		self.log.Add(self.name+" ledger", "draws at least", cause, &CaseUnscriptedError{Piece: self.name + " ledger", Call: "draws at least", Why: "a least of nothing holds nothing"})
		// a cause that must have moved nothing and did is a finding, so the mistake cannot pass
		self.want("draws at least", cause, account, 0)
		return
	}
	self.wantAmount("draws at least", cause, &caseLedgerWant{account: account, amount: -least, atLeast: true})
}

// cause may have drawn on account, once and at most most: for a meter the case does not steer, such as a relay's, which
// carries a person's frames between their own devices only where no direct path stands. The account must still come to
// its lines exactly.
func (self *CaseLedger) DrawsAtMost(cause string, account string, most int64) {
	if most <= 0 {
		self.log.Add(self.name+" ledger", "draws at most", cause, &CaseUnscriptedError{Piece: self.name + " ledger", Call: "draws at most", Why: "a cause that may draw nothing moves nothing"})
		self.want("draws at most", cause, account, 0)
		return
	}
	self.wantAmount("draws at most", cause, &caseLedgerWant{account: account, amount: -most, atMost: true})
}

// Whether the case said what cause moves, whichever way.
func (self *CaseLedger) Says(cause string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.causeWants[cause] != nil
}

func (self *CaseLedger) want(call string, cause string, account string, amount int64) {
	self.wantAmount(call, cause, &caseLedgerWant{account: account, amount: amount})
}

func (self *CaseLedger) wantAmount(call string, cause string, want *caseLedgerWant) {
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if before := self.causeWants[cause]; before != nil {
			if *before == *want {
				return nil
			}
			self.contradictions = append(self.contradictions, cause)
			return &CaseUnscriptedError{Piece: self.name + " ledger", Call: call, Why: "the case already says otherwise of what this cause moves"}
		}
		self.causeWants[cause] = want
		return nil
	}()
	self.log.Add(self.name+" ledger", call, fmt.Sprintf("%s %s %d %s", cause, want.account, want.amount, self.unit), err)
}

// The case's ledgers (check 4). Safe for concurrent use.
type CaseLedgers struct {
	log *CaseLog

	stateLock sync.Mutex
	ledgers   []*CaseLedger
}

func newCaseLedgers(log *CaseLog) *CaseLedgers {
	return &CaseLedgers{log: log}
}

// A ledger named name in unit, read by read at the close.
func (self *CaseLedgers) Add(name string, unit string, read CaseLedgerRead) *CaseLedger {
	return self.add(name, unit, read, false)
}

// As Add, read once everything the case opened has closed: a service holds what its clients drew until it reports it,
// at the latest as it stops.
func (self *CaseLedgers) AddAfter(name string, unit string, read CaseLedgerRead) *CaseLedger {
	return self.add(name, unit, read, true)
}

func (self *CaseLedgers) add(name string, unit string, read CaseLedgerRead, after bool) *CaseLedger {
	ledger := &CaseLedger{name: name, unit: unit, log: self.log, read: read, after: after, causeWants: map[string]*caseLedgerWant{}}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ledgers = append(self.ledgers, ledger)
	return ledger
}

func (self *CaseLedgers) read(ctx context.Context) (*CaseReading, error) {
	return self.readStage(ctx, false)
}

func (self *CaseLedgers) readAfter(ctx context.Context) (*CaseReading, error) {
	return self.readStage(ctx, true)
}

// Each stage counts every ledger, so a case with none is a finding, and reconciles its own.
func (self *CaseLedgers) readStage(ctx context.Context, after bool) (*CaseReading, error) {
	ledgers := func() []*CaseLedger {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.ledgers)
	}()
	reading := NewCaseReading()
	reading.Looked("ledgers", len(ledgers))
	for _, ledger := range ledgers {
		if ledger.after != after {
			continue
		}
		if err := ledger.reconcile(ctx, reading); err != nil {
			reading.Findf("the %s ledger did not read: %v", ledger.name, err)
		}
	}
	return reading, nil
}

// Holds the ledger to itself, each account's lines adding up to what it holds, and to the case, each cause having moved
// what the case says and nothing else having moved anything.
func (self *CaseLedger) reconcile(ctx context.Context, reading *CaseReading) error {
	state, err := self.read(ctx)
	if err != nil {
		return err
	}
	causeWants, contradictions := func() (map[string]*caseLedgerWant, []string) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return maps.Clone(self.causeWants), slices.Clone(self.contradictions)
	}()
	for _, cause := range contradictions {
		reading.Findf("the case says two different things of %s on the %s ledger", cause, self.name)
	}
	reading.Looked(self.name+" causes", len(causeWants))
	reading.Looked(self.name+" accounts", len(state.Amounts))
	reading.Note(self.name+" lines", fmt.Sprint(len(state.Lines)))

	lineIds := map[string]bool{}
	accountSums := map[string]int64{}
	causeLines := map[string][]*CaseLedgerLine{}
	for _, line := range state.Lines {
		if lineIds[line.Id] {
			reading.Findf("the %s ledger holds line %s twice", self.name, line.Id)
		}
		lineIds[line.Id] = true
		accountSums[line.Account] += line.Amount
		causeLines[line.Cause] = append(causeLines[line.Cause], line)
	}
	for _, account := range slices.Sorted(maps.Keys(accountSums)) {
		if _, ok := state.Amounts[account]; !ok {
			reading.Findf("the %s ledger moves %s, an account outside the case", self.name, account)
		}
	}
	for _, account := range slices.Sorted(maps.Keys(state.Amounts)) {
		if got, want := state.Amounts[account], state.OpeningAmounts[account]+accountSums[account]; got != want {
			reading.Findf("%s holds %d %s on the %s ledger, and its lines come to %d", account, got, self.unit, self.name, want)
		}
	}
	for _, cause := range slices.Sorted(maps.Keys(causeWants)) {
		want, lines := causeWants[cause], causeLines[cause]
		wantLineCount := 1
		if want.amount == 0 {
			wantLineCount = 0
		}
		if want.atMost && len(lines) == 0 {
			continue
		}
		if len(lines) != wantLineCount {
			reading.Findf("%s has %d lines on the %s ledger, want %d", cause, len(lines), self.name, wantLineCount)
		}
		for _, line := range lines {
			amount := "want "
			held := line.Amount == want.amount
			if want.atLeast {
				amount, held = "want at least ", line.Amount <= want.amount
			}
			if want.atMost {
				amount, held = "want at most ", want.amount <= line.Amount && line.Amount < 0
			}
			if line.Account != want.account || !held {
				reading.Findf("%s moved %d %s on %s, %s%d on %s", cause, line.Amount, self.unit, line.Account, amount, want.amount, want.account)
			}
		}
	}
	for _, cause := range slices.Sorted(maps.Keys(state.CauseDraws)) {
		drawn := int64(0)
		for _, line := range causeLines[cause] {
			drawn -= line.Amount
		}
		passed := state.CauseDraws[cause]
		reading.Note(cause+" drew and passed", fmt.Sprintf("%d and %d %s", drawn, passed, self.unit))
		if drawn != passed {
			reading.Findf("%s drew %d %s on the %s ledger, and %d were counted for it where they passed", cause, drawn, self.unit, self.name, passed)
		}
	}
	for _, cause := range slices.Sorted(maps.Keys(causeLines)) {
		if causeWants[cause] == nil {
			moved := int64(0)
			for _, line := range causeLines[cause] {
				moved += line.Amount
			}
			reading.Findf("the %s ledger has %d lines for %s, which the case never did, moving %d %s", self.name, len(causeLines[cause]), cause, moved, self.unit)
		}
	}
	return nil
}

// One entry of a vault or team record as a device reads it back.
type CaseRecordEntry struct {
	// What it records: a run, an approval, a receipt, an erasure.
	Kind string
	Key  string
	// The kind MayHold takes it by, where only some of its kind come on their own time: a device's own RepoAdmin of its
	// member's mailbox. Empty is Kind.
	MayKind string
	// Whose it is, where a record may hold one for each on its own time: a member's vault. Empty is the record's own.
	Of string
	// Checks the entry's evidence: its signature, its proof, its counted statement. nil is an entry with none, which
	// is a finding.
	Verify func(ctx context.Context) error
}

func (self *CaseRecordEntry) name() string {
	return self.Kind + " " + self.Key
}

// Reads a whole record, oldest first.
type CaseRecordRead func(ctx context.Context) ([]*CaseRecordEntry, error)

// One record of the case, and what it must hold.
type CaseRecord struct {
	name string
	log  *CaseLog

	stateLock sync.Mutex
	read      CaseRecordRead
	wantNames []string
	// how many entries of a name in wantNames may stand anywhere
	anywhereCounts map[string]int
	// why an entry the case does not cause may be there, by its kind
	mayReasons map[string]string
	// why the case makes no entry at all; empty where it makes some
	nothingReason string
}

// The next entry the record must hold, in the order the case says them.
func (self *CaseRecord) Holds(kind string, key string) {
	name := (&CaseRecordEntry{Kind: kind, Key: key}).name()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.wantNames = append(self.wantNames, name)
	}()
	self.log.Add(self.name+" record", "holds", name, nil)
}

// An entry the record must hold, wherever it stands among the others: what a device writes as soon as it can, beside what
// the case does meanwhile.
func (self *CaseRecord) HoldsAnywhere(kind string, key string) {
	name := (&CaseRecordEntry{Kind: kind, Key: key}).name()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.wantNames = append(self.wantNames, name)
		self.anywhereCounts[name] += 1
	}()
	self.log.Add(self.name+" record", "holds somewhere", name, nil)
}

// The names without the first count of each that may stand anywhere, in their order.
func caseNamesInOrder(names []string, anywhereCounts map[string]int) []string {
	left := maps.Clone(anywhereCounts)
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		if left[name] <= 0 {
			return false
		}
		left[name] -= 1
		return true
	})
}

// One entry of kind may be there or not, whoever made it, for reason: what a device writes on its own time, which a
// short case ends before. A second one of the same person's is a finding, and so is one whose evidence does not verify.
// An entry that the case states with Holds stays one it must hold.
func (self *CaseRecord) MayHold(kind string, reason string) {
	var err error
	if strings.TrimSpace(kind) == "" || strings.TrimSpace(reason) == "" {
		// not taken, so the entry is a finding when it comes
		err = &CaseUnscriptedError{Piece: self.name + " record", Call: "may hold", Why: "it needs a kind and a reason"}
	} else {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.mayReasons[kind] = reason
		}()
	}
	self.log.Add(self.name+" record", "may hold", kind+": "+reason, err)
}

// The case makes no entry in this record, for reason, so any it holds beyond those it may is a finding: another
// person's, or one a refused step must leave as it was. The record's read answers for having read it.
func (self *CaseRecord) HoldsNothing(reason string) {
	var err error
	if strings.TrimSpace(reason) == "" {
		// not taken, so a record with nothing stated stays a finding
		err = &CaseUnscriptedError{Piece: self.name + " record", Call: "holds nothing", Why: "it needs a reason"}
	} else {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.nothingReason = reason
		}()
	}
	self.log.Add(self.name+" record", "holds nothing", reason, err)
}

// The case's records (check 5). Safe for concurrent use.
type CaseRecords struct {
	log *CaseLog

	stateLock sync.Mutex
	records   []*CaseRecord
}

func newCaseRecords(log *CaseLog) *CaseRecords {
	return &CaseRecords{log: log}
}

// A record named name: a person's vault, a team's record.
func (self *CaseRecords) Add(name string, read CaseRecordRead) *CaseRecord {
	record := &CaseRecord{name: name, log: self.log, read: read, anywhereCounts: map[string]int{}, mayReasons: map[string]string{}}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.records = append(self.records, record)
	return record
}

func (self *CaseRecords) read(ctx context.Context) (*CaseReading, error) {
	records := func() []*CaseRecord {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.Clone(self.records)
	}()
	reading := NewCaseReading()
	reading.Looked("records", len(records))
	for _, record := range records {
		wantNames, anywhereCounts, mayReasons, nothingReason := func() ([]string, map[string]int, map[string]string, string) {
			record.stateLock.Lock()
			defer record.stateLock.Unlock()
			return slices.Clone(record.wantNames), maps.Clone(record.anywhereCounts), maps.Clone(record.mayReasons), record.nothingReason
		}()
		if nothingReason == "" {
			reading.Looked(record.name+" entries the case made", len(wantNames))
		} else {
			reading.Note("the case writes nothing to the "+record.name+" record", nothingReason)
		}
		entries, err := record.read(ctx)
		if err != nil {
			reading.Findf("the %s record did not read: %v", record.name, err)
			continue
		}
		names := []string{}
		took := map[[2]string]bool{}
		// how many entries of a name the case states beyond those that come on no time but the case's: an entry that
		// tells itself from others of its name by its MayKind is a stated one only while one is owed, and where more
		// such entries are left than are owed, the one that stands where the case states it
		owedCounts, leftCounts := map[string]int{}, map[string]int{}
		for _, name := range wantNames {
			owedCounts[name] += 1
		}
		for _, entry := range entries {
			if entry.MayKind == "" {
				owedCounts[entry.name()] -= 1
			} else {
				leftCounts[entry.name()] += 1
			}
		}
		for _, entry := range entries {
			mayKind := cmp.Or(entry.MayKind, entry.Kind)
			of := [2]string{mayKind, entry.Of}
			stated := slices.Contains(wantNames, entry.name())
			if entry.MayKind != "" {
				name := entry.name()
				standsThere := len(names) < len(wantNames) && wantNames[len(names)] == name
				stated = 0 < owedCounts[name] && (standsThere || leftCounts[name] <= owedCounts[name])
				leftCounts[name] -= 1
			}
			if reason, ok := mayReasons[mayKind]; ok && !took[of] && !stated {
				// one, and the next is held to the case like any other
				took[of] = true
				reading.Note("on its own time, "+entry.name(), reason)
			} else {
				names = append(names, entry.name())
				if entry.MayKind != "" {
					owedCounts[entry.name()] -= 1
				}
			}
			if entry.Verify == nil {
				reading.Findf("the %s record's %s carries no evidence", record.name, entry.name())
			} else if err := entry.Verify(ctx); err != nil {
				reading.Findf("the %s record's %s does not verify: %v", record.name, entry.name(), err)
			}
		}
		if !slices.Equal(caseNamesInOrder(names, anywhereCounts), caseNamesInOrder(wantNames, anywhereCounts)) ||
			!slices.Equal(slices.Sorted(slices.Values(names)), slices.Sorted(slices.Values(wantNames))) {
			reading.Findf("the %s record holds [%s], want [%s]", record.name, strings.Join(names, ", "), strings.Join(wantNames, ", "))
		}
	}
	return reading, nil
}

// One thing a device showed.
type caseShown struct {
	device string
	what   string
	text   string
}

// One thing a device must say.
type caseSaying struct {
	device string
	what   string
	parts  []string
}

// What every device of the person shows, held to what happened (check 6). Safe for concurrent use.
type CaseScreens struct {
	log *CaseLog
	// hears what was shown and what is asked of it, in order
	steps *caseexample.Recorder

	stateLock sync.Mutex
	devices   []string
	// the devices the case admitted, whether or not it says what they show
	admitted []string
	showns   []*caseShown
	sayings  []*caseSaying
	readers  map[string]map[string]func(ctx context.Context) (string, error)
}

func newCaseScreens(log *CaseLog, steps *caseexample.Recorder) *CaseScreens {
	return &CaseScreens{log: log, steps: steps, readers: map[string]map[string]func(ctx context.Context) (string, error){}}
}

func (self *CaseScreens) addDeviceWithLock(device string) {
	if !slices.Contains(self.devices, device) {
		self.devices = append(self.devices, device)
	}
}

// A device of the person. One that never says what happened is a finding.
func (self *CaseScreens) Device(device string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addDeviceWithLock(device)
}

// A device the case admitted to one of its networks. The receipt names each that never has to say what happened: a
// builder nobody looks at, or a screen the case forgot.
func (self *CaseScreens) Admitted(device string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.admitted, device) {
		self.admitted = append(self.admitted, device)
	}
}

// What device showed as the case ran: a CLI's output, a file as the app opened it, a view's rows. The privacy check
// looks here for each canary, since one that no device ever showed proves nothing.
func (self *CaseScreens) Showed(device string, what string, text string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.addDeviceWithLock(device)
		self.showns = append(self.showns, &caseShown{device: device, what: what, text: text})
	}()
	self.log.Add(device, "showed "+what, fmt.Sprintf("%d bytes", len(text)), nil)
	self.steps.Shown(device, what, text)
}

// device must say every part of parts in what it shows as what: in what it Showed, or in what Reads gives at the close.
func (self *CaseScreens) Says(device string, what string, parts ...string) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.addDeviceWithLock(device)
		self.sayings = append(self.sayings, &caseSaying{device: device, what: what, parts: parts})
	}()
	self.log.Add(device, "says "+what, fmt.Sprintf("%d parts", len(parts)), nil)
	self.steps.Says(device, what, parts)
}

// device refused something: what it shows must name the cause and the next step.
func (self *CaseScreens) SaysError(device string, what string, cause string, nextStep string) {
	self.Says(device, what, cause, nextStep)
}

// Reads what device shows as what at the close, from the surface its app binds.
func (self *CaseScreens) Reads(device string, what string, read func(ctx context.Context) (string, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.addDeviceWithLock(device)
	if self.readers[device] == nil {
		self.readers[device] = map[string]func(ctx context.Context) (string, error){}
	}
	self.readers[device][what] = read
}

// Whether any device ever showed text.
func (self *CaseScreens) showedText(text string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.ContainsFunc(self.showns, func(shown *caseShown) bool { return strings.Contains(shown.text, text) })
}

func (self *CaseScreens) read(ctx context.Context) (*CaseReading, error) {
	devices, admitted, showns, sayings, readers := func() ([]string, []string, []*caseShown, []*caseSaying, map[string]map[string]func(ctx context.Context) (string, error)) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		copied := map[string]map[string]func(ctx context.Context) (string, error){}
		for device, whatReads := range self.readers {
			copied[device] = maps.Clone(whatReads)
		}
		return slices.Clone(self.devices), slices.Clone(self.admitted), slices.Clone(self.showns), slices.Clone(self.sayings), copied
	}()
	reading := NewCaseReading()
	reading.Looked("devices", len(devices))
	reading.Looked("sayings", len(sayings))
	unasked := slices.DeleteFunc(admitted, func(device string) bool { return slices.Contains(devices, device) })
	if 0 < len(unasked) {
		slices.Sort(unasked)
		reading.Note("admitted and never asked what they show", strings.Join(unasked, ", "))
	}
	texts := map[string][]string{}
	for _, shown := range showns {
		key := shown.device + "\x00" + shown.what
		texts[key] = append(texts[key], shown.text)
	}
	for _, device := range slices.Sorted(maps.Keys(readers)) {
		for _, what := range slices.Sorted(maps.Keys(readers[device])) {
			text, err := readers[device][what](ctx)
			if err != nil {
				reading.Findf("%s does not show its %s: %v", device, what, err)
				continue
			}
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.showns = append(self.showns, &caseShown{device: device, what: what, text: text})
			}()
			self.steps.Shown(device, what, text)
			// the close's own reading stands for what the device shows now
			texts[device+"\x00"+what] = []string{text}
		}
	}
	for _, device := range devices {
		if !slices.ContainsFunc(sayings, func(saying *caseSaying) bool { return saying.device == device }) {
			reading.Findf("%s never has to say what happened", device)
		}
	}
	slices.SortStableFunc(sayings, func(a *caseSaying, b *caseSaying) int { return cmp.Compare(a.device, b.device) })
	for _, saying := range sayings {
		shownTexts := texts[saying.device+"\x00"+saying.what]
		if len(shownTexts) == 0 {
			reading.Findf("%s never showed its %s", saying.device, saying.what)
			continue
		}
		if len(saying.parts) == 0 {
			reading.Findf("nothing is asked of %s's %s", saying.device, saying.what)
		}
		for _, part := range saying.parts {
			if part == "" {
				reading.Findf("an empty part is asked of %s's %s", saying.device, saying.what)
			} else if !slices.ContainsFunc(shownTexts, func(text string) bool { return strings.Contains(text, part) }) {
				reading.Findf("%s's %s does not say %q: %q", saying.device, saying.what, part, caseClip(shownTexts[len(shownTexts)-1], 400))
			}
		}
	}
	return reading, nil
}

// The start of text, for a finding's line.
func caseClip(text string, byteCount int) string {
	if len(text) <= byteCount {
		return text
	}
	return text[:byteCount] + "..."
}
