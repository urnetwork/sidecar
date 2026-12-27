// §5.6's alarm row on the device (CORE-M2-03, D-CORE-13, R-CORE-17): one watcher on the installed authority's
// AddEntryCallback turns each applied entry's effects and recovery verdicts into this device's alarms, TEAM-M2-05's
// verdicts being the same for every device and the alarm each device's own:
//
//	admission_alarm      on member M's devices, every admission under M none of them signed, recovery-key ones
//	                     included; approval_pending beside it for one M has not consented
//	approval_pending     on each device whose signature an AdminSet member's new device still waits for, its
//	                     admission's proposal (identity_admission_signing.go)
//	recovery_rebind      on each of M's devices, every RecoveryRebind of M it did not itself sign, another device of
//	                     M's included, each binding of M a cascade voids, and each compromise rebind, its own too. For
//	                     the last two it names the span this device's keychain.wrap was sealed to the code that goes:
//	                     a backup from inside it opens with that code
//	recovery_window      on every member device, while an authority statement with a recovery-key signature is
//	                     pending, from its window start p
//	recovery_unseen      when the window activates under 72 h minus 10 min after this device applied p, or though
//	                     this device's person vetoed it, their veto never having landed, or a valid veto first
//	                     verifies only after this device applied the activation
//	admissions_near_cap  on admin devices, from 90% of config_admissions, once each time the count rises past it,
//	                     with one cleanup item open while the count stays there (§7.10's cleanup row,
//	                     identity_cleanup.go); the cap is the entry's where the authority gives one, else the one GET
//	                     /sidecar/limits last answered (QD-250), which no reader derives from the log
//
// §7.9's time row compares device-local application times, never api's entry times, which are server-asserted: so
// the watcher keeps, per window, the time this device applied p, by its own clock. What it has raised persists in
// the core namespace's alarms record with the newest entry it applied, so an entry it is told again raises nothing
// twice (at least once: a kill between an alarm and its record raises it once more). Each alarm that a person answers
// also opens an approval item, which PendingApprovals lists until DecideApproval closes it, and again, under a new id,
// where the statement of their answer was refused or lapsed (identity_approvals.go).
//
// The config client keeps an entry before it tells it (QD-669) and tells it once, so what the watcher missed never comes
// again by itself: the entries a device applied after a start, before its authority was installed, as after each stretch
// it was off; and those applied while the keychain was locked or did not take the record. So the record's newest entry
// says where to go on, and at each installation, at each entry past the next one and as the keychain opens again the
// watcher has the log told from there (config_client_replay.go). A device with no record yet begins at its own
// admission. A window that opened and closed meanwhile is told by how it ended alone.
//
// head_alarm, member_added, member_removed, key_changed and refused come from the components that see them (§6.4's
// HeadStopState, gkm's upkeep, the MLS groups), which relay them through Sidecar.Alarm. Evidence and events carry
// opaque ids only (I-13).
//
// On every leg: root Id, no connect type. The watcher runs on the follower's goroutine and holds no lock while it
// emits.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The keychain record of the core's namespace holding what the watcher has applied and raised.
const sidecarAlarmRecordName = "alarms"

// admissions_near_cap's threshold, 90% of config_admissions as tenths (§7.10's cleanup row): the list's own value,
// which TEAM-M4-01's CleanupList(state, cap), a pure function every admin device answers alike, reads beside the
// alarm, so it stays here until that function takes it from a settings object (QD-706's sweep). §7.9's Recovery
// window and §5.6's tolerance on it are SidecarAlarmSettings'.
const sidecarAdmissionsNearCapTenths = 9

// The kinds of approval item an alarm opens (§18.5's GetPending; CORE-M2-04 dispatches on these).
const (
	// An admission this device may sign, or cosign at k > 1.
	SidecarApprovalAdmission = "admission"
	// An admission under this device's member none of its devices signed: approve signs OwnerConfirm, revoke runs
	// RevokeDevice, deny dismisses.
	SidecarApprovalAdmissionAlarm = "admission_alarm"
	// A recovery window pending: deny signs RecoveryVeto.
	SidecarApprovalRecoveryWindow = "recovery_window"
	// A RecoveryRebind this device did not sign, or a voided binding: revoke offers a compromise revocation.
	SidecarApprovalRecoveryRebind = "recovery_rebind"
	// A recovery activated too soon for this device to have seen it: revoke offers the recovered device's revocation.
	SidecarApprovalRecoveryUnseen = "recovery_unseen"
	// admissions_near_cap's cleanup list (§7.10, CORE-M6-04).
	SidecarApprovalCleanup = "cleanup"
)

// One window as this device holds it.
type sidecarAlarmWindow struct {
	ProposalId string `json:"proposal_id"`
	Start      uint64 `json:"start"`
	// when this device applied p, by its own clock, ms
	AppliedAtMs int64 `json:"applied_at_ms"`
	// when this device applied the activation, ms; zero before
	ActivatedAtMs int64 `json:"activated_at_ms,omitempty"`
	MemberId      Id    `json:"member_id"`
	SidecarId     *Id   `json:"sidecar_id,omitempty"`
	Closed        bool  `json:"closed,omitempty"`
}

// The proof an admission item came with, verified against the invite each time it counts.
type sidecarMemberJoinProof struct {
	InviteId Id     `json:"invite_id"`
	Mac      []byte `json:"mac"`
	// the log held the member once, so a member it holds no longer was removed
	MemberStood bool `json:"member_stood,omitempty"`
}

// One open item a person answers.
type sidecarApprovalRecord struct {
	ItemId    Id     `json:"item_id"`
	Kind      string `json:"kind"`
	SidecarId *Id    `json:"sidecar_id,omitempty"`
	MemberId  *Id    `json:"member_id,omitempty"`
	// a window's or a proposal's 32-byte id, hex
	ProposalId string `json:"proposal_id,omitempty"`
	// the entry that opened it, where a compromise revocation's since_n starts
	Position   uint64 `json:"position"`
	RaisedAtMs int64  `json:"raised_at_ms"`
	// this device refuses the recovery the item is about, and its log goes no further until that is reversed
	Refused  bool   `json:"refused,omitempty"`
	Decided  bool   `json:"decided,omitempty"`
	Decision string `json:"decision,omitempty"`
	// an admission request's: the new device's identity key and the capabilities its admission carries
	IdentityPublicKey []byte                 `json:"identity_public_key,omitempty"`
	Capabilities      uint32                 `json:"capabilities,omitempty"`
	Browser           *BrowserAdmissionTerms `json:"browser,omitempty"`
	// the proof of the invite an invited person's first device joins by
	Join *sidecarMemberJoinProof `json:"join,omitempty"`
	// an admission proposal's, from the verified state at each read (openApprovals), never kept: the signatures that
	// count so far, how many it takes, whether this device's member's is one, and when the window began that a recovery
	// key's waits out
	signatureCount   int
	signaturesNeeded int
	signed           bool
	windowTimeMs     int64
	// how often a statement that answered the item was dropped before it landed, and the newest such answer: an open
	// item with one is asked again (askAgainAfter)
	DropCount       int    `json:"drop_count,omitempty"`
	DroppedDecision string `json:"dropped_decision,omitempty"`
	// the id the item was first opened under, once it is asked again under another
	FirstItemId *Id `json:"first_item_id,omitempty"`
	// an act of this device's person that waits for others, a proposal item's alone (identity_own_proposals.go)
	Proposal *sidecarOwnProposal `json:"proposal,omitempty"`
}

// The persisted record.
type sidecarAlarmRecord struct {
	Version int `json:"version"`
	// the newest entry applied
	AppliedThrough uint64 `json:"applied_through"`
	// the log that entry is of, by its genesis: a device that joined another store's log goes by another's positions.
	// Empty in a record written before it was kept, which is of the log at hand
	LogGenesis []byte                         `json:"log_genesis,omitempty"`
	Windows    map[string]*sidecarAlarmWindow `json:"windows"`
	Items      []*sidecarApprovalRecord       `json:"items"`
	// admissions_near_cap was raised at this count, so it raises again only once the count rises past it
	NearCapRaisedCount int `json:"near_cap_raised_count,omitempty"`
	// the AdminSet's members as the newest entry that named them left it, whose devices veto and alarm near the cap
	AdminMemberIds []Id `json:"admin_member_ids,omitempty"`
}

// The watcher's state on a Sidecar, under its own lock.
type sidecarAlarms struct {
	// held from reading how far the record goes to recording what came after, so an installation and an entry, which come
	// on goroutines of their own, raise nothing twice. Taken before stateLock, and never held while an event goes out
	entryLock sync.Mutex
	stateLock sync.Mutex
	// the record may lack entries this device applied: none was read, or it did not take them
	behind bool
	// the items told of though the record did not take them, so a record that goes on failing tells of each once
	unrecorded map[Id]bool
	// the subscription to the installed authority's entries
	removeCallback func()
	// config_admissions as GET /sidecar/limits last answered it (QD-250; identity_cleanup.go reads it), which
	// admissions_near_cap compares the count with where an entry carries no cap of its own: 0 before any read and
	// for a tier that does not include admissions, -1 for none; either puts nothing near a cap
	admissionCap int
	// ends the watch of the acts that wait for others (identity_own_proposals.go)
	stopProposals func() bool
}

// §7.10's cleanup on a Sidecar (identity_cleanup.go), under its own lock, which is never held while the alarm lock is
// taken. Plain values, so this file, which the forwarding leg links, holds them while the cleanup's code stays off
// that leg, which admits no Worker and raises no alarm.
type sidecarCleanups struct {
	stateLock sync.Mutex
	// when GET /sidecar/limits last answered config_admissions, by this device's clock; zero before
	capReadAt time.Time
	// a read runs now, off the follower's goroutine
	capReading bool
	// the list a person was shown, by item: its ListId, which a revoke answer signs only while the list at the tip
	// still has it
	previews map[Id]Id
}

// Subscribes the watcher to authority's entries, ending any earlier subscription. nil ends it.
func (self *Sidecar) authorityInstalled(authority SidecarAuthority) {
	var previous func()
	func() {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		previous = self.alarms.removeCallback
		self.alarms.removeCallback = nil
	}()
	if previous != nil {
		previous()
	}
	if authority == nil {
		return
	}
	// keychain.wrap's recovery copy comes to the member's current binding as this authority's newest state has it,
	// and again at each entry, before the entry's alarms, so a void's alarm names the span the void just ended
	if pin := authority.Pin(); pin != nil {
		if err := self.syncRecoverySeal(authority, pin); err != nil && !errors.Is(err, ErrSidecarNoIdentity) {
			self.log.Warningf("[keys]keychain.wrap's recovery copy was not brought to the current binding: %s", err)
		}
	}
	self.wakeForAdmittedStartOver(authority)
	remove := authority.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		self.wakeForAdmittedStartOver(authority)
		if !entry.PastHold {
			// an entry past a hold comes again after the update, which its alarms and a revocation's own commits wait for
			self.applyRecoverySealEntry(authority, entry)
			self.applyAlarmEntry(authority, entry)
			self.applyRevokeEntry(authority, entry)
			for _, kind := range sidecarApprovalKinds {
				if kind.entryApplied != nil {
					kind.entryApplied(self, authority, entry)
				}
			}
		}
		self.notifySidecarEntryListeners(entry)
		if sidecarRecoveryBindingMoved(entry) {
			self.recoveryBindingChanged()
		}
	})
	func() {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		self.alarms.removeCallback = remove
	}()
	// what this authority's state holds already comes in no entry
	self.applyAlarmEntry(authority, nil)
	self.closeSettledItems(authority)
	self.settleOwnProposals(authority, nil, false)
	self.watchOwnProposals()
	self.notifySidecarEntryListeners(nil)
	self.recoveryBindingChanged()
}

// Whether the entry bound, replaced or voided a member's recovery code.
func sidecarRecoveryBindingMoved(entry *SidecarAuthorityEntry) bool {
	return 0 < len(entry.VoidedBindings) || slices.ContainsFunc(entry.Effects, func(effect *SidecarAuthorityEffect) bool {
		return effect.Type == bridge.SignedType_SIGNED_RECOVERY_BIND || effect.Type == bridge.SignedType_SIGNED_RECOVERY_REBIND
	})
}

// A phone's storage screen says whether the member's code opens its island after a restore (BackupRecovery).
func (self *Sidecar) recoveryBindingChanged() {
	if self.storagePhone() {
		self.StorageChanged()
	}
}

// Has the run loop drop what this network's start overs kept, once authority names the device in place admitted.
func (self *Sidecar) wakeForAdmittedStartOver(authority SidecarAuthority) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return
	}
	if self.instance.keepsForAdmission(*networkId) && self.letInBy(authority) {
		self.wake()
	}
}

// Whether authority's log shows this device admitted by an act of the network's, and not only by having started that log.
func (self *Sidecar) letInBy(authority SidecarAuthority) bool {
	// a sign-out may end the identity between the two looks at the log
	identity := self.currentIdentity()
	return identity != nil && self.admittedBy(authority) && !foundedAlone(authority, identity.SidecarId)
}

// The record as persisted, or a fresh one.
func (self *Sidecar) loadAlarmRecord() (*sidecarAlarmRecord, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	encoded, err := secrets.Get(sidecarAlarmRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return &sidecarAlarmRecord{Version: 1, Windows: map[string]*sidecarAlarmWindow{}}, nil
	}
	if err != nil {
		return nil, err
	}
	record := &sidecarAlarmRecord{}
	if err := json.Unmarshal(encoded, record); err != nil || record.Version != 1 {
		return nil, fmt.Errorf("%w: the alarm record", ErrSidecarStoreFailed)
	}
	if record.Windows == nil {
		record.Windows = map[string]*sidecarAlarmWindow{}
	}
	return record, nil
}

// Persists the record.
func (self *Sidecar) persistAlarmRecord(record *sidecarAlarmRecord) error {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return ErrSidecarNoIdentity
	}
	// closed windows and decided items past the newest entry's window are history the watcher no longer needs
	for proposalId, window := range record.Windows {
		if window.Closed {
			delete(record.Windows, proposalId)
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return secrets.Put(sidecarAlarmRecordName, encoded)
}

// An item's id: the first 16 bytes of SHA-256(kind || subject || position), so each fact opens one item.
func sidecarApprovalItemId(kind string, subject []byte, position uint64) Id {
	hash := sha256.New()
	hash.Write([]byte(kind))
	hash.Write([]byte{0x00})
	hash.Write(subject)
	hash.Write([]byte(fmt.Sprintf(":%d", position)))
	var id Id
	copy(id[:], hash.Sum(nil))
	return id
}

// Opens an item once, and answers the id it goes by: its own, or a newer one where it is asked again.
func (self *sidecarAlarmRecord) open(item *sidecarApprovalRecord) Id {
	for _, existing := range self.Items {
		if existing.ItemId == item.ItemId || existing.FirstItemId != nil && *existing.FirstItemId == item.ItemId {
			return existing.ItemId
		}
	}
	self.Items = append(self.Items, item)
	return item.ItemId
}

// Whether this device's person last answered a proposal's window with a veto. A late recovery cosign restarts the
// window under an item of its own, and one they left open takes back nothing they answered before.
func (self *sidecarAlarmRecord) vetoed(proposalId string) bool {
	for _, item := range slices.Backward(self.Items) {
		if item.Kind != SidecarApprovalRecoveryWindow || item.ProposalId != proposalId {
			continue
		}
		answer := item.Decision
		if !item.Decided {
			answer = item.DroppedDecision
		}
		if answer != "" {
			return answer == SidecarDecisionDeny
		}
	}
	return false
}

// Whether signers include one of devices, each a sidecar's admission.
func sidecarSignedByOneOf(signers []ConfigSigner, devices []*AclSidecar) bool {
	for _, signer := range signers {
		if signer.Kind != ConfigSignerSidecar {
			continue
		}
		for _, device := range devices {
			if device.Row != nil && bytes.Equal(device.Row.GetSidecarId(), signer.SidecarId.Bytes()) {
				return true
			}
		}
	}
	return false
}

// Whether signers include sidecarId.
func sidecarSignedBy(signers []ConfigSigner, sidecarId Id) bool {
	return slices.ContainsFunc(signers, func(signer ConfigSigner) bool {
		return signer.Kind == ConfigSignerSidecar && signer.SidecarId == sidecarId
	})
}

// The sidecar signer among signers, nil for none.
func sidecarSignerOf(signers []ConfigSigner) *Id {
	for _, signer := range signers {
		if signer.Kind == ConfigSignerSidecar {
			sidecarId := signer.SidecarId
			return &sidecarId
		}
	}
	return nil
}

// What one entry's alarms need of the verified state, read before the record's lock, so no authority call runs
// under it (connect/CODESTYLE.md:234).
type sidecarAlarmFacts struct {
	// this device is a member device: admitted, not revoked, untagged and not ephemeral (§7.9's leaves row)
	memberDevice bool
	memberId     Id
	// per sidecar an entry admits under this device's member: whether none of the member's other devices signed it,
	// and whether the member has not consented to it
	admissions map[Id]*sidecarAlarmAdmissionFacts
	// the item of an admission proposal the entry carried that this device's member may cosign, nil for none
	proposed *sidecarApprovalRecord
}

// One entry the watcher applies, with its facts; standing for what the newest state holds, which is no entry.
type sidecarAlarmStep struct {
	entry    *SidecarAuthorityEntry
	facts    *sidecarAlarmFacts
	standing bool
}

// One alarm, and the item that asks about it.
type sidecarRaisedAlarm struct {
	event  SidecarEvent
	itemId Id
}

// One admission's facts.
type sidecarAlarmAdmissionFacts struct {
	unsigned    bool
	unconsented bool
}

// Reads what entry's alarms need of authority, as this device stands in it now.
func sidecarReadAlarmFacts(authority SidecarAuthority, identity *SidecarIdentity, entry *SidecarAuthorityEntry) *sidecarAlarmFacts {
	facts := &sidecarAlarmFacts{admissions: map[Id]*sidecarAlarmAdmissionFacts{}}
	own := authority.Admission(identity.SidecarId)
	facts.memberDevice = own != nil && own.Row != nil && own.Row.GetRevokedAt() == 0 && len(own.TagIds) == 0 && !own.Ephemeral
	if !facts.memberDevice {
		return facts
	}
	facts.memberId = own.MemberId
	for _, effect := range entry.Effects {
		if effect.Type != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
			continue
		}
		admit := &protocol.SidecarAdmit{}
		if proto.Unmarshal(effect.Body, admit) != nil {
			continue
		}
		admittedId, err := IdFromBytes(admit.GetSidecarId())
		admittedMemberId, memberErr := IdFromBytes(admit.GetMemberId())
		if err != nil || memberErr != nil || admittedMemberId != facts.memberId || admittedId == identity.SidecarId || entry.admitsReversed(admittedId) {
			continue
		}
		devices := slices.DeleteFunc(authority.MemberDevices(facts.memberId), func(device *AclSidecar) bool {
			return device.Row == nil || bytes.Equal(device.Row.GetSidecarId(), admittedId.Bytes())
		})
		// a device revoked since waits for nobody's consent, though one that heard of it late still says it was let in
		admitted := authority.Admission(admittedId)
		revoked := admitted != nil && admitted.Row != nil && admitted.Row.GetRevokedAt() != 0
		facts.admissions[admittedId] = &sidecarAlarmAdmissionFacts{
			unsigned: !sidecarSignedByOneOf(effect.Signers, devices),
			unconsented: !revoked && !admit.GetEphemeral() && !authority.Consented(admittedId, facts.memberId) &&
				!sidecarEnclaveConsented(authority, admit, effect.Signers, facts.memberId),
		}
	}
	return facts
}

// Whether admit is an agents' enclave of the member's that one of their consented devices admitted. The enclave is then
// consented as one of its sponsor's devices (DESIGN-COMPUTE §11.4, CO-43), though its tags keep §8.5's predicate from
// ever answering so, and there is nothing to ask the person a second time.
func sidecarEnclaveConsented(authority SidecarAuthority, admit *protocol.SidecarAdmit, signers []ConfigSigner, memberId Id) bool {
	return configAdmitEnclave(admit) && slices.ContainsFunc(signers, func(signer ConfigSigner) bool {
		return signer.Kind == ConfigSignerSidecar && authority.Consented(signer.SidecarId, memberId)
	})
}

// Applies one entry, nil for none, and whatever the log holds before it that the record lacks: raises their alarms,
// records them and the windows, then emits, once per entry.
func (self *Sidecar) applyAlarmEntry(authority SidecarAuthority, entry *SidecarAuthorityEntry) {
	if entry != nil && entry.Pin == nil {
		return
	}
	if entry != nil && entry.Landed {
		// it brings nothing but what came before it
		entry = nil
	}
	identity := self.currentIdentity()
	if identity == nil {
		self.noteAlarmsBehind(true)
		return
	}
	raised, unheard, askedAgain, err := self.recordEntryAlarms(authority, identity, entry)
	if err != nil && !errors.Is(err, ErrSidecarNoIdentity) {
		self.log.Warningf("[identity]an entry's alarms were not recorded: %s", err)
	}
	for _, alarm := range raised {
		self.emitEvent(alarm.event)
	}
	if askedAgain {
		self.closeSettledItems(authority)
	}
	// the acts this device signed among what it had not heard, as applyOwnProposalEntry opens them
	opened := false
	for _, unheardEntry := range unheard {
		if unheardEntry.Signed == nil || !sidecarSignedBy(unheardEntry.Signers, identity.SidecarId) {
			continue
		}
		if item := self.ownProposalOfEntry(authority, unheardEntry); item != nil {
			opened = true
			if _, err := self.openOwnProposal(item); err != nil {
				self.log.Warningf("[identity]a proposal that waits for others was not recorded: %s", err)
			}
		}
	}
	if opened {
		self.settleOwnProposals(authority, nil, false)
	}
}

// What entry's alarms need, the item of an admission it proposes among it.
func (self *Sidecar) alarmFacts(authority SidecarAuthority, identity *SidecarIdentity, entry *SidecarAuthorityEntry) *sidecarAlarmFacts {
	facts := sidecarReadAlarmFacts(authority, identity, entry)
	if facts.memberDevice {
		facts.proposed = self.admissionProposedAt(authority, entry)
	}
	return facts
}

// applyAlarmEntry's work on the record: what it raised, the entries it was told only now that follow what the record
// held, and whether an item is asked again.
func (self *Sidecar) recordEntryAlarms(authority SidecarAuthority, identity *SidecarIdentity, entry *SidecarAuthorityEntry) (raised []sidecarRaisedAlarm, unheard []*SidecarAuthorityEntry, askedAgain bool, returnErr error) {
	self.alarms.entryLock.Lock()
	defer self.alarms.entryLock.Unlock()
	defer func() {
		self.noteAlarmsBehind(returnErr != nil)
	}()
	record, err := func() (*sidecarAlarmRecord, error) {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		return self.loadAlarmRecord()
	}()
	if err != nil {
		return nil, nil, false, err
	}
	// the verified state is read outside the record's lock
	steps, start := self.missedAlarmSteps(authority, identity, record, entry)
	if start == nil || start.through == record.AppliedThrough {
		for _, step := range steps {
			if !step.standing {
				unheard = append(unheard, step.entry)
			}
		}
	}
	if len(steps) == 0 && entry != nil {
		steps = append(steps, &sidecarAlarmStep{entry: entry, facts: self.alarmFacts(authority, identity, entry)})
	}
	if len(steps) == 0 {
		return nil, nil, false, nil
	}

	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	record, err = self.loadAlarmRecord()
	if err != nil {
		return nil, nil, false, err
	}
	before, err := json.Marshal(record)
	if err != nil {
		return nil, nil, false, err
	}
	if start != nil {
		record.startAt(start)
	}
	for _, step := range steps {
		n := step.entry.Pin.GetVersion()
		if !step.standing && n <= record.AppliedThrough {
			// told again: raised already
			continue
		}
		raised = append(raised, self.alarmsOfEntry(step.facts, identity, step.entry, record)...)
		record.AppliedThrough = max(record.AppliedThrough, n)
	}
	// nothing is told of a question that a later one of these entries answered
	raised = slices.DeleteFunc(raised, func(alarm sidecarRaisedAlarm) bool {
		return self.alarms.unrecorded[alarm.itemId] || slices.ContainsFunc(record.Items, func(item *sidecarApprovalRecord) bool {
			return item.ItemId == alarm.itemId && item.Decided
		})
	})
	askedAgain = slices.ContainsFunc(record.Items, (*sidecarApprovalRecord).asksAgain)
	if after, err := json.Marshal(record); err == nil && bytes.Equal(before, after) {
		return raised, unheard, askedAgain, nil
	}
	if err := self.persistAlarmRecord(record); err != nil {
		if self.alarms.unrecorded == nil {
			self.alarms.unrecorded = map[Id]bool{}
		}
		for _, alarm := range raised {
			self.alarms.unrecorded[alarm.itemId] = true
		}
		return raised, unheard, askedAgain, err
	}
	self.alarms.unrecorded = nil
	return raised, unheard, askedAgain, nil
}

// Where a record goes on in a log it holds nothing of: the log's genesis, and the entry it takes as applied.
type sidecarAlarmStart struct {
	logGenesis []byte
	through    uint64
}

// Goes on at start, in a log this record held nothing of. What it held of another log's windows is over: nothing here
// moves them.
func (self *sidecarAlarmRecord) startAt(start *sidecarAlarmStart) {
	if 0 < self.AppliedThrough && !bytes.Equal(self.LogGenesis, start.logGenesis) && 0 < len(self.LogGenesis) {
		for proposalId := range self.Windows {
			self.closeItems(SidecarApprovalRecoveryWindow, proposalId)
		}
		self.Windows = map[string]*sidecarAlarmWindow{}
		self.AdminMemberIds = nil
		self.NearCapRaisedCount = 0
	}
	self.LogGenesis, self.AppliedThrough = start.logGenesis, start.through
}

// The steps this device applied unheard, entry's own among them, oldest first and what stands now last, from an authority
// that tells its entries again: none where record holds everything before entry. The start says where a record goes on
// that holds nothing of this log or does not say whose it is; nil keeps the record's own.
func (self *Sidecar) missedAlarmSteps(authority SidecarAuthority, identity *SidecarIdentity, record *sidecarAlarmRecord, entry *SidecarAuthorityEntry) ([]*sidecarAlarmStep, *sidecarAlarmStart) {
	replay, ok := authority.(SidecarAuthorityReplay)
	if !ok {
		return nil, nil
	}
	logGenesis, through := replay.LogGenesis(), record.AppliedThrough
	var start *sidecarAlarmStart
	switch {
	case through == 0 || 0 < len(record.LogGenesis) && !bytes.Equal(record.LogGenesis, logGenesis):
		// an admission asks nothing of the device it let in, and what came before it was not this device's to hear
		through = authority.Pin().GetVersion()
		if own := authority.Admission(identity.SidecarId); own != nil && own.Row != nil {
			through = own.Row.GetAdmittedAt()
		}
		start = &sidecarAlarmStart{logGenesis: logGenesis, through: through}
	case len(record.LogGenesis) == 0:
		start = &sidecarAlarmStart{logGenesis: logGenesis, through: through}
	case entry != nil && entry.Pin.GetVersion() <= through+1:
		return nil, nil
	}
	replayed := []*SidecarAuthorityEntry{}
	standing := replay.ReplayEntries(through, func(entry *SidecarAuthorityEntry) {
		replayed = append(replayed, entry)
	})
	if standing == nil {
		return nil, nil
	}
	if start == nil || start.through == record.AppliedThrough {
		record.endFoldedWindows(replayed, standing)
	}
	steps := make([]*sidecarAlarmStep, 0, len(replayed)+1)
	for _, entry := range replayed {
		steps = append(steps, &sidecarAlarmStep{entry: entry, facts: self.alarmFacts(authority, identity, entry)})
	}
	return append(steps, &sidecarAlarmStep{entry: standing, facts: sidecarReadAlarmFacts(authority, identity, standing), standing: true}), start
}

// Says how the windows this record holds open ended whose end a base folded, which neither an entry of replayed nor
// standing names any more: activated at the entry where a recovery key's signature let in the device it was to admit,
// and else over, which raises nothing.
func (self *sidecarAlarmRecord) endFoldedWindows(replayed []*SidecarAuthorityEntry, standing *SidecarAuthorityEntry) {
	for proposalId, held := range self.Windows {
		id, err := hex.DecodeString(proposalId)
		if err != nil || held.Closed || held.ActivatedAtMs != 0 {
			continue
		}
		names := func(entry *SidecarAuthorityEntry) bool {
			return slices.ContainsFunc(entry.Windows, func(window SidecarRecoveryWindow) bool {
				return bytes.Equal(window.ProposalId, id) && (entry == standing || window.State != SidecarRecoveryWindowPending)
			})
		}
		if names(standing) || slices.ContainsFunc(replayed, names) {
			continue
		}
		window := SidecarRecoveryWindow{ProposalId: id, State: SidecarRecoveryWindowExpired, Start: held.Start, MemberId: held.MemberId, SidecarId: held.SidecarId}
		ended := standing
		if held.SidecarId != nil {
			if i := slices.IndexFunc(replayed, func(entry *SidecarAuthorityEntry) bool { return entry.recovers(*held.SidecarId) }); 0 <= i {
				window.State, ended = SidecarRecoveryWindowActivated, replayed[i]
			}
		}
		ended.Windows = append(ended.Windows, window)
	}
}

// Whether the entry admits sidecarId by a recovery key's signature.
func (self *SidecarAuthorityEntry) recovers(sidecarId Id) bool {
	return slices.ContainsFunc(self.Effects, func(effect *SidecarAuthorityEffect) bool {
		admit := &protocol.SidecarAdmit{}
		return effect.Type == bridge.SignedType_SIGNED_SIDECAR_ADMIT && proto.Unmarshal(effect.Body, admit) == nil &&
			bytes.Equal(admit.GetSidecarId(), sidecarId.Bytes()) &&
			slices.ContainsFunc(effect.Signers, func(signer ConfigSigner) bool { return signer.Kind == ConfigSignerRecovery })
	})
}

// Notes whether the record may lack entries this device applied.
func (self *Sidecar) noteAlarmsBehind(behind bool) {
	self.alarms.stateLock.Lock()
	defer self.alarms.stateLock.Unlock()
	self.alarms.behind = behind
}

// Raises what was left unrecorded, once the keychain opens: a log nobody writes to brings no entry that would. Costs one
// lock where nothing was left.
func (self *Sidecar) raiseMissedAlarms() {
	behind := func() bool {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		return self.alarms.behind
	}()
	if authority := self.authority(); behind && authority != nil {
		self.applyAlarmEntry(authority, nil)
	}
}

// The alarms one entry raises on this device, given facts, each with its item recorded in record. Runs under the alarm
// lock and calls nothing outside this sidecar.
func (self *Sidecar) alarmsOfEntry(facts *sidecarAlarmFacts, identity *SidecarIdentity, entry *SidecarAuthorityEntry, record *sidecarAlarmRecord) []sidecarRaisedAlarm {
	raised := []sidecarRaisedAlarm{}
	raise := func(itemId Id, event SidecarEvent) {
		raised = append(raised, sidecarRaisedAlarm{event: event, itemId: itemId})
	}
	n := entry.Pin.GetVersion()
	nowMs := self.clock.Now().UnixMilli()
	memberDevice := facts.memberDevice
	memberId := facts.memberId

	for _, effect := range entry.Effects {
		switch effect.Type {
		case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
			admit := &protocol.SidecarAdmit{}
			if proto.Unmarshal(effect.Body, admit) != nil || !memberDevice {
				continue
			}
			admittedId, err := IdFromBytes(admit.GetSidecarId())
			admission := facts.admissions[admittedId]
			if err != nil || admission == nil || (!admission.unsigned && !admission.unconsented) {
				continue
			}
			// one item, which approve answers with OwnerConfirm, revoke with RevokeDevice and deny dismisses
			itemId := sidecarApprovalItemId(SidecarApprovalAdmissionAlarm, admittedId.Bytes(), n)
			itemId = record.open(&sidecarApprovalRecord{ItemId: itemId, Kind: SidecarApprovalAdmissionAlarm, SidecarId: &admittedId, MemberId: &memberId, Position: n, RaisedAtMs: nowMs})
			if admission.unsigned {
				raise(itemId, SidecarEvent{Kind: SidecarEventAdmissionAlarm, SidecarId: &admittedId})
			}
			if admission.unconsented {
				raise(itemId, SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: &admittedId, ApprovalId: &itemId})
			}

		case bridge.SignedType_SIGNED_RECOVERY_REBIND:
			rebind := &protocol.RecoveryRebind{}
			if proto.Unmarshal(effect.Body, rebind) != nil || !memberDevice {
				continue
			}
			rebindMemberId, err := IdFromBytes(rebind.GetMemberId())
			if err != nil || rebindMemberId != memberId {
				continue
			}
			signerId, signed := sidecarSignerOf(effect.Signers), sidecarSignedBy(effect.Signers, identity.SidecarId)
			event := SidecarEvent{Kind: SidecarEventRecoveryRebind, SidecarId: signerId}
			if rebind.GetReason() == bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE {
				event.Evidence = self.recoverySealEvidence(rebind.GetPrevSha256(), entry.Pin)
			}
			itemId := sidecarApprovalItemId(SidecarApprovalRecoveryRebind, rebind.GetSigningKeySha256(), n)
			switch {
			case !signed:
				itemId = record.open(&sidecarApprovalRecord{ItemId: itemId, Kind: SidecarApprovalRecoveryRebind, SidecarId: signerId, MemberId: &memberId, Position: n, RaisedAtMs: nowMs})
				raise(itemId, event)
			case 0 < len(event.Evidence[0]):
				// its own person asked for it, so there is nothing to ask them, but what their backups still open they
				// have yet to hear
				raise(itemId, event)
			}
		}
	}

	if item := facts.proposed; item != nil {
		raise(item.ItemId, SidecarEvent{Kind: SidecarEventApprovalPending, SidecarId: item.SidecarId, ApprovalId: &item.ItemId})
	}

	for _, voided := range entry.VoidedBindings {
		if !memberDevice || voided.MemberId != memberId {
			continue
		}
		var signerId *Id
		if id, err := IdFromBytes(voided.Signer); err == nil {
			signerId = &id
		}
		itemId := sidecarApprovalItemId(SidecarApprovalRecoveryRebind, voided.KeySha256, n)
		itemId = record.open(&sidecarApprovalRecord{ItemId: itemId, Kind: SidecarApprovalRecoveryRebind, SidecarId: signerId, MemberId: &memberId, Position: n, RaisedAtMs: nowMs})
		// the span this device's keychain.wrap was sealed to the voided binding (§5.9's backup rule): a backup taken
		// inside it holds a sealing to that binding
		raise(itemId, SidecarEvent{Kind: SidecarEventRecoveryRebind, SidecarId: signerId, Evidence: self.recoverySealEvidence(voided.KeySha256, entry.Pin)})
	}

	unseen := func(window SidecarRecoveryWindow, proposalId string) {
		itemId := sidecarApprovalItemId(SidecarApprovalRecoveryUnseen, window.ProposalId, n)
		itemId = record.open(&sidecarApprovalRecord{ItemId: itemId, Kind: SidecarApprovalRecoveryUnseen, SidecarId: window.SidecarId, MemberId: &window.MemberId, ProposalId: proposalId, Position: n, RaisedAtMs: nowMs})
		raise(itemId, SidecarEvent{Kind: SidecarEventRecoveryUnseen, SidecarId: window.SidecarId})
	}
	for _, window := range entry.Windows {
		if !memberDevice || len(window.ProposalId) != sha256.Size {
			continue
		}
		proposalId := hex.EncodeToString(window.ProposalId)
		held := record.Windows[proposalId]
		switch window.State {
		case SidecarRecoveryWindowPending:
			if held == nil || held.Start != window.Start {
				// p applied now, by this device's clock; a late recovery cosign moves p and restarts it
				held = &sidecarAlarmWindow{ProposalId: proposalId, Start: window.Start, AppliedAtMs: nowMs, MemberId: window.MemberId, SidecarId: window.SidecarId}
				record.Windows[proposalId] = held
				itemId := sidecarApprovalItemId(SidecarApprovalRecoveryWindow, window.ProposalId, window.Start)
				windowMemberId := window.MemberId
				itemId = record.open(&sidecarApprovalRecord{ItemId: itemId, Kind: SidecarApprovalRecoveryWindow, SidecarId: window.SidecarId, MemberId: &windowMemberId, ProposalId: proposalId, Position: window.Start, RaisedAtMs: nowMs})
				raise(itemId, SidecarEvent{Kind: SidecarEventRecoveryWindow, SidecarId: window.SidecarId})
			}
		case SidecarRecoveryWindowActivated:
			// a window this device never applied p of is one it could not have seen at all
			alarmSettings := self.settings.alarmSettings()
			tooSoon := held == nil || time.Duration(nowMs-held.AppliedAtMs)*time.Millisecond < alarmSettings.Recovery.Window-alarmSettings.RecoveryUnseenTolerance
			// a veto the log took would have closed the window, so this person's never landed in time: they believe the
			// recovery stopped, and it did not
			if !window.Reversed && (tooSoon || record.vetoed(proposalId)) {
				unseen(window, proposalId)
			}
			if held == nil {
				held = &sidecarAlarmWindow{ProposalId: proposalId, Start: window.Start, MemberId: window.MemberId, SidecarId: window.SidecarId}
				record.Windows[proposalId] = held
			}
			held.ActivatedAtMs = nowMs
			record.closeItems(SidecarApprovalRecoveryWindow, proposalId)
			if window.Reversed {
				record.closeItems(SidecarApprovalRecoveryUnseen, proposalId)
			}
		case SidecarRecoveryWindowVetoed:
			if held != nil && held.ActivatedAtMs != 0 {
				// a valid veto this device first verifies after applying the activation
				unseen(window, proposalId)
			}
			if held != nil {
				held.Closed = true
			}
			record.closeItems(SidecarApprovalRecoveryWindow, proposalId)
		case SidecarRecoveryWindowExpired:
			if held != nil {
				held.Closed = true
			}
			record.closeItems(SidecarApprovalRecoveryWindow, proposalId)
		}
	}

	if entry.AdminMemberIds != nil {
		record.AdminMemberIds = slices.Clone(entry.AdminMemberIds)
	}
	if memberDevice && slices.Contains(record.AdminMemberIds, memberId) {
		admissionCap := entry.AdmissionCap
		if admissionCap == 0 {
			admissionCap = self.alarms.admissionCap
		}
		for _, event := range record.nearCap(entry.AdmissionCount, admissionCap, n, nowMs) {
			raise(*event.ApprovalId, event)
		}
	}
	return raised
}

// admissions_near_cap's step at count of admissionCap, on an admin device (§7.10's cleanup row): from 90% of the cap,
// raised once each time the count rises past the count it was raised at, opening the cleanup item unless one is open;
// below 90% the raise resets and an open cleanup item closes, since the list is gone. A cap of 0 or -1 changes nothing,
// as no cap is known. position is the entry it is judged at, which names a new item.
func (self *sidecarAlarmRecord) nearCap(count int, admissionCap int, position uint64, nowMs int64) []SidecarEvent {
	if admissionCap <= 0 {
		return nil
	}
	if count*10 < admissionCap*sidecarAdmissionsNearCapTenths {
		self.NearCapRaisedCount = 0
		for _, item := range self.Items {
			if item.Kind == SidecarApprovalCleanup && !item.Decided {
				item.Decided = true
				item.Decision = "closed"
			}
		}
		return nil
	}
	if count <= self.NearCapRaisedCount {
		return nil
	}
	self.NearCapRaisedCount = count
	// the event names the open item, a new one unless one is open still
	itemId := sidecarApprovalItemId(SidecarApprovalCleanup, nil, position)
	if index := slices.IndexFunc(self.Items, func(item *sidecarApprovalRecord) bool {
		return item.Kind == SidecarApprovalCleanup && !item.Decided
	}); 0 <= index {
		itemId = self.Items[index].ItemId
	} else {
		self.open(&sidecarApprovalRecord{ItemId: itemId, Kind: SidecarApprovalCleanup, Position: position, RaisedAtMs: nowMs})
	}
	return []SidecarEvent{{Kind: SidecarEventAdmissionsNearCap, ApprovalId: &itemId}}
}

// A fresh read of config_admissions, admissionCap (identity_cleanup.go): kept as the cap the watcher compares with, and,
// on an admin device, admissions_near_cap judged at once at count, what config_admissions counts at the newest
// verified state, whose position is position, so a cap read after the entries that reached it still raises.
// memberDevice and memberId are this device's standing in that state, read before the lock.
func (self *Sidecar) admissionCapRead(admissionCap int, count int, position uint64, memberDevice bool, memberId Id) {
	events := []SidecarEvent{}
	err := func() error {
		self.alarms.stateLock.Lock()
		defer self.alarms.stateLock.Unlock()
		self.alarms.admissionCap = admissionCap
		if !memberDevice {
			return nil
		}
		record, err := self.loadAlarmRecord()
		if err != nil {
			return err
		}
		if !slices.Contains(record.AdminMemberIds, memberId) {
			return nil
		}
		events = record.nearCap(count, admissionCap, position, self.clock.Now().UnixMilli())
		return self.persistAlarmRecord(record)
	}()
	if err != nil {
		self.log.Warningf("[identity]admissions_near_cap was not judged at a fresh cap: %s", err)
		return
	}
	for _, event := range events {
		self.emitEvent(event)
	}
}

// Closes every open item of kind for a window.
func (self *sidecarAlarmRecord) closeItems(kind string, proposalId string) {
	for _, item := range self.Items {
		if item.Kind == kind && item.ProposalId == proposalId && !item.Decided {
			item.Decided = true
			item.Decision = "closed"
		}
	}
}

// The event kinds a component relays through Alarm: what §6.4's HeadStopState, gkm's upkeep and the MLS groups see.
var sidecarRelayedEventKinds = map[SidecarEventKind]bool{
	SidecarEventHeadAlarm:     true,
	SidecarEventMemberAdded:   true,
	SidecarEventMemberRemoved: true,
	SidecarEventKeyChanged:    true,
	SidecarEventRefused:       true,
	// D-TRUST-9's zone watch (DnsWatch)
	SidecarEventDnsAlarm: true,
	// D-TLS-8's CT watch (tls_ct.go)
	SidecarEventCtAlarm: true,
}

// Raises a component's alarm as this sidecar's event (§5.6's alarm row): head_alarm with both pins as Evidence,
// member_added and member_removed with their group, key_changed and refused. Any other kind is refused, since §5.6's
// own alarms are the watcher's to raise. Never blocks; safe from any goroutine.
func (self *Sidecar) Alarm(event SidecarEvent) error {
	if !sidecarRelayedEventKinds[event.Kind] {
		return fmt.Errorf("%w: a component relays no %s", errInvalidSettings, event.Kind)
	}
	// a path is local to this device, never an alarm's (I-13)
	event.Path = ""
	self.emitEvent(event)
	return nil
}
