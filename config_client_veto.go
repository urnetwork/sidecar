// The follower's side of a veto this device holds off the log (§7.9's precedence row; config_recovery_veto.go):
//
//	held      a veto this device signed, before it is posted (HoldOwnVeto), and each a peer's HeadCheck brought that
//	            verifies (HoldVeto), one for a proposal. Every log this follower builds refuses by them
//	kept      in authlog/, sealed as the log beside them, so a restart refuses too; no file while none is held
//	refused   the log stops at the activation a, as at a fork, and the vetoes go on in HeadCheck. The follower reads on
//	            past a in a rows-only log of its own, whose states nothing here acts on but the person's revocation of
//	            the recovered device (RefusedAuthority)
//	reversed  once that log undid what a changed, the log applies a and all after it, answering the fork until it stands
//	            where the reversal was seen, so no key, wrap or push goes out on a state between
//	settled   a veto goes once the log this device stands on closed its window, whichever way
//	unread    a file or a second record that does not read, as while the keychain is locked, is written over by nothing
//	            (D-CORE-15): it is read again at the next follow and before any write, and what it holds is held then.
//	            One in a store the log left meanwhile is read there, and stays there until the new store holds the same,
//	            over a restart too (ConfigClientArgs.leftStores)
//
// A device whose log starts again past a, api keeping the entries no more, judges the rows it starts at: where they
// hold what a changed, it refuses them as it would a.
//
// Every leg. For the client's follower, under its followLock, but where a function says otherwise.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// authlog/'s file of the vetoes held off the log, and its format.
const (
	configVetoFileName        = "vetoes"
	configVetoDocumentVersion = 1
)

// Where a device keeps its own vetoes a second time, away from authlog/ (ConfigClientArgs.OwnVetoes): a store that lost
// the file, came back older than it or cannot be read would else make the device let go of a veto it signed in time.
// Safe for concurrent use.
type ConfigVetoRecord interface {
	// What WriteOwnVetoes wrote last, nil for nothing.
	ReadOwnVetoes() ([]byte, error)
	// Nil takes the record away.
	WriteOwnVetoes(encoded []byte) error
}

// The file does not decode as this format, or is another network's.
var errConfigVetoDocument = errors.New("config client: the vetoes authlog/ holds do not decode")

// authlog/'s file.
type configVetoDocument struct {
	Version   int `json:"version"`
	NetworkId Id  `json:"network_id"`
	// the log's, since an island's and the network store's go by one network id; empty from an older build
	GenesisSha256 []byte              `json:"genesis_sha256,omitempty"`
	Vetoes        []*configVetoRecord `json:"vetoes"`
}

// One veto held: configHeldVeto's fields.
type configVetoRecord struct {
	ProposalId      []byte                  `json:"proposal_id"`
	Signed          []byte                  `json:"signed"`
	At              uint64                  `json:"at"`
	Own             bool                    `json:"own,omitempty"`
	Late            bool                    `json:"late,omitempty"`
	MemberId        Id                      `json:"member_id"`
	SidecarId       *Id                     `json:"sidecar_id,omitempty"`
	RecoverySigners [][]byte                `json:"recovery_signers,omitempty"`
	Changes         []configAuthorityChange `json:"changes,omitempty"`
}

// authlog/ keeps no state between an activation this device refused and its reversal; the write is due (saveDue).
var errConfigReversalAhead = errors.New("config client: the log stands before the reversal of an activation it refused")

// The vetoes a client holds and the authlog/ it keeps them in.
type configVetoKeeper struct {
	held configHeldVetoes

	// one write at a time, and the store it goes to: a person's veto is kept while a follow runs
	storeLock sync.Mutex
	store     SidecarStore
	// the store holds a file, or may
	stored bool
	// where the own ones are kept again, nil for nowhere, and whether it holds any, or may
	record   ConfigVetoRecord
	recorded bool
	// each did not read so far, so what it holds is held nowhere here and nothing is written over it
	storeUnread  bool
	recordUnread bool
	// the stores the vetoes were kept in before whose file did not read so far either
	leftUnread []SidecarStore
	// the store may not hold every veto held here or kept in one before it
	storeDue bool
	// the last read or write failed, so the next follow does both again
	due bool
}

// A recovery this device has to tell its person of, whose own window's item does not (§7.9's precedence row).
type ConfigRecoveryAlarm struct {
	ProposalId []byte
	// The member whose recovery key signed it, and the device it admitted, nil for another authority statement.
	MemberId  Id
	SidecarId *Id
	// a: where it took effect, from which a revocation of that device has to reach.
	Position uint64
	// This device refuses it and stands before it, holding a veto; false where it applied it and learned of a valid
	// veto after.
	Refused bool

	// the state this device stands on, or where it stands on none the one past the recovery: who the device is there
	state *ConfigState
}

// What the client reads past an activation its log refused.
type configRefusedRecovery struct {
	fork *ConfigForkError
	veto *configHeldVeto
	// rows-only, from the refusing log's own state on; nil where a start met the activation and until the first read
	log *ConfigLog
	// the proposals the person was told of
	alarmed map[[sha256.Size]byte]bool
}

// The newest state past a refused activation, for the revocation that reverses it.
type configRefusedView struct {
	fork  *ConfigForkError
	state *ConfigState
	// the held-against recoveries that stand there still, each of which the device waits to see reversed
	standing []configStandingRecovery
}

// The vetoes authlog/ holds, those in a folder the log left before this start, and this device's own from their second
// record, taken before the log is restored. What does not decode or cannot be read is reported, and the others are taken
// all the same.
func (self *ConfigClient) restoreVetoes() error {
	keeper := &self.vetoes
	keeper.storeLock.Lock()
	defer keeper.storeLock.Unlock()
	keeper.store, keeper.record = self.args.Store, self.args.OwnVetoes
	keeper.storeUnread, keeper.recordUnread = keeper.store != nil, keeper.record != nil
	keeper.leftUnread = slices.Clone(self.args.leftStores)
	err := self.readVetoesWithLock()
	// what a store the log left before this start held is in this one's file only once written there
	keeper.storeDue = 0 < len(self.args.leftStores)
	keeper.due = keeper.storeUnread || keeper.recordUnread || keeper.storeDue
	return err
}

// Holds what the store's file, those of the stores before it and the second record hold, each where it was not read yet.
// One that does not decode is read all the same, and the next write takes its place. The caller holds the vetoes'
// storeLock.
func (self *ConfigClient) readVetoesWithLock() error {
	keeper := &self.vetoes
	unread := func(err error) bool { return err != nil && !errors.Is(err, errConfigVetoDocument) }
	var storeErr, recordErr error
	leftErrs := []error{}
	keeper.leftUnread = slices.DeleteFunc(keeper.leftUnread, func(left SidecarStore) bool {
		if configStoreOfOtherLog(left, self.args.GenesisChain, self.settings.VetoDocumentMaxByteCount) {
			return true
		}
		_, err := self.readStoredVetoes(left)
		leftErrs = append(leftErrs, err)
		return !unread(err)
	})
	if keeper.storeUnread {
		keeper.stored, storeErr = self.readStoredVetoes(keeper.store)
		keeper.storeUnread = unread(storeErr)
	}
	if keeper.recordUnread {
		var encoded []byte
		if encoded, recordErr = keeper.record.ReadOwnVetoes(); recordErr == nil && 0 < len(encoded) {
			keeper.recorded = true
			recordErr = self.takeVetoes(encoded)
		}
		keeper.recordUnread = unread(recordErr)
	}
	return errors.Join(append(leftErrs, storeErr, recordErr)...)
}

// Holds what store's file of vetoes holds. Answers whether it has one.
func (self *ConfigClient) readStoredVetoes(store SidecarStore) (bool, error) {
	if store == nil {
		return false, nil
	}
	reader, err := store.Open(configVetoFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	encoded, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.VetoDocumentMaxByteCount)+1))
	if err != nil {
		return false, err
	}
	if self.settings.VetoDocumentMaxByteCount < len(encoded) {
		return false, errConfigVetoDocument
	}
	return true, self.takeVetoes(encoded)
}

// Whether the document names another log than genesisChain's. One of an older build names none.
func (self *configVetoDocument) ofOtherLog(genesisChain [sha256.Size]byte) bool {
	return len(self.GenesisSha256) != 0 && !bytes.Equal(self.GenesisSha256, genesisChain[:])
}

// Whether store holds a file of vetoes, or one that does not open now, as while the keychain is locked.
func configStoreMayHoldVetoes(store SidecarStore) bool {
	reader, err := store.Open(configVetoFileName)
	if err != nil {
		return !errors.Is(err, ErrSidecarStoreAbsent)
	}
	reader.Close()
	return true
}

// Whether store keeps another log of the network than genesisChain's, by the copy of it there or else by its vetoes: what
// it holds is that log's, which the device may go back to. False while neither reads. It reads at most
// vetoMaxByteCount of the vetoes (ConfigClientSettings.VetoDocumentMaxByteCount).
func configStoreOfOtherLog(store SidecarStore, genesisChain [sha256.Size]byte, vetoMaxByteCount int) bool {
	if store == nil {
		return false
	}
	if kept, keeps := configClientKeptChain(store); keeps {
		return kept != genesisChain
	}
	reader, err := store.Open(configVetoFileName)
	if err != nil {
		return false
	}
	defer reader.Close()
	document := &configVetoDocument{}
	err = json.NewDecoder(io.LimitReader(reader, int64(vetoMaxByteCount))).Decode(document)
	return err == nil && document.ofOtherLog(genesisChain)
}

// Holds the vetoes a document of this network's names.
func (self *ConfigClient) takeVetoes(encoded []byte) error {
	document := &configVetoDocument{}
	if json.Unmarshal(encoded, document) != nil || document.Version != configVetoDocumentVersion || document.NetworkId != self.args.NetworkId ||
		document.ofOtherLog(self.args.GenesisChain) {
		return errConfigVetoDocument
	}
	for _, record := range document.Vetoes {
		if record == nil || len(record.ProposalId) != sha256.Size {
			return errConfigVetoDocument
		}
		if _, err := self.vetoes.held.add(&configHeldVeto{
			proposalId: [sha256.Size]byte(record.ProposalId), signed: record.Signed, signerId: configVetoSignerId(record.Signed), at: record.At,
			own: record.Own, late: record.Late, memberId: record.MemberId, sidecarId: record.SidecarId, recoverySigners: record.RecoverySigners,
			changes: record.Changes,
		}, 0); err != nil {
			return err
		}
	}
	return nil
}

// The document of the held vetoes that take says, nil for none.
func (self *ConfigClient) vetoDocument(take func(veto *configHeldVeto) bool) ([]byte, error) {
	document := &configVetoDocument{Version: configVetoDocumentVersion, NetworkId: self.args.NetworkId, GenesisSha256: self.args.GenesisChain[:]}
	for _, veto := range self.vetoes.held.all() {
		if !take(veto) {
			continue
		}
		document.Vetoes = append(document.Vetoes, &configVetoRecord{
			ProposalId: veto.proposalId[:], Signed: veto.signed, At: veto.at, Own: veto.own, Late: veto.late,
			MemberId: veto.memberId, SidecarId: veto.sidecarId, RecoverySigners: veto.recoverySigners, Changes: veto.changes,
		})
	}
	if len(document.Vetoes) == 0 {
		return nil, nil
	}
	return json.Marshal(document)
}

// Writes the held vetoes to authlog/, or removes their file once none is held, and this device's own to their second
// record alike, each once what it held before is read. No store keeps nothing. Safe beside the follower.
func (self *ConfigClient) saveVetoes() error {
	keeper := &self.vetoes
	keeper.storeLock.Lock()
	defer keeper.storeLock.Unlock()
	readErr := self.readVetoesWithLock()
	if readErr != nil && !keeper.storeUnread && !keeper.recordUnread && len(keeper.leftUnread) == 0 {
		self.log.Warningf("[config]%s the vetoes kept before do not decode, and are written over: %v", self.args.NetworkId, readErr)
		readErr = nil
	}
	// each reads the held vetoes under the store's lock, so the newest write holds the newest vetoes, and neither's
	// failure keeps the other from being written
	storeErr := self.storeVetoesWithLock()
	keeper.storeDue = storeErr != nil || keeper.storeUnread || 0 < len(keeper.leftUnread)
	err := errors.Join(readErr, storeErr, self.recordOwnVetoesWithLock())
	keeper.due = err != nil
	if err != nil {
		self.log.Warningf("[config]%s the vetoes this device holds were not kept: %v", self.args.NetworkId, err)
	}
	return err
}

// Keeps every veto held in the store's file, which goes once none is left; nothing over a file not read yet. The caller
// holds the vetoes' storeLock.
func (self *ConfigClient) storeVetoesWithLock() error {
	keeper := &self.vetoes
	if keeper.store == nil || keeper.storeUnread {
		return nil
	}
	encoded, err := self.vetoDocument(func(veto *configHeldVeto) bool { return true })
	if err != nil {
		return err
	}
	if encoded == nil {
		if !keeper.stored {
			return nil
		}
		if err := keeper.store.Remove(configVetoFileName); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
			return err
		}
		keeper.stored = false
		return nil
	}
	keeper.stored = true
	writer, err := keeper.store.Create(configVetoFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(encoded); err != nil {
		return err
	}
	return writer.Commit()
}

// Keeps the vetoes this device signed in the record beside the store as well, so they outlive its file; nothing over a
// record not read yet. The caller holds the vetoes' storeLock.
func (self *ConfigClient) recordOwnVetoesWithLock() error {
	keeper := &self.vetoes
	if keeper.record == nil || keeper.recordUnread {
		return nil
	}
	encoded, err := self.vetoDocument(func(veto *configHeldVeto) bool { return veto.own })
	if err != nil || encoded == nil && !keeper.recorded {
		return err
	}
	keeper.recorded = true
	if err := keeper.record.WriteOwnVetoes(encoded); err != nil {
		return err
	}
	keeper.recorded = encoded != nil
	return nil
}

// Reads and writes the vetoes a failed read or write left out. One read only now may be of a window the log this device
// stands on closed meanwhile. Under followLock.
func (self *ConfigClient) saveDueVetoes() {
	due := func() bool {
		self.vetoes.storeLock.Lock()
		defer self.vetoes.storeLock.Unlock()
		return self.vetoes.due
	}()
	if !due || self.saveVetoes() != nil {
		return
	}
	if state := self.State(); state != nil {
		self.settleVetoes(state)
	}
}

// Keeps the vetoes in store from now on, beside the log (takeNextStore), with those a file there holds already, as a
// store that was away while this device started, and those of the store before it, once they read.
func (self *ConfigClient) keepVetoesIn(store SidecarStore) {
	func() {
		keeper := &self.vetoes
		keeper.storeLock.Lock()
		defer keeper.storeLock.Unlock()
		if keeper.storeUnread {
			keeper.leftUnread = append(keeper.leftUnread, keeper.store)
		}
		keeper.store, keeper.stored, keeper.storeUnread = store, false, store != nil
	}()
	self.saveVetoes()
}

// Whether the store the vetoes are kept in holds each one held here and each one a store before it kept, so that one's
// file may go. Safe beside the follower.
func (self *ConfigClient) vetoesStored() bool {
	self.vetoes.storeLock.Lock()
	defer self.vetoes.storeLock.Unlock()
	return !self.vetoes.storeDue
}

// Holds a veto this device signed, before it is posted, so the log refuses the activation it was to prevent whatever
// became of it on the way (§7.9's precedence row). late says that this device had its whole window before it signed: such
// a veto closes the window where it still lands, and else came too late, so the log applies the activation. The error is
// ConfigLog.HoldVeto's, or the store's, the veto held in memory all the same. Safe for concurrent use: it waits for no
// follow.
func (self *ConfigClient) HoldOwnVeto(signedVeto []byte, late bool) error {
	log := self.configLog.Load()
	if log == nil {
		return ErrConfigClientClosed
	}
	changed, err := log.holdVeto(signedVeto, true, late, 0)
	if err != nil || !changed {
		return err
	}
	return self.saveVetoes()
}

// HeadCheckAuthSource's HoldVeto: a peer's veto verified and held as §7.9's precedence row says (ConfigLog.HoldVeto).
// One this device first verifies after it applied the activation raises its alarm.
func (self *ConfigClient) HoldVeto(ctx context.Context, signedVeto []byte) error {
	self.followLock.Lock()
	defer self.followLock.Unlock()
	log := self.configLog.Load()
	if log == nil {
		return ErrConfigClientClosed
	}
	changed, err := log.holdVeto(signedVeto, false, false, self.settings.MaxHeldVetoCount)
	if errors.Is(err, ErrConfigVetoLate) {
		self.alarmLateVeto(log.State(), signedVeto)
	}
	if err != nil || !changed {
		return err
	}
	return self.saveVetoes()
}

// Tells the person of a recovery this device applied and a peer's valid veto refused.
func (self *ConfigClient) alarmLateVeto(state *ConfigState, signedVeto []byte) {
	if proposalId, ok := configVetoProposalId(signedVeto); ok {
		self.alarmApplied(state, proposalId)
	}
}

// Tells the person of a recovery this device applied, though a valid veto of it is known.
func (self *ConfigClient) alarmApplied(state *ConfigState, proposalId []byte) {
	if self.args.RecoveryAlarm == nil {
		return
	}
	if window, ok := state.recoveryWindowOf(state.retainedProposal(proposalId)); ok && window.Closed == ConfigProposalActivated {
		self.args.RecoveryAlarm(&ConfigRecoveryAlarm{
			ProposalId: bytes.Clone(proposalId), MemberId: window.MemberId, SidecarId: window.SidecarId, Position: window.ClosedAt, state: state,
		})
	}
}

// HeadCheckAuthSource's Vetoes: the Signed RecoveryVetoes this device holds off the log, its own before peers', each
// oldest first. One it signed too late is no reason for a peer to refuse anything.
func (self *ConfigClient) Vetoes() [][]byte {
	own, peers := self.VetoOrigins()
	return slices.Concat(own, peers)
}

// HeadCheckVetoOrigins's: Vetoes' two halves.
func (self *ConfigClient) VetoOrigins() (own [][]byte, peers [][]byte) {
	for _, veto := range self.vetoes.held.all() {
		switch {
		case veto.late:
		case veto.own:
			own = append(own, bytes.Clone(veto.signed))
		default:
			peers = append(peers, bytes.Clone(veto.signed))
		}
	}
	return own, peers
}

// Lets go of each veto whose window the log this device stands on closed, once that log is kept, so a restart meets no
// activation it refuses again without the veto it refused it by. The person hears of one the log applied though this
// device held a veto in time (configHeldVeto.appliedAgainst).
func (self *ConfigClient) settleVetoes(state *ConfigState) {
	if self.saveDue {
		return
	}
	alarms := []*ConfigRecoveryAlarm{}
	dropped := self.vetoes.held.drop(func(veto *configHeldVeto) bool {
		if !veto.settled(state) {
			return false
		}
		if at, applied := veto.appliedAgainst(state); applied {
			alarms = append(alarms, &ConfigRecoveryAlarm{
				ProposalId: bytes.Clone(veto.proposalId[:]), MemberId: veto.memberId, SidecarId: veto.sidecarId, Position: at, state: state,
			})
		}
		return true
	})
	if len(dropped) == 0 {
		return
	}
	if self.args.RecoveryAlarm != nil {
		for _, alarm := range alarms {
			self.args.RecoveryAlarm(alarm)
		}
	}
	self.saveVetoes()
}

// Whether the follows may go on past fork, an activation this device refused: reads the log past it, as far as api
// serves it, and once that reversed the activation lets this device's log apply it. False, with this device standing
// where it stood, for any other fork, while the activation holds, and where the read fails.
func (self *ConfigClient) passRefused(ctx context.Context, fork *ConfigForkError) bool {
	if fork == nil || fork.Refused == nil {
		return false
	}
	refused := self.refused
	if refused == nil || refused.fork != fork {
		veto := self.vetoes.held.of(fork.Refused)
		if veto == nil {
			// the veto it was refused by is gone: nothing left to refuse by
			veto = &configHeldVeto{}
			self.log.Errorf("[config]%s holds no veto of the activation it refused at %d", self.args.NetworkId, fork.N)
		}
		refused = &configRefusedRecovery{fork: fork, veto: veto, alarmed: map[[sha256.Size]byte]bool{}}
		if log := self.configLog.Load(); log != nil && log.stopped() == fork {
			refused.log = log.copyRowsOnly()
		}
		self.refused = refused
		// with what the activation changes as the log judged it now, which a start past it goes by
		self.saveVetoes()
	}
	if refused.log != nil && refused.log.stopped() != nil {
		// what was served past the activation forked for itself: alarmed then, and read again by the next start alone
		return false
	}
	if _, err := self.followRowsOnly(ctx, refused.log, func(log *ConfigLog) error {
		refused.log = log
		return nil
	}); err != nil {
		self.log.Infof("[config]%s the log past the activation refused at %d was not read: %v", self.args.NetworkId, fork.N, err)
		return false
	}
	if refused.log == nil {
		return false
	}
	state := refused.log.State()
	if state.n < fork.N {
		return false
	}
	// where it took effect: at the fork, or for one a base had folded, where the rows say the device was admitted
	position := fork.N
	if fork.refusedAtBase && refused.veto.sidecarId != nil {
		if row := state.sidecars[*refused.veto.sidecarId]; row != nil {
			position = row.GetAdmittedAt()
		}
	}
	standing := self.vetoes.held.standing(state)
	if !refused.veto.undone(state, position) {
		// first, as what stopped this device
		standing = slices.DeleteFunc(standing, func(recovery configStandingRecovery) bool { return recovery.veto.proposalId == refused.veto.proposalId })
		standing = slices.Insert(standing, 0, configStandingRecovery{veto: refused.veto, at: position})
	}
	self.refusedView.Store(&configRefusedView{fork: fork, state: state, standing: standing})
	// each is told of once: a person who revoked the one device they were told of would else not learn what still stops
	// theirs
	for _, recovery := range standing {
		self.alarmRefused(refused, state, recovery)
	}
	if 0 < len(standing) {
		return false
	}
	through := state.Pin()
	self.log.Infof("[config]%s the log reversed by %d the activation refused at %d, and this device goes on", self.args.NetworkId, through.GetVersion(), fork.N)
	if log := self.configLog.Load(); log != nil {
		log.passRefused(fork, through)
	}
	passed := &configVetoPassing{fork: fork, through: through, proposalIds: self.vetoes.held.pass(state)}
	self.startFork.CompareAndSwap(fork, nil)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		// no log this device stands on ends below the reversal or off its chain there
		self.raiseFloorWithLock(through)
	}()
	self.refused, self.passed = nil, passed
	self.refusedView.Store(nil)
	return true
}

// Tells the person once of a recovery that stands past the activation this device refuses.
func (self *ConfigClient) alarmRefused(refused *configRefusedRecovery, state *ConfigState, recovery configStandingRecovery) {
	if refused.alarmed[recovery.veto.proposalId] || self.args.RecoveryAlarm == nil {
		return
	}
	refused.alarmed[recovery.veto.proposalId] = true
	standing := self.State()
	if standing == nil {
		standing = state
	}
	self.args.RecoveryAlarm(&ConfigRecoveryAlarm{
		ProposalId: bytes.Clone(recovery.veto.proposalId[:]), MemberId: recovery.veto.memberId, SidecarId: recovery.veto.sidecarId, Position: recovery.at,
		Refused: true, state: standing,
	})
}

// The fork of a start at a base whose rows hold an activation this device holds a veto of, nil where they hold none.
func (self *ConfigClient) refusedStart(started *ConfigLog) *ConfigForkError {
	state := started.State()
	veto := self.vetoes.held.refusesState(state)
	if veto == nil || state.base == nil {
		return nil
	}
	chain, _ := state.chainAt(state.base.n)
	return &ConfigForkError{
		N: state.base.n, RemoteChain: chain, Refused: bytes.Clone(veto.proposalId[:]), refusedAtBase: true,
		Reason: "a recovery this device holds a valid veto of took effect before this base",
	}
}

// The state past the activation this device refuses, nil while it refuses none. Safe for concurrent use.
func (self *ConfigClient) refusedState() *ConfigState {
	view, fork := self.refusedView.Load(), self.Fork()
	if view == nil || view.fork != fork {
		return nil
	}
	return view.state
}

// See headCheckReadPastSource: the log past the activation this device refuses, as far as it read it. Safe for concurrent
// use.
func (self *ConfigClient) ReadPast(pin *bridge.AuthPin) bool {
	state := self.refusedState()
	return state != nil && state.OnChain(pin)
}

// The recovery this device refuses and stands before, for a person's status, or once that is reversed another that still
// holds it; nil while it refuses none. Safe for concurrent use.
func (self *ConfigClient) Refusal() *ConfigRecoveryAlarm {
	fork := self.Fork()
	if fork == nil || fork.Refused == nil {
		return nil
	}
	if view := self.refusedView.Load(); view != nil && view.fork == fork && 0 < len(view.standing) {
		recovery := view.standing[0]
		return &ConfigRecoveryAlarm{
			ProposalId: bytes.Clone(recovery.veto.proposalId[:]), MemberId: recovery.veto.memberId, SidecarId: recovery.veto.sidecarId, Position: recovery.at, Refused: true,
		}
	}
	refusal := &ConfigRecoveryAlarm{ProposalId: bytes.Clone(fork.Refused), Position: fork.N, Refused: true}
	if veto := self.vetoes.held.of(fork.Refused); veto != nil {
		refusal.MemberId, refusal.SidecarId = veto.memberId, veto.sidecarId
	}
	return refusal
}

// Waits until this device refuses no recovery. Safe for concurrent use.
func (self *ConfigClient) awaitRefusalEnd(ctx context.Context) error {
	for {
		_, changed := self.stopped.Get()
		if self.Refusal() == nil {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-self.ctx.Done():
			return ErrConfigClientClosed
		}
	}
}

// The device a Signed RecoveryVeto names as its signer, zero for bytes that are none.
func configVetoSignerId(signedVeto []byte) Id {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedVeto, signed); err != nil {
		return Id{}
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return Id{}
	}
	return signerId
}

// The proposal a Signed RecoveryVeto names, false for bytes that are none.
func configVetoProposalId(signedVeto []byte) ([]byte, bool) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedVeto, signed); err != nil {
		return nil, false
	}
	message, err := ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_RECOVERY_VETO, signed.GetBody())
	if err != nil {
		return nil, false
	}
	veto, ok := message.(interface{ GetProposalId() []byte })
	if !ok || len(veto.GetProposalId()) != sha256.Size {
		return nil, false
	}
	return bytes.Clone(veto.GetProposalId()), true
}
