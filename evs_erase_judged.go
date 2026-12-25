//go:build !ios_extension

// Which of a repo's ERASEs count in full (§11.12; decision 706 and RECORD.md 5.5's old pin row). An ERASE is an
// admin's, and a statement whose auth pin the config no longer retains is taken on its signature alone (QD-1178). So
// whoever holds a removed device's key can sign one at an old pin, and where evs takes it a reader can't tell it from
// one signed in time. What it names is gone where evs dropped the keys, but no device goes on from there with its own
// signature: EvsErasure.Unchecked says so to each caller.
//
//	counts   the state at its pin judged it; or this device did so earlier; or its signer is an admin of the repo
//	         today; or it lies at or below a merged repo's boundary, which an admin here signed for
//	thief    its signer was removed as compromised since a position: whoever holds the key picks the pin, so a pin from
//	         before that position says nothing by itself. Only what this device judged before that removal reached it
//	         counts, at a pin before the position; nothing is judged anew
//	kept     erasures/<repo_id> in the evs component's sealed store: the version through which this device judged the
//	         repo's ERASEs, the chain there, and the versions up to it that it did not. A device set up anew holds none,
//	         and a file that doesn't open, or whose chain is not the ref's, gives nothing. An older copy put back only
//	         makes fewer count: what lies above it is judged by the state of now
//
// Every leg but the ios_extension's. Safe for concurrent use.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const evsErasureJudgedDirectory = "erasures/"

// Bounds the versions a device keeps as unchecked. Past it the file stops short, and what lies above is judged anew.
const evsErasureUncheckedCount = 4096

// The versions whose chain a device keeps in memory.
const evsErasureChainCount = 1024

// The stored form.
type evsErasureJudgedRecord struct {
	Through   uint64   `json:"through"`
	Chain     string   `json:"chain"`
	Unchecked []uint64 `json:"unchecked,omitempty"`
}

// Whether the statement is a push that erases.
func evsIsErase(statement *EvsVerifiedStatement) bool {
	return statement.Statement.Push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE) != 0
}

// The first position a compromise revocation of the row's device reaches back to, false for a device without one.
func sidecarRowCompromisedSince(row *bridge.SidecarRow) (uint64, bool) {
	revokedAt := row.GetRevokedAt()
	var since uint64
	if revokedAt != 0 {
		for _, span := range row.GetCascades() {
			if revokedAt <= span.GetUntil() && (since == 0 || span.GetFrom() < since) {
				since = span.GetFrom()
			}
		}
	}
	return since, since != 0
}

// Whether sidecarId administers repoId in state, standing there now.
func evsAdminStands(state GkmAuthView, repoId Id, sidecarId Id) (bool, error) {
	row := state.SidecarRow(sidecarId)
	if row == nil || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 {
		return false, nil
	}
	if view, ok := state.(evsMovedAdminView); ok {
		return view.EvsAdminAtPin(repoId, sidecarId)
	}
	return EvsRepoAdminIn(state, repoId, sidecarId), nil
}

// Whether what signerId signed at pin in repoId counts by what newest holds, the statement verified: a pin newest
// retains was held to the state there then, and past it the signer's right as an admin today answers. earlier is whether
// this device judged it before.
func evsAdminJudged(newest GkmAuthView, repoId Id, signerId Id, pin *bridge.AuthPin, earlier bool) (bool, error) {
	if since, ok := sidecarRowCompromisedSince(newest.SidecarRow(signerId)); ok {
		return earlier && pin.GetVersion() < since, nil
	}
	if earlier {
		return true, nil
	}
	if _, err := newest.At(pin); err == nil {
		return true, nil
	}
	return evsAdminStands(newest, repoId, signerId)
}

// The ERASEs among erasures that count in full: what a device may go on from with its own signature. A key that any
// ERASE names is gone all the same.
func evsErasuresJudged(erasures []*EvsErasure) []*EvsErasure {
	return slices.DeleteFunc(slices.Clone(erasures), func(erasure *EvsErasure) bool { return erasure.Unchecked })
}

// Whether the verified BASE of statement, on one of the repo's streams, counts by an ERASE's rule. One that doesn't
// takes nothing from a reader: it destroyed no key, and evs holds what it removed (evs_base.go). What this device read
// before it is read, so no earlier judgement is kept for it.
func (self *EvsRepo) baseJudged(refId Id, statement *EvsVerifiedStatement) (bool, error) {
	if boundary := self.client.MovedBoundary(self.repoId, refId); boundary != nil && statement.Version <= boundary.Version {
		return true, nil
	}
	newest, err := self.client.verifier.config()
	if err != nil {
		return false, err
	}
	push := statement.Statement.Push
	signerId, err := IdFromBytes(push.GetSignerSidecarId())
	if err != nil {
		return false, err
	}
	return evsAdminJudged(newest, self.repoId, signerId, push.GetAuth(), false)
}

// What this device judged of one repo's ERASEs, and the chain at the newest versions it judged through, by which a read
// of an older head finds itself in that history. In memory; the record is the file's.
type evsErasureJudged struct {
	record *evsErasureJudgedRecord
	chains map[uint64][sha256.Size]byte
}

// One client's. judgeLock is held over a repo's judgement and the write of its file, so the newest one stands.
type evsErasureJudges struct {
	judgeLock sync.Mutex
	repos     map[Id]*evsErasureJudged
}

// The client's record of judged erasures, made on first use.
func (self *EvsClient) erasureJudgesOf() *evsErasureJudges {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	judges, _ := self.erasureJudges.(*evsErasureJudges)
	if judges == nil {
		judges = &evsErasureJudges{repos: map[Id]*evsErasureJudged{}}
		self.erasureJudges = judges
	}
	return judges
}

// Judges the ERASEs of one history: the state of now, what this device judged of that history before, and the version
// through which it came with a merge.
type evsErasureRule struct {
	repoId        Id
	newest        GkmAuthView
	held          *evsErasureJudgedRecord
	heldUnchecked map[uint64]bool
	movedThrough  uint64
}

// held is of the history to be judged (heldErasureJudged), empty where the device judged nothing of it.
func (self *EvsRepo) newErasureRule(held *evsErasureJudgedRecord) (*evsErasureRule, error) {
	newest, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	judge := &evsErasureRule{repoId: self.repoId, newest: newest, held: held, heldUnchecked: map[uint64]bool{}}
	for _, version := range held.Unchecked {
		judge.heldUnchecked[version] = true
	}
	if boundary := self.client.MovedBoundary(self.repoId, EvsErasureRefId(self.repoId)); boundary != nil {
		judge.movedThrough = boundary.Version
	}
	return judge, nil
}

// Whether the ERASE of statement counts in full.
func (self *evsErasureRule) judged(statement *EvsVerifiedStatement) (bool, error) {
	if statement.Version <= self.movedThrough {
		return true, nil
	}
	signerId, err := IdFromBytes(statement.Statement.Push.GetSignerSidecarId())
	if err != nil {
		return false, err
	}
	earlier := statement.Version <= self.held.Through && !self.heldUnchecked[statement.Version]
	return evsAdminJudged(self.newest, self.repoId, signerId, statement.Statement.Push.GetAuth(), earlier)
}

// The versions of the erasure ref's ERASEs among walked, the ref's statements from the first, that don't count in
// full; and keeps what this device judged of them. A device that can't keep it judges them again at the next start.
func (self *EvsRepo) uncheckedErasures(walked []*EvsVerifiedStatement) (map[uint64]bool, error) {
	if len(walked) == 0 {
		return nil, nil
	}
	judges := self.client.erasureJudgesOf()
	judges.judgeLock.Lock()
	defer judges.judgeLock.Unlock()
	held, behind := self.heldErasureJudged(judges.repos[self.repoId], walked)
	judge, err := self.newErasureRule(held)
	if err != nil {
		return nil, err
	}
	unchecked := map[uint64]bool{}
	kept := []uint64{}
	for _, statement := range walked {
		if !evsIsErase(statement) {
			continue
		}
		judged, err := judge.judged(statement)
		if err != nil {
			return nil, err
		}
		if !judged {
			unchecked[statement.Version] = true
			kept = append(kept, statement.Version)
		}
	}
	if behind {
		return unchecked, nil
	}
	through := len(walked) - 1
	if evsErasureUncheckedCount < len(kept) {
		first := kept[evsErasureUncheckedCount]
		kept = kept[:evsErasureUncheckedCount]
		through = slices.IndexFunc(walked, func(statement *EvsVerifiedStatement) bool { return statement.Version == first }) - 1
	}
	record := &evsErasureJudgedRecord{
		Through: walked[through].Version, Chain: hex.EncodeToString(walked[through].Chain[:]), Unchecked: kept,
	}
	if record.Through != held.Through || !slices.Equal(record.Unchecked, held.Unchecked) {
		if err := self.keepErasureJudged(record); err != nil {
			self.client.log.Warningf("[evs]what this device judged of %s's erasures was not kept: %v", self.repoId, err)
		}
	}
	chains := map[uint64][sha256.Size]byte{}
	for _, statement := range walked[max(0, through+1-evsErasureChainCount) : through+1] {
		chains[statement.Version] = statement.Chain
	}
	judges.repos[self.repoId] = &evsErasureJudged{record: record, chains: chains}
	return unchecked, nil
}

// What this device judged of the ERASEs in walked before now, and whether walked stops short of it, a read that another
// passed, which then keeps nothing. Nothing where the file is absent, doesn't open, or names a chain that is not
// walked's.
func (self *EvsRepo) heldErasureJudged(held *evsErasureJudged, walked []*EvsVerifiedStatement) (*evsErasureJudgedRecord, bool) {
	none := &evsErasureJudgedRecord{}
	if held == nil {
		held = &evsErasureJudged{record: self.readErasureJudged()}
	}
	head := walked[len(walked)-1]
	if head.Version < held.record.Through {
		chain, known := held.chains[head.Version]
		switch {
		case !known:
			return none, true
		case chain != head.Chain:
			// the ref was seeded again below what was judged
			return none, false
		}
		return held.record, true
	}
	index := slices.IndexFunc(walked, func(statement *EvsVerifiedStatement) bool { return statement.Version == held.record.Through })
	if index < 0 || hex.EncodeToString(walked[index].Chain[:]) != held.record.Chain {
		return none, false
	}
	return held.record, false
}

// The repo's file, an empty record where there is none that opens.
func (self *EvsRepo) readErasureJudged() *evsErasureJudgedRecord {
	record := &evsErasureJudgedRecord{}
	reader, err := self.client.args.Store.Open(evsErasureJudgedDirectory + self.repoId.String())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return record
	}
	if err == nil {
		defer reader.Close()
		var data []byte
		if data, err = io.ReadAll(reader); err == nil {
			err = json.Unmarshal(data, record)
		}
	}
	if err != nil {
		self.client.log.Warningf("[evs]what this device judged of %s's erasures did not open: %v", self.repoId, err)
		return &evsErasureJudgedRecord{}
	}
	return record
}

// Saves what has been judged for a repo in the client's store.
func (self *EvsRepo) keepErasureJudged(record *evsErasureJudgedRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	writer, err := self.client.args.Store.Create(evsErasureJudgedDirectory + self.repoId.String())
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}
