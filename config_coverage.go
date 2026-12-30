// §7.9's causal identities (TEAM-M2-17): the shrinks and authorization expiries a generation must cover, which KEYS's
// GkmGenerationCovers and GkmGatePasses and EVS's EvsAuthState judge a write by (§10.6).
//
//	shrink   entry n shrinks repo R when KeyHolders(R, n-1, t_n) is not a subset of KeyHolders(R, n, t_n) (§10.5),
//	         t_n its time, or when it retires a holder of R's key for compromise, a SidecarRevoke or RecoveryRebind with
//	         reason compromise or a DelegationRevoke with since_n > 0, though the holder's identity may stay; identity
//	         (R, n, A_n). Every verifier advances AclRepo.holders_shrunk_at to n at each such entry, in Apply and in a
//	         base's re-application alike, on the state being built (DESIGN-DETAILS 5.7), so a new device and a gate
//	         that started at a base reach a long-running reader's value, and writers compile it into bases
//	t_s      entry n, a base included, also shrinks R when it drops a holder of KeyHolders(R, n-1, t_s) from
//	         KeyHolders(R, n, t_s), t_s the time of the entry at R's holders_shrunk_at, or of R's making while that is
//	         0 (QD-883, owner decision 315): every generation the gate still passes was formed at or after t_s, and a
//	         holder only leaves as t grows, so the removal of a holder whose access had already ended by time (a
//	         RepoRevoke or GrantRevoke of a lapsed grant, a SidecarRevoke of an agent past its not_after, or a base that
//	         drops it) raises holders_shrunk_at, the gate keeps refusing the generation the expiry closed and
//	         GkmRemoveDue asks the rotation. An expiry moved earlier with both ends after R's last shrink stays open,
//	         for the review phase
//	time     rows carry t_s as AclRepo.holders_shrunk_time_ms (QD-1015): ACL's fold writes the RepoCreate's entry
//	         time, configSetShrunkAt writes each shrink's time with its position, a base's re-application writes them
//	         again on the rebuilt rows, and bases carry them as they carry holders_shrunk_at, so a new device, a cold
//	         gate and api after a reload read the long-running reader's t_s however long ago R last shrank or was
//	         made, and a repo that holds a lapsed holder, an expired RepoGrant or an agent past its not_after still in
//	         the rows, shrinks at no entry that drops none of its holders at either time (ConfigState.shrinkTime)
//	base     a base b is an entry too: its own config head change can drop readers by policy, so it shrinks R when
//	         KeyHolders(R, b-1, t_b) is not a subset of KeyHolders(R, b, t_b), S(b) being b's rows with its tail
//	         re-applied, or by t_s's comparison at S(b-1)'s t_s. A verifier that starts at b holds no S(b-1), so b's
//	         header carries those repos,
//	         shrunk_repo_ids (QD-746): its writer computes them from its tip and the state its base gives, at its own
//	         clock, since only api knows t_b; api computes them again at the time it stamps the entry and answers 409
//	         to a list that differs, so the writer signs again; a verifier present at b-1 computes them again at t_b
//	         and forks on any difference, as with tail_verdicts; one that starts at b takes them. Every verifier then
//	         advances holders_shrunk_at to b for exactly those repos
//	expiry   a holder whose RepoGrant or requested grant expires, or whose SidecarAdmit (an uncovered agent's) or
//	         Delegation not_after passes, at T_e, leaves at T_e with no entry: KEYS's GkmHolderExpiry, identity
//	         (R, T_e). A covered agent's own not_after drops no holder where it is covered, and a ReaderKey's lapse is
//	         no expiry: KeyHolders holds neither
//
// Only an entry that wrote a sidecar, member or Delegation row, or the acl rows, or that ended or moved the yes to the
// network's mail in an enclave (config_enclave_mail.go), can shrink, so every other entry costs nothing here; one that did
// is judged over every repo the rows hold and the config repo beside them, and so is every base. Bounding that by the
// repos the entry's subject can reach is the review phase's.
//
// The config repo's row is ACL's state's own until the config's first shrink (QD-719): no RepoCreate files it, so the
// rows hold none and the state adds AclRepo{repo_id: Genesis.config_repo_id, kind: config} with holders_shrunk_at 0,
// whose t_s is the Genesis's time_ms, since no entry makes the config repo (QD-1015). Every admitted sidecar holds the
// config's key, so a SidecarRevoke, a park, a Suspend, a MemberRevoke or a DelegationRevoke shrinks it; at the first
// entry or base that does, the row joins the rows, AclRepo{repo_id, kind: config, holders_shrunk_at: n,
// holders_shrunk_time_ms: t_n} sorted in with the rest, and advances there afterwards like any repo's, so bases carry
// it and a base's shrunk_repo_ids may name it (QD-762). No rows bytes change at the row's creation, and the rows change
// only when there is a shrink to record.
//
// Nothing here creates, derives or unwraps a key. On every leg.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A base's shrunk_repo_ids, well formed, are not the repos its own change shrinks at its time as this verifier's
// states give them: a fork at a reader present at b-1; at api, whose time is the entry's own, the writer's 409 to sign
// again at its clock (QD-746).
var errConfigBaseShrinksDiffer = errors.New("shrunk_repo_ids differ")

// The newest log position that shrank the repo's key holders (§7.9's shrink row), 0 for none or a repo this state does
// not hold: a generation covers it iff its auth pin is at or past it.
func (self *ConfigState) ShrunkAt(repoId Id) uint64 {
	return self.Repo(repoId).GetHoldersShrunkAt()
}

// t_s of the shrink row's second comparison (QD-883): the time of the entry at the repo's holders_shrunk_at, or of the
// entry that made it while that is 0, as the repo's row carries it in holders_shrunk_time_ms (QD-1015), so every
// verifier at this state reads one value; the Genesis's time_ms for the config repo while its row is the state's own,
// with holders_shrunk_at 0, since no entry makes it. False for a repo this state holds no row of.
func (self *ConfigState) shrinkTime(repoId Id) (time.Time, bool) {
	repo := self.Repo(repoId)
	if repo == nil {
		return time.Time{}, false
	}
	if repo.GetHoldersShrunkAt() == 0 {
		if configRepoId, configNamed := configGenesisRepoId(self.genesis); configNamed && repoId == configRepoId {
			return time.UnixMilli(self.genesis.GetTimeMs()), true
		}
	}
	return time.UnixMilli(repo.GetHoldersShrunkTimeMs()), true
}

// Whether after, the state an entry at time at made from before, shrinks the repo (§7.9's shrink row): before's holders
// hold one the entry retires for compromise, or KeyHolders(R, before, t) loses a holder in KeyHolders(R, after, t) by
// Dropped, at the entry's own time or at t_s, the time before's row of the repo carries (QD-883, QD-1015). Holders
// after cannot compute fail closed, as a shrink, and so do before's at t_s; holders before cannot compute at the
// entry's own time shrink nothing, as they always have, since a verified state never has them.
func configHoldersShrink(before *ConfigState, after *ConfigState, repoId Id, at time.Time, retirements configCompromiseRetirements) bool {
	beforeHolders, err := KeyHolders(before, repoId, at)
	if err != nil {
		return false
	}
	afterHolders, err := KeyHolders(after, repoId, at)
	if err != nil || 0 < len(beforeHolders.Dropped(afterHolders)) || retirements.heldBy(beforeHolders) {
		return true
	}
	shrinkTime, held := before.shrinkTime(repoId)
	if !held {
		// before computed the repo's holders, so it holds its row: a state that does not is no state a log builds
		return true
	}
	if shrinkTime.UnixMilli() == at.UnixMilli() {
		return false
	}
	beforeShrinkHolders, err := KeyHolders(before, repoId, shrinkTime)
	if err != nil {
		return true
	}
	afterShrinkHolders, err := KeyHolders(after, repoId, shrinkTime)
	return err != nil || 0 < len(beforeShrinkHolders.Dropped(afterShrinkHolders))
}

// The first authorization expiry of the repo's key holders in (after, through] at this state (§7.9's expiry row), false
// for none: a generation whose time is before it covers it not, and the covering generation is cause REMOVE.
func (self *ConfigState) ExpiriesFor(repoId Id, after time.Time, through time.Time) (time.Time, bool, error) {
	return GkmHolderExpiry(self, repoId, after, through)
}

// The holders an entry retires for compromise, whose identity may stay: SidecarRevoke and RecoveryRebind with reason
// compromise, and a DelegationRevoke for a leaked bundle (since_n > 0).
type configCompromiseRetirements struct {
	sidecarIds    []Id
	memberIds     []Id
	delegationIds [][]byte
}

// What the statements that took effect at an entry retire for compromise.
func configCompromisesOf(effects []*configStatement) configCompromiseRetirements {
	retirements := configCompromiseRetirements{}
	for _, statement := range effects {
		switch body := statement.body.(type) {
		case *bridge.SidecarRevoke:
			if body.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
				if sidecarId, err := IdFromBytes(body.GetSidecarId()); err == nil {
					retirements.sidecarIds = append(retirements.sidecarIds, sidecarId)
				}
			}
		case *protocol.RecoveryRebind:
			if body.GetReason() == bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_COMPROMISE {
				if memberId, err := IdFromBytes(body.GetMemberId()); err == nil {
					retirements.memberIds = append(retirements.memberIds, memberId)
				}
			}
		case *protocol.DelegationRevoke:
			if 0 < body.GetSinceN() {
				retirements.delegationIds = append(retirements.delegationIds, bytes.Clone(body.GetDelegationId()))
			}
		}
	}
	return retirements
}

// Whether holders hold one of the retired holders.
func (self configCompromiseRetirements) heldBy(holders GkmHolders) bool {
	for _, sidecarId := range self.sidecarIds {
		if holders.Contains(GkmHolderLeaf, sidecarId.Bytes()) || holders.Contains(GkmHolderAgent, sidecarId.Bytes()) {
			return true
		}
	}
	for _, memberId := range self.memberIds {
		if holders.Contains(GkmHolderRecovery, memberId.Bytes()) {
			return true
		}
	}
	for _, delegationId := range self.delegationIds {
		if holders.Contains(GkmHolderDelegation, delegationId) {
			return true
		}
	}
	return false
}

// The statements that took effect at an entry, as the shrink row reads them: a statement's own, a completed proposal's
// statement, or a tick's activations; an AuthorityProposal or AuthorityCosign that left its proposal open took none.
func configEntryEffects(statement *configStatement, activations []configActivation) []*configStatement {
	effects := []*configStatement{}
	if statement != nil {
		switch {
		case statement.completes != nil:
			effects = append(effects, statement.completes)
		case statement.proposed == nil:
			if _, proposes := statement.body.(*protocol.AuthorityProposal); !proposes {
				if _, cosigns := statement.body.(*protocol.AuthorityCosign); !cosigns {
					effects = append(effects, statement)
				}
			}
		}
	}
	for _, activation := range activations {
		effects = append(effects, activation.statement)
	}
	return effects
}

// The config repo a Genesis names, false for none: 16 bytes and not all zero, as ACL's state reads it.
func configGenesisRepoId(genesis *bridge.Genesis) (Id, bool) {
	configRepoId, err := IdFromBytes(genesis.GetConfigRepoId())
	if err != nil || configRepoId == (Id{}) {
		return Id{}, false
	}
	return configRepoId, true
}

// The repos a shrink is judged over at a state: each repo its rows hold, in their order, then the Genesis's config
// repo while the rows hold no row of it, whose row ACL's state adds (QD-719, QD-762). A repo id that does not parse
// names no repo.
func configShrinkRepoIds(state *ConfigState) []Id {
	configRepoId, configNamed := configGenesisRepoId(state.genesis)
	configHeld := false
	repoIds := make([]Id, 0, len(state.aclRows.GetRepos())+1)
	for _, repo := range state.aclRows.GetRepos() {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			continue
		}
		if configNamed && repoId == configRepoId {
			configHeld = true
		}
		repoIds = append(repoIds, repoId)
	}
	if configNamed && !configHeld {
		repoIds = append(repoIds, configRepoId)
	}
	return repoIds
}

// Advances holders_shrunk_at on next, the state at entry n being built from before, S(n-1), for each repo the entry
// shrinks at its time or at the repo's t_s (§7.9's shrink row, QD-883), the config repo among them, with the entry's
// time beside it as the repo's next t_s (QD-1015). Called once an entry's effects are written, in Apply, in a base's
// re-application and in StateAt's rebuild alike, so every verifier holds one value. It first holds each owner-bound
// repo's list to the devices the entry's state consents for its owner (configAdvanceConsents), so the holders it
// compares are the entry's finished rows'. Neither a listing nor a drop moves a holder by itself: a listing adds a
// consented device, and a drop takes out one AclState's readers already refuse, since they judge consented(d, M)
// beside the list, so what shrinks is the end of consent the entry made, compared as before. Returns what it found, by
// which configAdvanceShrinksAgain takes the same step.
func configAdvanceShrinks(before *ConfigState, next *configStateBuilder, effects []*configStatement) *configShrinks {
	touched := next.sidecarsCopied.any() || next.membersCopied.any() || next.delegationsCopied.any() ||
		next.state.aclRows != before.aclRows || configMailEnclaveChanged(before, next)
	if !touched {
		return &configShrinks{}
	}
	// the state the entry made, an immutable view with an acl part of its own
	rows := next.state.aclRows
	after := configAdvanceConsents(next)
	retirements := configCompromisesOf(effects)
	at := time.UnixMilli(next.state.timeMs)
	shrunk := map[Id]bool{}
	for _, repoId := range configShrinkRepoIds(after) {
		if before.Repo(repoId) == nil {
			// a repo the entry made has no holder to lose, and ACL's fold gave its row the entry's time as its t_s
			continue
		}
		if configHoldersShrink(before, after, repoId, at, retirements) {
			shrunk[repoId] = true
		}
	}
	shrinks := &configShrinks{repoIds: shrunk, consents: next.state.aclRows != rows}
	configSetShrunkAt(next, func(repoId Id) bool { return shrunk[repoId] })
	return shrinks
}

// What configAdvanceShrinks found at an entry: each repo that the entry shrank, and whether the entry changed an
// owner-bound repo's list.
type configShrinks struct {
	repoIds  map[Id]bool
	consents bool
}

// configAdvanceShrinks at an entry that this log applied before on the same state, which found shrinks then. To compare
// the holders of every repo again is nearly all that a rebuild costs, and it grows with the devices and the repos.
func configAdvanceShrinksAgain(next *configStateBuilder, shrinks *configShrinks) {
	if shrinks.consents {
		configAdvanceConsents(next)
	}
	if 0 < len(shrinks.repoIds) {
		configSetShrunkAt(next, func(repoId Id) bool { return shrinks.repoIds[repoId] })
	}
}

// Holds each owner-bound repo's row of next, the state an entry built, to exactly the devices next consents for the
// row's owner (§8.5; §8.8's AclRepo row, the owner's consented sidecar_ids; QD-1191), on a copy of its acl rows. It
// lists a device an owner's consented device or recovery key admitted after the repo's RepoCreate (the scoped clause),
// one an AdmissionConfirm by the owner's consented device confirmed, and an invited first device, each at the entry
// that consents it, a proposal's completing cosign or activating tick included, as ACL's fold lists an OwnerConfirm's
// (acl_access_log.go's consented row). So such a device reads and writes its owner's vault, mailbox and secrets from
// that entry on at every reader, gate and the exchange, which already took it for consented (owner decision 355). It
// drops a listed device at the entry that ends its consent, its revocation, its park, the compromise revocation whose
// cascade voids what its consent rested on, or its member's removal, and at the entry of an OwnerConfirm whose fold
// listed a device that entry leaves unconsented, a parked one's; an ephemeral device, which no consent clause names,
// leaves the first entry that runs this. It lists a dropped device again at the entry from which consented(d, M) holds
// again: a confirmation by the owner's consented device outside the cascade, or the lift of a park that alone kept it
// unconsented, while an admin's AdmissionConfirm of a device whose consent rested on what the cascade voids lists
// nothing, since it restores all but owner-bound reads (§7.9's lift). So the rows-only checks that read the list, gkm's
// GroupForm signer and members' Add rows and evs's client-side drop signer, refuse what AclState refuses. Every entry
// that ends or gives consent writes a sidecar, member or Delegation row, so the shrink step's own guard runs this at
// each one; rows a state cannot index change nothing, their readers already refusing what they would open.
//
// Returns the state the entry made with the listing, an immutable view with an acl part of its own, which the shrink
// step reads: the view this step judged consent on where it changed no list, so an entry builds one acl state here.
func configAdvanceConsents(next *configStateBuilder) *ConfigState {
	after := configCopyState(next.state)
	repos := next.state.aclRows.GetRepos()
	if !slices.ContainsFunc(repos, aclRepoRowOwnerBound) {
		return after
	}
	acl, err := after.Acl()
	if err != nil {
		return after
	}
	listed, changed := acl.listConsentedOwnerDevices(repos)
	if !changed {
		return after
	}
	rows := aclRowsCopy(next.state.aclRows)
	rows.Repos = listed
	next.setAclRows(rows)
	return configCopyState(next.state)
}

// Sets holders_shrunk_at to the builder's position and holders_shrunk_time_ms to its time, the repo's next t_s
// (QD-1015), for each repo shrink names, on a copy of its acl rows. Where shrink names the Genesis's config repo and
// the rows hold no row of it, its row joins them here with both (QD-762), before the first repo whose id is greater,
// as a base's compile sorts them. A row whose holders_shrunk_at is past the position keeps both, so nothing lowers it.
func configSetShrunkAt(next *configStateBuilder, shrink func(repoId Id) bool) {
	n, timeMs := next.state.n, next.state.timeMs
	configRepoId, configNamed := configGenesisRepoId(next.state.genesis)
	configHeld := false
	var rows *protocol.AclRows
	// the builder's rows, copied once
	rowsForWrite := func() *protocol.AclRows {
		if rows == nil {
			rows = &protocol.AclRows{}
			if next.state.aclRows != nil {
				rows = proto.Clone(next.state.aclRows).(*protocol.AclRows)
			}
		}
		return rows
	}
	for i, repo := range next.state.aclRows.GetRepos() {
		repoId, err := IdFromBytes(repo.GetRepoId())
		if err != nil {
			continue
		}
		if configNamed && repoId == configRepoId {
			configHeld = true
		}
		if !shrink(repoId) || n < repo.GetHoldersShrunkAt() {
			continue
		}
		if repo.GetHoldersShrunkAt() != n || repo.GetHoldersShrunkTimeMs() != timeMs {
			row := rowsForWrite().Repos[i]
			row.HoldersShrunkAt, row.HoldersShrunkTimeMs = n, timeMs
		}
	}
	if configNamed && !configHeld && shrink(configRepoId) {
		repos := rowsForWrite().Repos
		index := slices.IndexFunc(repos, func(repo *protocol.AclRepo) bool {
			return 0 < bytes.Compare(repo.GetRepoId(), configRepoId.Bytes())
		})
		if index < 0 {
			index = len(repos)
		}
		rows.Repos = slices.Insert(repos, index, &protocol.AclRepo{
			RepoId:              configRepoId.Bytes(),
			Kind:                protocol.RepoKind_REPO_KIND_CONFIG,
			HoldersShrunkAt:     n,
			HoldersShrunkTimeMs: timeMs,
		})
	}
	if rows != nil {
		next.setAclRows(rows)
	}
}

// The repos whose key holders a base's own change shrinks (QD-746), as its shrunk_repo_ids carries them: each repo of
// after's rows, and the config repo beside them (QD-762), after being the base's state with its tail re-applied, that
// before, S(b-1), holds, and whose KeyHolders lose a holder from before to after by Dropped, so an agent its Delegation
// covers in after is no loss, at the time given or at the repo's t_s as before's row carries it (QD-883, QD-1015), as
// configHoldersShrink judges an entry. Holders after's state cannot compute fail closed, as a shrink. Sorted by id
// bytes, each once.
func configBaseShrunkRepoIds(before *ConfigState, after *ConfigState, at time.Time) [][]byte {
	repoIds := []Id{}
	for _, repoId := range configShrinkRepoIds(after) {
		if before.Repo(repoId) == nil {
			// a repo the base's state made has no holder to lose
			continue
		}
		if configHoldersShrink(before, after, repoId, at, configCompromiseRetirements{}) {
			repoIds = append(repoIds, repoId)
		}
	}
	slices.SortFunc(repoIds, Id.Cmp)
	repoIds = slices.Compact(repoIds)
	repoIdBytes := make([][]byte, 0, len(repoIds))
	for _, repoId := range repoIds {
		repoIdBytes = append(repoIdBytes, repoId.Bytes())
	}
	return repoIdBytes
}

// The repos a base's shrunk_repo_ids name, as a verifier takes them: each a 16-byte repo_id of after's rows or the
// Genesis's config repo, whose row the rows may not hold yet (QD-762), in strictly ascending byte order. Else an error,
// which no honest writer's base gives.
func configBaseShrunkRepoIdsOf(header *bridge.ProjectionHeader, after *ConfigState) (map[Id]bool, error) {
	heldRepoIds := map[Id]bool{}
	for _, repoId := range configShrinkRepoIds(after) {
		heldRepoIds[repoId] = true
	}
	shrunk := map[Id]bool{}
	for i, repoIdBytes := range header.GetShrunkRepoIds() {
		repoId, err := IdFromBytes(repoIdBytes)
		if err != nil {
			return nil, fmt.Errorf("shrunk_repo_ids[%d] of %d bytes", i, len(repoIdBytes))
		}
		if 0 < i && 0 <= bytes.Compare(header.GetShrunkRepoIds()[i-1], repoIdBytes) {
			return nil, fmt.Errorf("shrunk_repo_ids[%d] out of ascending order", i)
		}
		if !heldRepoIds[repoId] {
			return nil, fmt.Errorf("shrunk_repo_ids[%d] names a repo the state does not hold", i)
		}
		shrunk[repoId] = true
	}
	return shrunk, nil
}

// A base in a later base's tail, re-applied on next at its own position: its rows are superseded and it judges
// nothing, but holders_shrunk_at advances again to its position for each repo of the rebuilt rows its shrunk_repo_ids
// name, the config repo's row joining them there if they hold none, which every verifier at the later base holds
// alike, since it keeps the tail's entries. Its list was held to what its change shrank where it landed
// (configApplyBaseShrinks); an id that does not parse names no repo here. An entry that does not parse as a base is an
// error, a fork.
func configReapplyBaseShrinks(next *configStateBuilder, kept *configKeptEntry) error {
	_, header, err := configParseBase(kept.entry)
	if err != nil {
		return fmt.Errorf("the tail's base %d does not parse: %w", kept.n, err)
	}
	shrunk := map[Id]bool{}
	for _, repoIdBytes := range header.GetShrunkRepoIds() {
		if repoId, err := IdFromBytes(repoIdBytes); err == nil {
			shrunk[repoId] = true
		}
	}
	if 0 < len(shrunk) {
		configSetShrunkAt(next, func(repoId Id) bool { return shrunk[repoId] })
	}
	return nil
}

// The shrunk_repo_ids an honest writer signs for a base at this log's next position (QD-746): the state header's fold,
// tail_verdicts and rows give over the tip, built as applying the base builds it, against the tip's state, at timeMs,
// the time the writer expects the entry to carry; api judges the list again at the time it stamps. header's other
// fields must be the base's own, shrunk_repo_ids aside; a header whose tail the log cannot re-apply, or rows that do
// not build, are an error. Nothing is kept and no published state changes. For the goroutine that applies, as Apply
// is, or under the lock that serializes it (ConfigClient's followLock).
func (self *ConfigLog) BaseShrunkRepoIds(header *bridge.ProjectionHeader, rows []byte, timeMs int64) ([][]byte, error) {
	tip := self.state.Load()
	n := tip.n + 1
	verdicts, err := self.checkBaseTail(tip.base, header, n)
	if err != nil {
		return nil, err
	}
	// a copy whose arrays end where its own do, so the dry run appends to arrays of its own and never writes into the
	// ones the log's states share
	before := configCopyState(tip)
	before.chains = before.chains[:len(before.chains):len(before.chains)]
	before.ring = before.ring[:len(before.ring):len(before.ring)]
	// the entry's digest is no input to the holders, so the dry run's is zero
	scratch := &configKeptEntry{
		n:     n,
		entry: &bridge.AuthEntry{NetworkId: self.networkId.Bytes(), N: n, PrevChain: bytes.Clone(tip.chain[:]), Kind: bridge.AuthEntryKindBase, TimeMs: timeMs},
	}
	next, _, err := self.stateFromBase(before, scratch, header, rows)
	if err != nil {
		return nil, err
	}
	if err := self.reapplyTail(next, header.GetFoldedThrough(), n, verdicts, false); err != nil {
		return nil, err
	}
	return configBaseShrunkRepoIds(tip, configCopyState(next.state), time.UnixMilli(timeMs)), nil
}

// A base's own shrinks on next, the state its rows give with its tail re-applied (QD-746; §7.9's shrink row): a
// verifier standing at before, S(b-1), computes the repos at the base's time and requires the header's shrunk_repo_ids
// to be exactly those (errConfigBaseShrinksDiffer otherwise), and one that starts at the base, before nil, takes them;
// either way the list must be well formed. Then holders_shrunk_at advances to the base's position for exactly those
// repos, so a long-running reader, a new device and a cold gate hold one value (D-TEAM-19). An error changes nothing:
// a fork at a reader, a refusal at api.
func configApplyBaseShrinks(before *ConfigState, next *configStateBuilder, header *bridge.ProjectionHeader) error {
	// the state the base made, an immutable view with an acl part of its own
	after := configCopyState(next.state)
	shrunk, err := configBaseShrunkRepoIdsOf(header, after)
	if err != nil {
		return err
	}
	if before != nil {
		computed := configBaseShrunkRepoIds(before, after, time.UnixMilli(next.state.timeMs))
		carried := header.GetShrunkRepoIds()
		if !slices.EqualFunc(computed, carried, bytes.Equal) {
			return fmt.Errorf("%w: the base names %d repos its own change shrinks where this verifier's states give %d, or others",
				errConfigBaseShrinksDiffer, len(carried), len(computed))
		}
	}
	configSetShrunkAt(next, func(repoId Id) bool { return shrunk[repoId] })
	return nil
}
