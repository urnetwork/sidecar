// The log told again to a watcher that came late (§5.6's alarm row, §7.9). A client follows from its start, while its
// host installs its authority only once the anchored head stands, so entries this device applied in between, or while it
// could not write down what they raise, reach no callback. The watcher asks for them here, by the newest entry it has
// recorded.
//
//	kept     past n and in the log's window: each entry as AddEntryCallback told it, or would have
//	folded   past n and gone from the window, a base having folded them: what the rows still say of them, an
//	         admission's device and signers, a rebind's binding and a binding a cascade voided, each at its own position
//	standing the newest state: the recovery windows open there, the admissions and the AdminSet
//
// Every answer reads one published view of the log, so it needs no lock and holds none while it calls back. On every leg.

package sidecar

import (
	"bytes"
	"cmp"
	"maps"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authority that tells its entries again. Optional beside SidecarAuthority: with one that lacks it, a device hears
// only of the entries AddEntryCallback brings.
type SidecarAuthorityReplay interface {
	// The log's own name, its genesis chain: a position says nothing of another log's.
	LogGenesis() []byte
	// Calls callback with each entry past n, oldest first, on the caller's goroutine, and answers what stands at the
	// newest state: an entry's shape at that state's pin, with every recovery window open there and no effect. Nil, with
	// no call, before the first state.
	ReplayEntries(n uint64, callback SidecarAuthorityEntryFunction) *SidecarAuthorityEntry
}

var _ SidecarAuthorityReplay = (*ConfigAuthority)(nil)

// See SidecarAuthorityReplay.
func (self *ConfigAuthority) LogGenesis() []byte {
	return bytes.Clone(self.client.args.GenesisChain[:])
}

// See SidecarAuthorityReplay.
func (self *ConfigAuthority) ReplayEntries(n uint64, callback SidecarAuthorityEntryFunction) *SidecarAuthorityEntry {
	return self.client.replayEntries(n, callback)
}

// See SidecarAuthorityReplay.
func (self *ConfigClient) replayEntries(n uint64, callback SidecarAuthorityEntryFunction) *SidecarAuthorityEntry {
	log := self.configLog.Load()
	if log == nil {
		return nil
	}
	view := log.history.view.Load()
	if view == nil {
		return nil
	}
	tip := view.tip
	for _, entry := range configFoldedEntries(tip, n, min(view.from, tip.n)) {
		callback(entry)
	}
	before, hasBefore := log.history.stateIn(view, max(n, view.from))
	for k := max(n, view.from) + 1; k <= tip.n; k += 1 {
		after, hasAfter := log.history.stateIn(view, k)
		if kept := view.entries[k-view.from]; hasBefore && hasAfter && kept != nil && kept.verdictHeld {
			verdict := kept.verdict
			verdict.Pin, verdict.Kind = after.Pin(), kept.entry.GetKind()
			callback(self.authorityEntryOf(log, kept, before, after, verdict))
		}
		before, hasBefore = after, hasAfter
	}
	standing := &SidecarAuthorityEntry{Pin: tip.Pin(), TimeMs: tip.TimeMs(), Applied: true, Windows: []SidecarRecoveryWindow{}}
	for _, row := range tip.PendingProposals() {
		if window, ok := tip.RecoveryWindow(row.GetProposalId()); ok {
			standing.Windows = append(standing.Windows, configAuthorityWindow(row.GetProposalId(), window))
		}
	}
	standing.countAdmissions(tip)
	return standing
}

// The admissions, the rebinds and the ends of recovery bindings of positions past n and at or below through, as state's
// rows keep them, one entry a position, in position order: all that is left of entries a base folded. A binding that
// another replaced since is told too, as its entry was; one a cascade voided only where none replaced it.
func configFoldedEntries(state *ConfigState, n uint64, through uint64) []*SidecarAuthorityEntry {
	positionEntries := map[uint64]*SidecarAuthorityEntry{}
	if through <= n {
		return []*SidecarAuthorityEntry{}
	}
	// one entry a position, as the log had: a tick may let several devices in, and a reader takes each position once
	entryAt := func(at uint64) *SidecarAuthorityEntry {
		if at <= n || through < at {
			return nil
		}
		entry := positionEntries[at]
		if entry == nil {
			entry = &SidecarAuthorityEntry{Pin: &bridge.AuthPin{Version: at}, Kind: bridge.AuthEntryKindStatement, Applied: true}
			positionEntries[at] = entry
		}
		return entry
	}
	add := func(at uint64, timeMs int64, signedType bridge.SignedType, body proto.Message, signers [][]byte) {
		entry := entryAt(at)
		if entry == nil {
			return
		}
		bodyBytes, err := proto.Marshal(body)
		if err != nil {
			return
		}
		effect := &SidecarAuthorityEffect{Type: signedType, Body: bodyBytes}
		for _, signer := range signers {
			effect.Signers = append(effect.Signers, configRowsSignerOf(signer))
		}
		entry.TimeMs = max(entry.TimeMs, timeMs)
		entry.Effects = append(entry.Effects, effect)
	}
	for _, sidecarId := range state.SidecarIds() {
		row := state.SidecarRow(sidecarId)
		if _, untagged := configRowMember(row); !untagged {
			// a tagged row keeps no member its admission named
			continue
		}
		at, timeMs, signers := configRowNewestAdmission(row)
		add(at, timeMs, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			SidecarId: row.GetSidecarId(), MemberId: row.GetMemberId(), Ephemeral: row.GetEphemeral(), Capabilities: row.GetCapabilities(),
		}, signers)
	}
	for _, memberId := range state.MemberIds() {
		bindings := state.Member(memberId).GetBindings()
		for i, binding := range bindings {
			if binding.GetReason() == bridge.RecoveryRebindReason_RECOVERY_REBIND_REASON_UNSPECIFIED {
				// a first binding, which raises nothing
				continue
			}
			rebind := &protocol.RecoveryRebind{MemberId: memberId.Bytes(), SigningKeySha256: binding.GetKeySha256(), Reason: binding.GetReason()}
			if i+1 < len(bindings) {
				rebind.PrevSha256 = bindings[i+1].GetKeySha256()
			}
			add(binding.GetAt(), 0, bridge.SignedType_SIGNED_RECOVERY_REBIND, rebind, [][]byte{binding.GetSigner()})
		}
		if 0 < len(bindings) {
			if entry := entryAt(state.cascadeVoidedAt(bindings[0].GetSigner(), bindings[0].GetAt())); entry != nil {
				entry.VoidedBindings = append(entry.VoidedBindings, SidecarVoidedBinding{
					MemberId: memberId, KeySha256: bytes.Clone(bindings[0].GetKeySha256()), Signer: bytes.Clone(bindings[0].GetSigner()),
				})
			}
		}
	}
	return slices.SortedFunc(maps.Values(positionEntries), func(a *SidecarAuthorityEntry, b *SidecarAuthorityEntry) int {
		return cmp.Compare(a.Pin.GetVersion(), b.Pin.GetVersion())
	})
}

// The position, the time and the signers of the row's newest admission: of a device the store left and that was admitted
// again since, whose row goes on naming the first one, the one that let it back in, whose time no row keeps.
func configRowNewestAdmission(row *bridge.SidecarRow) (at uint64, timeMs int64, signers [][]byte) {
	at, timeMs = row.GetAdmittedAt(), row.GetAdmittedTimeMs()
	for n, signer := range configRowAdmissions(row) {
		if at < n {
			at, timeMs, signers = n, 0, nil
		}
		if n == at {
			signers = append(signers, signer)
		}
	}
	return at, timeMs, signers
}

// The entry whose compromise cascade voids what the sidecar signer signed at at, the first of several, 0 for none.
func (self *ConfigState) cascadeVoidedAt(signer []byte, at uint64) uint64 {
	sidecarId, err := IdFromBytes(signer)
	if err != nil {
		return 0
	}
	voidedAt := uint64(0)
	for _, span := range self.sidecars[sidecarId].GetCascades() {
		if span.GetFrom() <= at && at < span.GetUntil() && (voidedAt == 0 || span.GetUntil() < voidedAt) {
			voidedAt = span.GetUntil()
		}
	}
	return voidedAt
}

// The signer a row's bytes name, RowsSigner's reverse as far as the bytes tell: a sidecar by its id, a recovery key by
// its hash. A Delegation's id has a key hash's length and names no device either.
func configRowsSignerOf(signer []byte) ConfigSigner {
	if sidecarId, err := IdFromBytes(signer); err == nil {
		return ConfigSigner{Kind: ConfigSignerSidecar, SidecarId: sidecarId}
	}
	return ConfigSigner{Kind: ConfigSignerRecovery, RecoveryKeySha256: bytes.Clone(signer)}
}
