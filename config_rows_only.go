// §7.9's apply(e) for the gates: api, evs, gkm and every other gate service hold no config key, so they cannot open a
// config head or recompile one (§8.9). Rows-only mode is ConfigLog's own walk with that one step left out: a base
// applies by bridge.VerifyBaseKeyless (the signature, prev_chain, rows by rows_sha256 and size, and neither version
// below the previous base's, so no base rolls back policy or the fold), its signer a config writer at S(my.n), then
// its rows replace the state's and its tail re-applies keeping each verdict; statements and ticks apply by the
// ordinary rules at S(my.n). So a rows-only verdict is a full reader's: the settings a rule judges by, self_admit and
// scim_signer, ride rows (DESIGN-DETAILS 5.2.3, config_settings.go), and only devices read the head-only ones, which a
// rows-only state reports unknown.
//
// Gates read the log from wherever is cheapest: the verified read cache {acl_<networkId>}e when it records {acl_}v's
// current value and holds every position they need, else proj/ on the first metadata cluster (§7.9, ACL-M2-13's
// AclGateDirectSource), or api's read surface for the other gates (plan-SOCK-gate-data). None of those decides
// anything: ApplyRun checks a whole run against the process's own pin before any of it applies, refusing a run whose
// links break or that carries at a position the log holds an A_n other than the one held there, and the log goes on
// from its own pin, so a stale or forged copy costs a re-read and never moves the log, and a stale copy is no lower
// n: nothing here ever lowers a log. A cold start (RestoreConfigLogRowsOnly) is held to a floor, the pin the process
// last held for the network, so a restart of the cache from a stale copy cannot land below it either.
//
// The one fork a run cannot hide: an unsigned TICK chains onto the pin it names, so a copy that forged one at the
// next position moves the log onto a chain proj/ does not hold, and the next run from proj/ is refused as a second
// A_n. Only api writes {acl_}e, so that copy is api's, which can write proj/ too (§7.9's read row).
//
// Rows-only code reads no Postgres (I-12), carries no connect type and runs on every leg, though its callers, the gate
// services, are !sidecar_http. Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// A run of entries refused whole, none of it applied: ConfigRunError says why. The log goes on from its own pin.
	ErrConfigRunRefused = errors.New("config entry run refused")
	// A log a cold start would build ends below the pin the process last held for the network: a lower n (§8.9).
	ErrConfigBelowPin = errors.New("config log below the reader's own pin")
	// A base in a run names rows the source cannot serve now: the run is refused whole and the log goes on, since
	// what a reader cannot fetch is withheld, not forked (§7.9's retain row). The caller reads again later.
	ErrConfigRowsUnavailable = errors.New("config base rows unavailable")
)

// Why a run was refused: the position, what this log holds there and what the run carried there. For a second A_n at
// a position this log holds, both digests are the evidence an alarm carries; for a broken link, RemoteChain is the
// digest the entry before it gave.
type ConfigRunError struct {
	// The position.
	N uint64
	// A_N as this log holds it, when it holds one.
	LocalChain    [sha256.Size]byte
	HasLocalChain bool
	// A_N as the run carries it.
	RemoteChain [sha256.Size]byte
	// What did not hold, ids and positions only (I-13).
	Reason string
}

// The position and both digests.
func (self *ConfigRunError) Error() string {
	return fmt.Sprintf("%s at %d: %s (local %x, run %x)", ErrConfigRunRefused, self.N, self.Reason, self.LocalChain[:8], self.RemoteChain[:8])
}

// ErrConfigRunRefused.
func (self *ConfigRunError) Unwrap() error {
	return ErrConfigRunRefused
}

// A log at S(0) for a reader that holds no config key: NewConfigLog's, whose bases skip the config head's check and
// whose states report the head-only ServiceSettings unknown. A gate starts one at the network's newest base with
// RestoreConfigLogRowsOnly instead, since entries before the retention point are gone.
func NewConfigLogRowsOnly(settings *ConfigLogSettings, signedGenesis []byte) (*ConfigLog, error) {
	self, err := NewConfigLog(settings, signedGenesis)
	if err != nil {
		return nil, err
	}
	self.rowsOnly = true
	return self, nil
}

// A rows-only log from a run of entries, as a gate starts cold: at the newest base among retained.Entries, which must
// reach back to that base's tail (folded_through + 1), then every entry after it, as RestoreConfigLog does for a new
// device. The base's signer must be a config writer at S(b-1) as the base gives it, its rows with its tail re-applied
// by its verdicts, or the genesis owner's device when no base precedes it (QD-1192): what a reader that never saw the
// entries before it takes on trust; its chain onward is checked entry by entry.
//
// floor is the pin the process last held for the network, nil for none: a log ending below it is ErrConfigBelowPin,
// and one holding a different A_n at its position is ErrConfigRunRefused, so no restart from a stale copy lands lower
// (§8.9). A floor before what the run holds checks its number alone.
func RestoreConfigLogRowsOnly(settings *ConfigLogSettings, retained *ConfigRetained, rowsSource ConfigRowsSource, floor *bridge.AuthPin) (*ConfigLog, error) {
	return restoreConfigLogRowsOnly(settings, retained, rowsSource, floor, nil)
}

// A network-scoped reader must bind the signed genesis to the network it requested before it reads any rows.
func restoreConfigLogRowsOnly(settings *ConfigLogSettings, retained *ConfigRetained, rowsSource ConfigRowsSource, floor *bridge.AuthPin, networkId *Id) (*ConfigLog, error) {
	self, err := NewConfigLogRowsOnly(settings, retained.SignedGenesis)
	if err != nil {
		return nil, err
	}
	if networkId != nil && self.networkId != *networkId {
		return nil, &ConfigRunError{Reason: "genesis names another network"}
	}
	if err := self.restore(retained, rowsSource, floor); err != nil {
		return nil, err
	}
	if err := self.checkFloor(floor); err != nil {
		return nil, err
	}
	return self, nil
}

// Whether this log holds no config key: its bases skip the head check and its states report the head-only
// ServiceSettings unknown.
func (self *ConfigLog) RowsOnly() bool {
	return self.rowsOnly
}

// Only bases beyond the current pin need a lookup after the chain check.
// Preserve their order, including repeated requests for the same rows.
type configRunBase struct {
	n          uint64
	rowsSha256 []byte
}

// Checks one link of a run before any of it applies. Both a page and an
// indexed restart need just the preceding digest and position for this step.
func (self *ConfigLog) checkRunEntry(entry *bridge.AuthEntry, i int, previousN uint64, previousChain [sha256.Size]byte) ([sha256.Size]byte, *ConfigRunError) {
	if !bytes.Equal(entry.GetNetworkId(), self.networkId.Bytes()) {
		return [sha256.Size]byte{}, &ConfigRunError{N: entry.GetN(), Reason: "another network's entry"}
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		return chain, &ConfigRunError{N: entry.GetN(), Reason: "an entry with no digest"}
	}
	if i > 0 {
		if entry.GetN() != previousN+1 {
			return chain, &ConfigRunError{N: entry.GetN(), Reason: fmt.Sprintf("a gap after %d", previousN)}
		}
		if !bytes.Equal(entry.GetPrevChain(), previousChain[:]) {
			return chain, &ConfigRunError{N: entry.GetN(), RemoteChain: previousChain, Reason: "prev_chain is not the run's own A_{n-1}"}
		}
	}
	return chain, nil
}

// Applies a run of entries, verbatim and in position order, from wherever a gate read them (§8.9). The run is checked
// whole first, and refused whole with a ConfigRunError when it breaks: each entry is this network's, at the position
// after the one before it and chaining onto that one's digest; the run starts no further on than this log's next
// position; and at each position this log holds, the run carries the A_n held there. Then the entries past this
// log's position apply in order, as Apply does each, and their verdicts come back. A run ending at or below this
// log's position, a stale copy's, applies nothing and lowers nothing. An error from Apply (a fork, or a base whose
// rows rowsSource cannot serve) stops the run where it happened, the entries before it applied.
//
// For the log's one applying goroutine, as Apply is.
func (self *ConfigLog) ApplyRun(entryBytes [][]byte, rowsSource ConfigRowsSource) ([]ConfigVerdict, error) {
	return self.applyRun(&ConfigProjection{Entries: entryBytes}, rowsSource)
}

// Both public runs and sealed follower pages use the same preflight. The
// latter can reopen their exact entries and rows after all links pass.
func (self *ConfigLog) applyRun(page *ConfigProjection, rowsSource ConfigRowsSource) ([]ConfigVerdict, error) {
	if self.fork != nil {
		return nil, self.fork
	}
	count := page.entryCount()
	if count == 0 {
		return nil, nil
	}
	refuse := func(runError *ConfigRunError) error {
		if self.refusedRun != *runError {
			self.refusedRun = *runError
			self.log.Errorf("[config]%s run refused at %d: %s", self.networkId, runError.N, runError.Reason)
		}
		return runError
	}

	// Check links one entry at a time. Defer overlap and anchor errors
	// until all links parse, just as when the decoded run was kept whole.
	state := self.state.Load()
	var first, previousN uint64
	var previousChain [sha256.Size]byte
	var overlap *ConfigRunError
	var bases []configRunBase
	firstPending := count
	offAnchor := false
	for i := range count {
		entry, _, err := page.entryAt(i)
		if err != nil {
			if errors.Is(err, ErrConfigEntryMalformed) {
				return nil, refuse(&ConfigRunError{Reason: fmt.Sprintf("entry %d of the run does not parse", i)})
			}
			return nil, err
		}
		chain, refusal := self.checkRunEntry(entry, i, previousN, previousChain)
		if refusal != nil {
			return nil, refuse(refusal)
		}
		n := entry.GetN()
		previousN, previousChain = n, chain
		if i == 0 {
			first = n
			offAnchor = first == state.n+1 && !bytes.Equal(entry.GetPrevChain(), state.chain[:])
		}
		if n <= state.n {
			if firstPending == count && overlap == nil {
				if local, ok := state.chainAt(n); ok && local != chain {
					overlap = &ConfigRunError{N: n, LocalChain: local, HasLocalChain: true, RemoteChain: chain,
						Reason: "a second A_n at a position this log holds"}
				}
			}
			continue
		}
		firstPending = min(firstPending, i)
		if entry.GetKind() == bridge.AuthEntryKindBase && rowsSource != nil {
			// An unreadable header remains Apply's fork to judge.
			_, header, err := configParseBase(entry)
			if err == nil && len(header.GetRowsSha256()) == sha256.Size {
				bases = append(bases, configRunBase{n: n, rowsSha256: header.GetRowsSha256()})
			}
		}
	}
	if state.n+1 < first {
		return nil, fmt.Errorf("%w: the run starts at %d after %d", ErrConfigEntryAhead, first, state.n)
	}
	if overlap != nil {
		return nil, refuse(overlap)
	}
	if previousN <= state.n {
		return nil, nil
	}
	if offAnchor {
		return nil, refuse(&ConfigRunError{N: first, LocalChain: state.chain, HasLocalChain: true, Reason: "prev_chain is not this log's A_n"})
	}

	// Freeze the checked slice headers before any source callback. Apply
	// still reads the caller's verbatim envelopes and retains its own copies.
	var pending [][]byte
	if page.index == nil {
		pending = slices.Clone(page.Entries[firstPending:])
	}
	prefetched := configPrefetchedRowsSource{rows: map[[sha256.Size]byte][]byte{}, next: rowsSource, private: page.index != nil}
	for _, base := range bases {
		if page.index != nil {
			// Read every required sealed value before applying the first
			// entry. No row bytes need to remain live across this check.
			digest := [sha256.Size]byte(base.rowsSha256)
			rows, err := page.index.OpenRows(digest)
			if err == nil {
				var actual []byte
				actual, err = recordSourceSha256(rows)
				if err == nil && !bytes.Equal(actual, digest[:]) {
					err = ErrConfigRowsUnavailable
				}
			}
			if err != nil {
				return nil, fmt.Errorf("%w: base %d: %w", ErrConfigRowsUnavailable, base.n, err)
			}
			continue
		}
		rows, err := rowsSource.Rows(self.networkId, base.rowsSha256)
		if err != nil {
			return nil, fmt.Errorf("%w: base %d: %w", ErrConfigRowsUnavailable, base.n, err)
		}
		prefetched.rows[[sha256.Size]byte(base.rowsSha256)] = rows
	}
	testHookBarrier("config.run.checked", self.networkId.String())

	verdicts := []ConfigVerdict{}
	for i := firstPending; i < count; i += 1 {
		var entry *bridge.AuthEntry
		var raw []byte
		if page.index == nil {
			raw = pending[i-firstPending]
		} else {
			var err error
			entry, raw, err = page.entryAt(i)
			if err != nil {
				return verdicts, err
			}
			if len(bases) != 0 && bases[0].n == entry.GetN() {
				// A scratch failure on reopen is retriable. Return it
				// before Apply might treat a missing value as a fork.
				base := bases[0]
				bases = bases[1:]
				rows, err := rowsSource.Rows(self.networkId, base.rowsSha256)
				if err != nil {
					return verdicts, fmt.Errorf("%w: base %d: %w", ErrConfigRowsUnavailable, base.n, err)
				}
				prefetched.rows[[sha256.Size]byte(base.rowsSha256)] = rows
			}
		}
		verdict, err := self.applyEntry(entry, raw, prefetched)
		if err != nil {
			return verdicts, err
		}
		if page.index != nil {
			clear(prefetched.rows)
		}
		verdicts = append(verdicts, verdict)
	}
	return verdicts, nil
}

// The rows a run fetched before applying, then the source's own.
type configPrefetchedRowsSource struct {
	rows    map[[sha256.Size]byte][]byte
	next    ConfigRowsSource
	private bool
}

// The fetched rows, else the source's.
func (self configPrefetchedRowsSource) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	if len(rowsSha256) == sha256.Size {
		if rows, found := self.rows[[sha256.Size]byte(rowsSha256)]; found {
			return rows, nil
		}
	}
	if self.next == nil {
		return nil, errors.New("no rows source")
	}
	return self.next.Rows(networkId, rowsSha256)
}

// The source's check.
func (self configPrefetchedRowsSource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	if self.next == nil {
		return nil, errors.New("no config head reader")
	}
	return self.next.CheckHead(check)
}

// A rows source for a reader that opens no config head: Rows from the function given, CheckHead refused, which a
// rows-only log never calls.
type ConfigRowsOnlySource func(networkId Id, rowsSha256 []byte) ([]byte, error)

// The function's rows.
func (self ConfigRowsOnlySource) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	return self(networkId, rowsSha256)
}

// Refused: a rows-only reader opens no config head.
func (self ConfigRowsOnlySource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	return nil, errors.New("a rows-only source opens no config head")
}

// §7.9's objects on the first metadata cluster, which api writes and api, evs and gkm read (owner decision 145): entry
// n at proj/<network_id>/<n zero-padded to 20 digits>/_, entry 0 holding the Signed Genesis verbatim
// (plan-TEAM-genesis-custody), and a base's rows content-addressed at projrows/<network_id>/<hex sha256>/_. No key
// prefixes another (§11.8's keys row).
func ConfigEntryKey(networkId Id, n uint64) string {
	return fmt.Sprintf("proj/%s/%020d/_", networkId, n)
}

// The prefix every entry key of the network starts with, for a LIST, which returns them in position order.
func ConfigEntryKeyPrefix(networkId Id) string {
	return fmt.Sprintf("proj/%s/", networkId)
}

// The position an entry key of the network names, false for any other key.
func ParseConfigEntryKey(networkId Id, key string) (uint64, bool) {
	prefix := ConfigEntryKeyPrefix(networkId)
	if !strings.HasPrefix(key, prefix) || !strings.HasSuffix(key, "/_") {
		return 0, false
	}
	digits := key[len(prefix) : len(key)-len("/_")]
	if len(digits) != 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// A base's rows' key.
func ConfigRowsKey(networkId Id, rowsSha256 []byte) string {
	return fmt.Sprintf("projrows/%s/%s/_", networkId, hex.EncodeToString(rowsSha256))
}

// A base whose version is not the tip's next or whose prev_chain is not A_tip: the tip moved, and its writer re-signs
// at the new tip (§7.9's base row, api's 409).
var ErrConfigTipMoved = errors.New("config tip moved")

// api's verdict on a base before it appends one (§7.9's base row; DESIGN-DETAILS 5.2.4's ApiAcceptBase), as Check is for
// a statement, at timeMs, the time_ms api stamps on the entry if it lands: ErrConfigTipMoved when the header's version
// is not the tip's next or its prev_chain is not A_tip; else what applying it at the next position would find, a
// signer that is no config writer at S(tip), or one that is suspended there, which readers don't ask (suspendsWriter),
// a bad signature, rows that do not hash to rows_sha256 or do not build,
// either version below the newest base's, a folded_through neither the newest base's nor at or past it, more than
// 4,096 entries unfolded, tail_verdicts other than api's own verdicts on the tail, or shrunk_repo_ids that are not
// ascending repo ids of the rows, or a change its signer's member may not make (config_base_changes.go), as an
// ErrConfigRefused. shrunk_repo_ids well formed that are not the repos the base's
// own change shrinks at timeMs answer ErrConfigTipMoved too: its writer computed them at its own clock, since only api
// knows the time, and signs again (QD-746); every reader then computes the list api checked, at the entry's time. So does
// a base that turns team_roles on and has a tail (turnsTeamRolesOn).
// Nothing is kept and no state changes, so a refused base is no fork here: it never reached the log. A rows-only
// reader cannot read the config head, so its descent is CheckConfigPushes's, from the pushes the base carries
// (plan-TEAM-api-config-head-reach). For the goroutine that applies, as Apply is.
func (self *ConfigLog) CheckBase(signedHeader []byte, rows []byte, timeMs int64) error {
	if self.fork != nil {
		return fmt.Errorf("%w: the log stopped at a fork", ErrConfigRefused)
	}
	state := self.state.Load()
	entry := &bridge.AuthEntry{
		NetworkId: self.networkId.Bytes(),
		N:         state.n + 1,
		PrevChain: bytes.Clone(state.chain[:]),
		Kind:      bridge.AuthEntryKindBase,
		TimeMs:    timeMs,
		Body:      signedHeader,
	}
	signed, header, err := configParseBase(entry)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if header.GetVersion() != entry.GetN() || !bytes.Equal(header.GetPrevChain(), entry.GetPrevChain()) {
		return fmt.Errorf("%w: a base for %d at tip %d", ErrConfigTipMoved, header.GetVersion(), state.n)
	}
	signerId, err := configBaseSigner(signed)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigSigner, err)
	}
	if !state.IsConfigWriter(signerId) {
		return fmt.Errorf("%w: the base's signer is no config writer at %d", ErrConfigAuthority, state.n)
	}
	if state.suspendsWriter(signerId) {
		return fmt.Errorf("%w: the base's signer is suspended at %d", ErrConfigAuthority, state.n)
	}
	var previousHeader *bridge.ProjectionHeader
	if state.base != nil {
		previousHeader = state.base.header
	}
	if _, err := bridge.VerifyBaseKeyless(entry, state.IdentityKey(signerId), rows, previousHeader); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	// a feature api's own release lacks, or bits the rows clear (§16.6)
	if err := configCheckBaseAuthFeatures(state, header, rows, self.authFeatures); err != nil {
		return err
	}
	if state.turnsTeamRolesOn(AuthFeature(header.GetAuthFeatures())) && header.GetFoldedThrough() != state.n {
		return fmt.Errorf("%w: a base that turns team_roles on folds through %d, not the tip at %d", ErrConfigTipMoved, header.GetFoldedThrough(), state.n)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	verdicts, err := self.checkBaseTail(state.base, header, entry.GetN())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if err := self.checkBaseLogPart(state, signerId, header, rows, nil); err != nil {
		return fmt.Errorf("%w: %w, signed by %s", ErrConfigRule, err, signerId)
	}
	scratch := &configKeptEntry{n: entry.GetN(), chain: chain, entry: entry, entryBytes: nil}
	next, _, err := self.stateFromBase(state, scratch, header, rows)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if err := self.reapplyTail(next, header.GetFoldedThrough(), entry.GetN(), verdicts, false); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	if err := configCheckBaseThreshold(state, next.state); err != nil {
		return fmt.Errorf("%w: %w, signed by %s", ErrConfigRule, err, signerId)
	}
	if err := configApplyBaseShrinks(state, next, header); err != nil {
		if errors.Is(err, errConfigBaseShrinksDiffer) {
			return fmt.Errorf("%w: %w at %d", ErrConfigTipMoved, err, timeMs)
		}
		return fmt.Errorf("%w: %w", ErrConfigRule, err)
	}
	return nil
}
