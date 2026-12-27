//go:build !ios_extension && !sidecar_http

// §27.7's new_destination (DESIGN-COMPUTE §27.7; SAFE-M13-07, D-SAFE-5): a taint-driven approval asks while its
// destination is new to the member. A destination is what an action reaches, keyed by its kind:
//
//	23 fetch_unlisted_url  the URL's registrable domain, by the Public Suffix List (x/net/publicsuffix), its host
//	                       lowercased in punycode; an IP literal is its own destination, and a public suffix, which
//	                       no one registers, is none, so it is never known
//	24 tainted_send        the enclave it reaches (field 42's enclave_id); a send into none has no destination
//	25 calendar_write      the calendar link (field 54's repo id)
//
// Kinds 26 and 27 have none: a connected service's writes reach the person's own account, and support is one fixed
// recipient (§28.8).
//
// A destination is known when, in the last KnownDestinationDays, the member's record shows a person's approval of an
// action reaching it, an untainted run's action reaching it, or the person's own words in a run naming it.
// SafetyKnownDestinations keeps the index, in memory, built from the member's vault as this device's record reader
// holds it, each entry dated by its own time, read on from where it stopped at each ask, and rebuilt at a start, never
// asking a server:
//
//   - a person's approval: an approval_decision (kind 20) approving on channel device, presence or harness makes its
//     request's (kind 19) action's destination known from the decision's time, whichever of the two is read first: a
//     vault reads its devices' streams in their ids' order, and the person approves on another device than the one that
//     asked. An automatic approval, channel 4, never makes one known, so the classifier cannot widen its own reach;
//   - an untainted run's action: each entry of a kind a reader registers (registerSafetyDestinationReader) whose header
//     is untainted, read by that reader: FETCH's fetches (23), ENC's and HARN's sends (24) and MAILCAL's calendar
//     receipts (25) register theirs as they land, and none has yet; a tainted run's own action makes nothing known;
//   - the person's own words: those the run's input path delivered (§20.7's kind (a)), as the classifier's inputs keep
//     them (SafetyInputs.PersonWords), naming a host whose registrable domain is the destination's, or the
//     destination's id; never words a run quoted. Other runs' words in their session entries come through a reader
//     CTXH registers, which none has yet.
//
// A record this device cannot read whole leaves every destination unknown, which asks: no vault, no reader, a log
// whose last sync did not reach every stream's head, an entry that does not parse is passed over. An agents' enclave's
// daemon reads its sponsor's record as their other devices do (CO-43), so its index is the member's too.
//
// Safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/urnetwork/sidecar/protocol"
)

// The action names no destination this rule can know: a public suffix, an empty host, a send into no enclave. Its
// new_destination holds.
var ErrSafetyNoDestination = errors.New("no destination the member could know")

// What an action reaches, as the member's record makes it known (see the file comment).
type SafetyDestination struct {
	// 23, 24 or 25.
	Kind SidecarActionKind
	// The registrable domain, the enclave's id or the calendar link's repo id, as the index keys it.
	Key string
}

// A registrable domain's destination: host's, lowercased, in punycode as field 4 carries it, by the Public Suffix List;
// an IP literal's own; ErrSafetyNoDestination for an empty host or a public suffix itself.
func SafetyFetchDestination(host string) (*SafetyDestination, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return nil, fmt.Errorf("%w: an empty host", ErrSafetyNoDestination)
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return &SafetyDestination{Kind: SidecarActionFetchUnlistedUrl, Key: address.Unmap().String()}, nil
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrSafetyNoDestination, err)
	}
	return &SafetyDestination{Kind: SidecarActionFetchUnlistedUrl, Key: domain}, nil
}

// An enclave's destination.
func SafetyEnclaveDestination(enclaveId Id) *SafetyDestination {
	return &SafetyDestination{Kind: SidecarActionTaintedSend, Key: enclaveId.String()}
}

// A calendar link's destination.
func SafetyCalendarDestination(linkRepoId Id) *SafetyDestination {
	return &SafetyDestination{Kind: SidecarActionCalendarWrite, Key: linkRepoId.String()}
}

// The destination action reaches (see the file comment): nil with no error for a kind that has none, 26, 27 and every
// kind outside §27.4's; ErrSafetyNoDestination where a kind that has one names none it can know.
func SafetyDestinationOf(action *protocol.CanonicalAction) (*SafetyDestination, error) {
	switch SidecarActionKind(action.GetKind()) {
	case SidecarActionFetchUnlistedUrl:
		return SafetyFetchDestination(action.GetHost())
	case SidecarActionTaintedSend:
		enclaveId := action.GetEnclave().GetEnclaveId()
		if len(enclaveId) != recordIdByteCount {
			return nil, fmt.Errorf("%w: a send into no enclave", ErrSafetyNoDestination)
		}
		return SafetyEnclaveDestination(recordIdOf(enclaveId)), nil
	case SidecarActionCalendarWrite:
		link := action.GetCalendarLink()
		if len(link) != recordIdByteCount {
			return nil, fmt.Errorf("%w: a write naming no calendar link", ErrSafetyNoDestination)
		}
		return SafetyCalendarDestination(recordIdOf(link)), nil
	}
	return nil, nil
}

// Reads the destinations an untainted run's entry of one kind shows its action reaching.
type safetyDestinationReader func(entry *RecordReadEntry) []*SafetyDestination

// Each record kind's reader, registered from the file that writes the kind, at init. Written only during the
// package's init, so read without a lock after it.
var safetyDestinationReaders = map[RecordKind]safetyDestinationReader{}

// Registers read as kind's destination reader, from an init function in the kind's own file. A kind registered twice,
// or one of the approval family's, which the index reads itself, is a build error.
func registerSafetyDestinationReader(kind RecordKind, read safetyDestinationReader) {
	_, registered := safetyDestinationReaders[kind]
	if registered || read == nil || kind == RecordKindApproval || kind == RecordKindApprovalDecision {
		panic(fmt.Sprintf("safety destination reader for kind %d registered twice or not at all", kind))
	}
	safetyDestinationReaders[kind] = read
}

// What the index reads of a record (*RecordReader is one).
type SafetyVaultReader interface {
	// The log's streams, and whether the last sync read every stream to its head.
	Streams(logId Id) ([]*RecordReadStream, bool)
	// The entries of kinds at or after from in the log's read order, and where to ask from next.
	EntriesOfKinds(logId Id, from int, kinds ...RecordKind) ([]*RecordReadEntry, int)
}

// The member's vault as this device reads it.
type SafetyVault struct {
	Reader SafetyVaultReader
	LogId  Id
	// The member the vault is.
	MemberId Id
}

// What NewSafetyKnownDestinations builds on.
type SafetyKnownDestinationsArgs struct {
	// The member's vault, or why this device has none to read now, which leaves every destination unknown.
	Vault func() (*SafetyVault, error)
	// Nil for the defaults.
	Settings *SafetySettings
	// Nil for real time.
	Clock Clock
}

// The member's known destinations (see the file comment).
type SafetyKnownDestinations struct {
	vault    func() (*SafetyVault, error)
	settings *SafetySettings
	clock    Clock

	stateLock sync.Mutex
	// the vault the index reads, and where its read order stopped
	logId Id
	from  int
	// each destination's newest time it was made known, Unix milliseconds
	destinationMillis map[SafetyDestination]int64
	// each approval request's destination, for its decisions
	approvalIdDestinations map[Id]SafetyDestination
	// when a person approved a request not read yet, Unix milliseconds: the approver's stream and the requester's are
	// read one after the other, whichever device's id comes first
	approvalIdMillis map[Id]int64
}

// The index over args; it reads nothing until asked.
func NewSafetyKnownDestinations(args *SafetyKnownDestinationsArgs) (*SafetyKnownDestinations, error) {
	if args == nil || args.Vault == nil {
		return nil, errors.New("known destinations with no vault")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &SafetyKnownDestinations{
		vault:                  args.Vault,
		settings:               settings,
		clock:                  clockOrReal(args.Clock),
		destinationMillis:      map[SafetyDestination]int64{},
		approvalIdDestinations: map[Id]SafetyDestination{},
		approvalIdMillis:       map[Id]int64{},
	}, nil
}

// See SafetyKnownSource: whether destination is known to memberId now (see the file comment), the run's own
// personWords counting as the person's naming it; an error, which asks, where the member's vault does not read whole.
func (self *SafetyKnownDestinations) Known(memberId Id, destination *SafetyDestination, personWords []string) (bool, error) {
	if destination == nil {
		return false, ErrSafetyNoDestination
	}
	if safetyWordsName(personWords, destination) {
		return true, nil
	}
	vault, err := self.vault()
	if err != nil {
		return false, err
	}
	if vault == nil || vault.Reader == nil {
		return false, errors.New("no record reader holds the member's vault")
	}
	if vault.MemberId != memberId {
		return false, fmt.Errorf("the vault this device reads is not member %s's", memberId)
	}
	if _, complete := vault.Reader.Streams(vault.LogId); !complete {
		return false, errors.New("the member's vault is not read whole")
	}
	window := time.Duration(self.settings.KnownDestinationDays) * 24 * time.Hour
	now := self.clock.Now()
	// where the index stopped, read on outside the lock; a read another ask finished first is its to apply
	from := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if vault.LogId != self.logId {
			self.logId = vault.LogId
			self.from = 0
			clear(self.destinationMillis)
			clear(self.approvalIdDestinations)
			clear(self.approvalIdMillis)
		}
		return self.from
	}()
	kinds := []RecordKind{RecordKindApproval, RecordKindApprovalDecision}
	for kind := range safetyDestinationReaders {
		kinds = append(kinds, kind)
	}
	entries, next := vault.Reader.EntriesOfKinds(vault.LogId, from, kinds...)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.logId == vault.LogId && self.from == from {
		self.applyWithLock(entries, now.Add(-window).UnixMilli())
		self.from = next
	}
	knownMillis, ok := self.destinationMillis[*destination]
	if !ok {
		return false, nil
	}
	return now.Sub(time.UnixMilli(knownMillis)) < window, nil
}

// Applies entries of the vault, in its read order, to the index, those before oldest passed over.
func (self *SafetyKnownDestinations) applyWithLock(entries []*RecordReadEntry, oldest int64) {
	for _, entry := range entries {
		if entry.Header == nil || entry.Body == nil || entry.BodyInvalid {
			continue
		}
		millis := entry.Header.Header.GetTimeMillis()
		switch entry.Kind() {
		case RecordKindApproval:
			request, err := ParseStoredApprovalRequest(entry.Body)
			if err != nil || millis < oldest {
				continue
			}
			action, err := ParseStoredCanonicalAction(request.Request.GetCanonicalAction())
			if err != nil {
				continue
			}
			destination, err := SafetyDestinationOf(action.Action)
			if err != nil || destination == nil {
				continue
			}
			approvalId := recordIdOf(request.Request.GetApprovalId())
			self.approvalIdDestinations[approvalId] = *destination
			if approvedMillis, ok := self.approvalIdMillis[approvalId]; ok {
				// its approval was read first
				delete(self.approvalIdMillis, approvalId)
				self.knowWithLock(*destination, approvedMillis)
			}
		case RecordKindApprovalDecision:
			decision, err := ParseStoredApprovalDecision(entry.Body)
			if err != nil || millis < oldest {
				continue
			}
			body := decision.Decision
			channel := protocol.ApprovalChannel(body.GetChannel())
			// not a computer's own unlock, which approves its one act and makes nothing known (approval_unlock.go)
			person := channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE ||
				channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_PRESENCE ||
				channel == protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS
			if !person || body.GetAuto() || protocol.ApprovalVerdict(body.GetDecision()) != protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
				continue
			}
			approvalId := recordIdOf(body.GetApprovalId())
			if destination, ok := self.approvalIdDestinations[approvalId]; ok {
				self.knowWithLock(destination, millis)
			} else {
				self.approvalIdMillis[approvalId] = max(self.approvalIdMillis[approvalId], millis)
			}
		default:
			read, ok := safetyDestinationReaders[entry.Kind()]
			// a tainted run's own action makes nothing known
			if !ok || entry.Flagged || entry.Header.Header.GetTainted() || millis < oldest {
				continue
			}
			for _, destination := range read(entry) {
				if destination != nil {
					self.knowWithLock(*destination, millis)
				}
			}
		}
	}
}

// Notes destination known at millis, keeping the newest.
func (self *SafetyKnownDestinations) knowWithLock(destination SafetyDestination, millis int64) {
	if known, ok := self.destinationMillis[destination]; !ok || known < millis {
		self.destinationMillis[destination] = millis
	}
}

// Whether one of words names destination: for 23 a host in them whose registrable domain is its key, for 24 and 25 its
// id written in them.
func safetyWordsName(words []string, destination *SafetyDestination) bool {
	for _, text := range words {
		if destination.Kind != SidecarActionFetchUnlistedUrl {
			if strings.Contains(text, destination.Key) {
				return true
			}
			continue
		}
		if slices.ContainsFunc(safetyHostsIn(text), func(host string) bool {
			named, err := SafetyFetchDestination(host)
			return err == nil && *named == *destination
		}) {
			return true
		}
	}
	return false
}

// The hosts text names, in punycode: each URL's host, and each bare name holding a dot.
func safetyHostsIn(text string) []string {
	fields := strings.FieldsFunc(text, func(character rune) bool {
		return unicode.IsSpace(character) || strings.ContainsRune("<>()[]{}\"'`,;|", character)
	})
	hosts := []string{}
	for _, field := range fields {
		candidate := field
		if strings.Contains(field, "://") {
			parsed, err := url.Parse(field)
			if err != nil || parsed.Hostname() == "" {
				continue
			}
			candidate = parsed.Hostname()
		} else {
			candidate, _, _ = strings.Cut(candidate, "/")
			candidate, _, _ = strings.Cut(candidate, "?")
			candidate, _, _ = strings.Cut(candidate, "#")
			candidate = strings.TrimRight(candidate, ".!?:")
			if !strings.Contains(candidate, ".") {
				continue
			}
		}
		ascii, err := idna.Lookup.ToASCII(candidate)
		if err != nil {
			continue
		}
		hosts = append(hosts, ascii)
	}
	return hosts
}
