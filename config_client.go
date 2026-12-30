// ConfigClient (TEAM-M2-10): one network's follower of the authorization log on a device, the one place a device reads,
// verifies and keeps §7.9's log. It reads GET /network/config/projection?after=<its pin> at each start, on each team
// hint (MembershipChanged, ApprovalRequested, AuthorityHeadChanged, whose version is a log position) and hourly, the
// pass that recovers a lost hint, and applies what it reads to its ConfigLog as a full reader: every base's config head
// checked through ConfigHeadReader, and a reader that starts at a base, first or after it fell behind api's retention
// point, starts there by the base's verdicts and anchor (DESIGN-DETAILS 5.2.4's StartAtBase), never below a pin it held,
// reading the anchor's head through ConfigHeadAnchorReader under the base's own rows where its reader is one (QD-814).
//
// A device joining its network (QD-817), with a key client (ConfigClientArgs.Joiner) and no base confirmed yet, follows
// in two passes, since it opens no config head until it holds a generation of the config repo and takes that key only on
// a state past its own admission:
//
//	full       each follow, the log from the genesis api serves, every base's head judged in full, as a new device's
//	           start reads it, over as many pages as reach the floor, the newest pin this device held, the rows-only
//	           pass's included; published only once it holds that pin and a base, so it re-reads every base the
//	           rows-only pass applied and agrees with it there. A head that fails withholds or forks as any full
//	           start's does, nothing published
//	rows-only  while the full pass stands nowhere and the keychain holds no generation of the config repo (or a
//	           rows-only log is held already), pages after its own pin applied as a gate applies them, no config head
//	           opened (config_rows_only.go's signature, prev_chain, rows_sha256 and versions): each newest state goes
//	           to Joiner.AuthUnconfirmed, for the key client to open the config's keys by its wrap and
//	           open the config repo's keys, and its pin becomes the floor. Nothing else hears of it: no entry callback,
//	           no AuthAdvanced, and State, VerifiedState, WaitFor and the log's proofs answer only the full pass's log
//
// The network's first device and a device restarting with its keys hold the config key from the start, so they never
// run the rows-only pass and keep the full check from base 1. Once the keychain takes a config generation the follower
// wakes at once (GkmConfigJoiner.RepoKeyHeld's channel) for the full pass.
//
// A device that stands meets the same where the config's key changed while it had no ReaderKey at gkm, a computer off
// for longer than its ReaderKey lives or one whose site was lost: the late delivery of the newer key is signed at a
// state past its own (§10.9), and the base that would take it there names a head under that key. So the pages after its
// pin are applied rows-only on a log of their own (followAhead), kept nowhere, whose newest state goes to
// Joiner.AuthUnconfirmed as above. The log it stands on stays as it is, and judges each of those heads in full once the
// keychain has the key.
//
// It neither signs nor posts (C-01): CORE-M2-02's acts do, and read back what landed through State and WaitFor. After
// each applied entry it calls GkmClient.AuthAdvanced and every AddEntryCallback once, in log order, with the entry's
// verdict, so CORE-M2-03's alarms and ACL's AclFollower need no second follower, and once more where the log starts again
// past api's retention point (tellLanded). A fork stops the log: the client
// raises head_alarm with both pins and reports it to HeadStopState, which stops sealing in shared groups while
// rotations, Removes and revocations go on (§6.4), and every wait on a position returns it (WaitFor), though it leaves
// the position where it was. A fork a start meets (a new device's walk from 1, a joining device's full pass, a restart
// at api's newest base) stops the client too, though the start publishes nothing (QD-1209): the client holds it beside
// its logs, so the follows stop at it and its head_alarm is raised once; a head or rows api withheld, a run refused
// and a page below the pin are no fork, and the next follow starts again. A base whose rows do not compile from its
// head is such a fork, so a rows mismatch installs nothing. A reader that cannot fetch an entry it has proof of, a
// hint naming a position api does not serve, treats itself as withheld, judging each follow by the hints noted before
// it read api, so the position its own base lands at during a follow is the next follow's to judge.
//
// A base turning on an authorization feature this release does not implement holds the client there (DESIGN-COMPUTE
// §16.6's hold; acl_compute_features.go): its log stops as at a fork, so Fork answers the hold and every path the fork
// stop stops stops, but it raises upgrade_required, once, and no head_alarm, and reports nothing to HeadStopState; what
// it holds stays readable, and an updated release resumes from authlog/ below the base. A restart whose kept log turned
// on a feature the release that kept it did not implement re-derives (config_client_store.go): Fork answers its wait,
// while the follows and the waits go on, until the network's next base confirms it.
//
// What it keeps across restarts is config_client_store.go's, in §5.9's authlog/.
//
// Every leg, the sidecar_http page Worker's included: no connect type. Safe for concurrent use; one goroutine follows.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// The client follows no log: closed, or never started at a genesis this device trusts.
	ErrConfigClientClosed = errors.New("config client closed")
	// The genesis api serves is not the one this device trusts (an invite's or a bundle's hash, CORE-M2-06's anchor).
	ErrConfigClientGenesis = errors.New("config client: another genesis")
	// api serves less than this device holds proof of: a hint's position, or a pin it held, is past what api serves.
	ErrConfigClientWithheld = errors.New("config client: withheld")
	// A follow ended with more of the log to read (Followed).
	ErrConfigClientBehind = errors.New("config client: more to read")
	// a joining device's follow that ended before the log did, with no error of its own
	errConfigClientUnread = errors.New("config client: the log was not read to its end")
	// The call ended while another follow still read the log: it read nothing itself.
	errConfigFollowBusy = errors.New("another read of the log goes on")
)

// What GET /network/config/projection?after= answers (§7.9's read row; plan-TEAM-genesis-custody #3).
type ConfigProjection struct {
	// The Signed Genesis, verbatim, when the read starts at 0.
	SignedGenesis []byte
	// The entries after the position asked, verbatim and in position order, from api's retention point when that
	// position is before it; at most a page.
	Entries [][]byte
	// The rows of each base among Entries, verbatim.
	Rows [][]byte
	// The newest entry served, or on a page with none the store's own newest one, below the position asked where its log
	// ends there (checkRollback). Nil before base 1, and from an older holder, which names none on a page with no entry.
	Tip *bridge.AuthPin
	// More entries follow the last one.
	More bool
	// The active storage selection that supplied this page, set by the native follower.
	sourceSelection uint64
	// A device's store served this page and not api, set by the native follower (checkWithheld).
	byHolder bool
	// Only the private follower read uses sealed scratch in place of Entries and Rows.
	// Public projection readers continue to return independent byte slices.
	index configProjectionIndex
	// Whether index held an entry when finish closed it.
	finishedEntries bool
}

// A fully framed, immutable local page. The follower holds the page through
// preflight, application and any fork evidence reads, then keeps only its metadata.
type configProjectionIndex interface {
	EntryCount() int
	Entry(int) (BlobSource, error)
	entryPosition(int) (uint64, error)
	OpenRows([sha256.Size]byte) (BlobSource, error)
	Close() error
}

// Close the page before releasing its last reference. A failed removal
// accompanies any read or application error.
func (self *ConfigProjection) finish(err error) error {
	if self != nil && self.index != nil {
		self.finishedEntries = self.index.EntryCount() != 0
		closeErr := self.index.Close()
		self.index = nil
		self.SignedGenesis = nil
		if closeErr != nil {
			return errors.Join(err, closeErr)
		}
	}
	return err
}

// The number of records, including ones that overlap the local tip.
func (self *ConfigProjection) entryCount() int {
	if self.index != nil {
		return self.index.EntryCount()
	}
	return len(self.Entries)
}

// Whether the page says that the log ends at pin, once its entries, if any, are applied: it names pin as its tip, or it
// holds no entry and names none, as api's page and a store's do where nothing is newer. A page that held entries and
// names no tip says nothing of where the log ends, and neither does one that says More. finish may have closed it.
func (self *ConfigProjection) endsAt(pin *bridge.AuthPin) bool {
	if self.More {
		return false
	}
	if self.Tip == nil {
		return self.entryCount() == 0 && !self.finishedEntries
	}
	return proto.Equal(self.Tip, pin)
}

// A single verbatim object in an allocation the applying log may keep.
func configProjectionBytes(source BlobSource) ([]byte, error) {
	size := source.Size()
	if size < 0 || int64(int(size)) != size {
		return nil, ErrBlobTooLarge
	}
	raw := make([]byte, size)
	if err := recordReadFull(source, raw, 0); err != nil {
		return nil, err
	}
	return raw, nil
}

// Slice readers retain ownership of their inputs. A sealed read owns its bytes.
func (self *ConfigProjection) entryBytes(i int) ([]byte, error) {
	if self.index == nil {
		return self.Entries[i], nil
	}
	source, err := self.index.Entry(i)
	if err != nil {
		return nil, err
	}
	return configProjectionBytes(source)
}

// A single entry for full verification or a retained start. Scratch errors
// propagate independently of malformed protobufs.
func (self *ConfigProjection) entryAt(i int) (*bridge.AuthEntry, []byte, error) {
	raw, err := self.entryBytes(i)
	if err != nil {
		return nil, nil, err
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(raw, entry); err != nil {
		return nil, nil, fmt.Errorf("%w: kept entry %d: %w", ErrConfigEntryMalformed, i, err)
	}
	return entry, raw, nil
}

// Where a ConfigClient reads the log: SidecarApi.GetConfigProjection, or a test's fake.
type ConfigProjectionReader interface {
	ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error)
}

// Reads the config head a base names (§7.9's BASE row): the config repo's file-mode main ref at configVersion, whose
// chain value C_v is configHeadSha256, verified on that ref's chain from C_0 through config writers' pushes (§11.8).
// ErrConfigHeadUnavailable when it cannot be read now, which withholds the base; any other error is a head that is not
// the one named, which forks the base.
type ConfigHeadReader interface {
	ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error)
}

// What a reader starting at a base b judges b's config head by, its anchor (DESIGN-DETAILS 5.2.4's StartAtBase;
// QD-814, QD-1192): the genesis it trusts and the identity keys b admits. Such a reader holds no state before b, so
// none at the authorization pins of that head's pushes. *ConfigState is one: StartAtBase passes S(b-1) as it rebuilds
// it, b's rows with b's tail re-applied, so a sidecar the tail admits is admitted too, b's own signer among them where
// b keeps the fold below its admission.
type ConfigHeadAnchor interface {
	// The Genesis A_0 hashes, whose config_repo_id names the repo the head is read from.
	Genesis() *bridge.Genesis
	// The identity key the rows admit for a sidecar, a revoked one's included; nil for none.
	IdentityKey(sidecarId Id) []byte
}

// A ConfigHeadReader that also reads an anchor's head (QD-814): the head the base a reader starts at names, judged by
// descent, as api judges a head: the chain from C_0 to C_v, each push's signature under the identity key anchor
// admits for its signer, and no config-writer role at a push's own pin. A push whose signer anchor does not admit
// withholds (ErrConfigHeadUnavailable), as does a repo other than the config repo anchor's genesis names. Every push
// after the anchor is ReadConfigHead's, judged in full at its own pin. A head reader that judges no push's signer,
// one reading heads by hash, need not be one.
type ConfigHeadAnchorReader interface {
	ConfigHeadReader
	ReadConfigHeadAtAnchor(ctx context.Context, configVersion uint64, configHeadSha256 []byte, anchor ConfigHeadAnchor) (*ConfigHead, error)
}

// The config head check names, read through heads: an anchor's, a check with no Previous, through
// ReadConfigHeadAtAnchor under check.Anchor where heads reads anchors; every other through ReadConfigHead, which
// judges each push at its own pin and so withholds an anchor's head whose pushes predate this reader's state.
func readConfigHeadForCheck(ctx context.Context, heads ConfigHeadReader, check *ConfigHeadCheck) (*ConfigHead, error) {
	configVersion, configHeadSha256 := check.Header.GetConfigVersion(), check.Header.GetConfigHeadSha256()
	if anchorHeads, ok := heads.(ConfigHeadAnchorReader); ok && check.Previous == nil && check.Anchor != nil {
		return anchorHeads.ReadConfigHeadAtAnchor(ctx, configVersion, configHeadSha256, check.Anchor)
	}
	return heads.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// Tunables of a ConfigClient.
type ConfigClientSettings struct {
	// How often the client follows with no hint: hourly (§7.9's follow row), the pass that recovers a lost team hint.
	FollowInterval time.Duration
	// How long one follow may run before it gives up until the next hint or interval: 60 s, past a page of 1,024
	// entries and a base's 4 MiB of rows on a slow link.
	FollowTimeout time.Duration
	// The wait after a failed follow, doubling on each failure up to FollowInterval, and starting over once a config key
	// comes that the follows waited for: 10 s.
	RetryInterval time.Duration
	// Where that doubling stops while this device's own disk is full: 1 min, since the person who makes room waits for
	// what comes back.
	DiskRetryMaxInterval time.Duration
	// How many heads off this device's pin raise head_alarm (fork) while the pin stands where it is, each once: 16, as
	// EvsSettings.HeadForkAlarmCount. Non-positive bounds nothing.
	HeadForkAlarmCount int
	// How long after a holder first names a tip below this device's pin it is asked again, and still names one, before
	// the rollback head_alarm (§6.4), and the same for a device's store that ends below a hint and its withheld one: 1
	// minute, past a holder that restarts, moves or lags for a moment and is then current.
	RollbackConfirmInterval time.Duration
	// The longest a write waits after a start for the log to be read to its end, before it fails and is tried again: 20 s,
	// past the few seconds another device takes to deliver a config key made while this one was off.
	StartReadTimeout time.Duration
	// The most pages one follow reads before the next pass takes over: 64, some 65,000 entries, past the 4,096 a base
	// may leave unfolded.
	MaxPagesPerFollow int
	// §7.9's retain row: the newest entries' verbatim bytes every sidecar keeps for HeadCheckProof, a base as its
	// header, by bytes, never by count (an entry is about 3.6 KB with double signatures): 1 MiB, the same as
	// ProtocolSettings.HeadCheckMaxProofByteCount, which also bounds what AuthProof serves (owner decision 821).
	RetainedEntryByteCount int
	// Whether this device keeps every entry's verbatim bytes from the retention point, about two fold spans, and the
	// rows of its current and previous bases: member devices on §18.4's desktop and CLI hosts, and every device of a
	// store it joined (SidecarConfigFollower.clientSettings). False keeps the 1 MiB and its pin, with the newest bases'
	// rows that fit in as many bytes, and a restart reads the rest from api, held to that pin, or stands on what it kept
	// while its store is away.
	RetainFullTail bool
	// The fewest entries a start's replay of a head's records applies between two times it keeps how far it is, for a
	// start that is stopped to go on (config_records_saved.go): 1,024, about a second's.
	ReplaySaveEntryCount uint64
	// The most vetoes of one signer a device holds that peers' HeadChecks brought (§7.9's precedence row), one for each
	// open recovery proposal, its own never refused: 64.
	MaxHeldVetoCount int
	// The most of the file of held vetoes this device reads or takes for whole, each veto's Signed and what its activation
	// changes in JSON: 4 MiB, with room for the most a device holds. A longer one is refused.
	VetoDocumentMaxByteCount int
	// The log's own tunables; nil for DefaultConfigLogSettings.
	LogSettings *ConfigLogSettings
	// Where refusals, forks and failed reads are logged, ids only (I-13). Nil is the leg's default.
	Log Logger
}

// §7.9's values: hourly, a 60 s follow, 10 s retries, a full disk asked again each minute, a rollback asked again a minute on, 64 pages, 1 MiB kept, and the phone's retention.
func DefaultConfigClientSettings() *ConfigClientSettings {
	return &ConfigClientSettings{
		FollowInterval:           time.Hour,
		FollowTimeout:            60 * time.Second,
		RetryInterval:            10 * time.Second,
		DiskRetryMaxInterval:     1 * time.Minute,
		HeadForkAlarmCount:       16,
		RollbackConfirmInterval:  1 * time.Minute,
		StartReadTimeout:         20 * time.Second,
		MaxPagesPerFollow:        64,
		MaxHeldVetoCount:         64,
		VetoDocumentMaxByteCount: 4 * 1024 * 1024,
		RetainedEntryByteCount:   1024 * 1024,
		ReplaySaveEntryCount:     1024,
	}
}

// What a ConfigClient runs on.
type ConfigClientArgs struct {
	// The local support ring. Nil records no events.
	SupportLog SupportLogWriter
	NetworkId  Id
	// A_0 = SHA-256(Signed Genesis) this device trusts, from an invite's or a bundle's hash (plan-TEAM-genesis-custody
	// #4); the genesis api serves must hash to it.
	GenesisChain [sha256.Size]byte
	// GET /network/config/projection.
	Projection ConfigProjectionReader
	// Reads each base's config head. Nil holds every base withheld, so no state past base 0 installs without one.
	Heads ConfigHeadReader
	// §5.9's authlog/, where the log persists. Nil keeps nothing across restarts.
	Store SidecarStore
	// Its AuthAdvanced runs after each applied entry (KEYS). Nil for none.
	Gkm GkmClient
	// The key client a joining device takes its config key through (QD-817; the file header's two passes): asked
	// whether the keychain holds a generation of the config repo the genesis names, and handed each state of the
	// rows-only pass while it does not. Nil runs the full pass alone, as a device whose keys are held does.
	Joiner GkmConfigJoiner
	// The key of a generation of the config repo as this device's keychain holds it, nil for one it lacks, never waiting
	// on a key client: what judges the approval of each sealed bridge rule where its entry lands (DESIGN-DETAILS
	// 12.2.3), and again once a key it lacked arrives. Nil judges none, and a rule a person approved then stays pending.
	HeldRepoKey func(repoId Id, generation uint64) *EvsRepoKey
	// Raises head_alarm. Nil drops it.
	Emit SidecarEventFunction
	// HeadStopState.ReportFork, which stops sealing in shared groups (§6.4). Nil for none.
	ReportFork func(fork HeadFork)
	// Takes a recovery the person has to hear of that no entry tells of: one this device refuses, holding a veto, and one
	// it applied before a peer brought a valid veto (§7.9's precedence row). On the follower's goroutine or a
	// HeadCheck's, under the client's lock, so it must not follow or hold anything through the client. Nil drops it.
	RecoveryAlarm func(alarm *ConfigRecoveryAlarm)
	// Called once this device's log stands past the reversal of an activation it refused, with every proposal reversed by
	// then: its fork there is over. Under the client's lock, as RecoveryAlarm. Nil for none.
	RefusalEnded func(proposalIds [][]byte)
	// Where this device's own vetoes are kept beside Store's. Nil for nowhere else.
	OwnVetoes ConfigVetoRecord
	Clock     Clock
	Settings  *ConfigClientSettings
	// A foreground-only member parks its recurring follows between items.
	beforeWork sidecarWorkWait
	// This device's own sidecar, whose signed removal the refusal of a read may carry (config_removed.go). Zero takes
	// none from a read.
	sidecarId Id
	// Keeps the verified store join floor before authlog/ can discard the older proof. The preceding
	// state, if present, is the same log's state before a contiguous, verified apply.
	keepJoinFloor func(before, state *ConfigState, sourceSelection uint64) error
	// Hears each time a joining device read the log to its end (UnconfirmedState).
	joinRead func()
	// A standing follower can bind an ordinary store to the state it
	// published from that selection. Joined stores bind through their floor.
	noteStoreState func(client *ConfigClient, state *ConfigState, sourceSelection uint64)
	// Hears that a device's store served its log to the end, at version, and that no hint names a later entry (§6.8's
	// Local stores). A position held above version is another store's log's, which this may lower: it answers true where it
	// did, and the client follows once more for the hints passed over until then. Under followLock, so it must not follow.
	// Nil for none.
	holderCovered func(version uint64) bool
	// The authlog/ folders beside Store that hold a copy of this log or vetoes still, as a device that stopped while its
	// log moved leaves them: what they hold is held here, and goes from there once Store holds it (dropLeftStores).
	leftStores []SidecarStore
}

// What a client notes of the access rules that its starts took as they found them (config_rules_taken.go).
type configRulesNotes interface {
	// One start, before it takes any rules: log is the one it replaces, nil for none.
	beforeStart(log *ConfigLog) configRulesStart
	// The notes as authlog/ keeps them, nil for none. The caller holds stateLock.
	documentWithLock() []byte
	// Takes the notes that authlog/ kept.
	restore(document []byte) error
}

// One start's rules, in the order the client calls. The caller holds followLock throughout.
type configRulesStart interface {
	// Notes that started took other rules, before the caller publishes it, which keeps the note.
	note(started *ConfigLog)
	// Compares the rules once started is in force, where this device holds the ones before.
	compareHeld(state *ConfigState)
	// Compares them where the ones before must be read again, which may take long.
	compareRead(state *ConfigState)
}

// Makes a client's notes. Nil on the ios_extension legs, which make no client.
var newConfigRulesNotes func(client *ConfigClient) configRulesNotes

// One network's follower of the log.
type ConfigClient struct {
	args        *ConfigClientArgs
	settings    *ConfigClientSettings
	logSettings *ConfigLogSettings
	clock       Clock
	log         Logger

	ctx    context.Context
	cancel context.CancelFunc

	callbacks *CallbackList[SidecarAuthorityEntryFunction]
	// called once bridge rules whose key came late are judged (AddBridgeJudgedCallback)
	bridgeJudgedCallbacks *CallbackList[func()]
	// a hint or a CatchUp asks for a follow now
	wake chan struct{}
	// serializes follows: the log has one applying goroutine at a time. A follow holds it for as long as the holder of
	// the log takes to answer, up to FollowTimeout, so a call with a limit of its own waits within that limit
	followLock sync.Mutex
	// a write to authlog/ failed, so the store is behind the log until the next follow writes it; under followLock
	saveDue bool

	configLog atomic.Pointer[ConfigLog]
	// a follow since this client opened read the log to its end (Followed)
	followed atomic.Bool
	// the newest state publish kept, behind configLog's while a run of entries applies (KeptState)
	keptState atomic.Pointer[ConfigState]
	// Only the newest decrypted head this client actually verified, for offline policy tests.
	localHead atomic.Pointer[configClientLocalHead]
	// the log a full start builds while its pages apply, nil outside one: what VerifiedState answers before configLog
	// holds it
	starting atomic.Pointer[ConfigLog]
	// a joining device's rows-only log (the file header's rows-only pass), nil outside one and once a base is confirmed
	unconfirmed atomic.Pointer[ConfigLog]
	// the state of that log at the tip its last whole read ended at, nil while no read reached one (UnconfirmedState)
	unconfirmedTip atomic.Pointer[ConfigState]
	// under followLock: the follow running now read that log to its end
	unconfirmedRead bool
	// how far a start's replay of the head's records has come, nil outside one (StartProgress)
	startProgress atomic.Pointer[ConfigStartProgress]
	// whether the run's last follow failed
	followFailed atomic.Bool
	// the rows-only log of a device that stands and lacks a later base's config key (followAhead), nil outside that; under
	// followLock
	ahead *ConfigLog
	// the fork a start met, nil until one does (QD-1209): held beside the logs, since a start publishes nothing, the
	// first only, and set by the follower alone (holdStartFork)
	startFork atomic.Pointer[ConfigForkError]
	// the base this client refused and stopped at, kept across restarts; written by the follower
	refusedBase atomic.Pointer[configRefusedBase]
	// the Genesis this client trusts, once a start or the store read it: whose config repo a joining device's key client
	// is asked about
	genesis atomic.Pointer[bridge.Genesis]
	// the sidecar whose removal a refusal carried and this client verified, past what its log holds (config_removed.go)
	removed atomic.Pointer[Id]
	// the newest position the confirmed log applied, which WaitFor watches
	position *MonitorValue[uint64]
	// the fork that stopped this client (Fork) as the newest follow left it, nil while it follows: its change wakes
	// WaitFor as the position's does, since a fork leaves the position where it was. Set on the way out of every follow
	// (noteStopped), the one applier of either log and the one start
	stopped *MonitorValue[*ConfigForkError]
	// when this client started, and whether a follow has read the log to its end since (config_client_start_read.go)
	startedAt time.Time
	startRead *MonitorValue[bool]
	// how many follows have ended, each with what FollowError answers, which a write that waits for startRead looks at
	followsEnded *MonitorValue[uint64]

	stateLock sync.Mutex
	// the newest pin this device held, persisted: no restart lands below it
	floor *bridge.AuthPin
	// the authlog/ the next follow keeps the log in from then on, nil for none (keepIn)
	nextStore SidecarStore
	// each authlog/ the log was kept in before, whose copy and vetoes go once the one in use holds them, under followLock
	leftStores []SidecarStore
	// what stopped the last follow, nil once one ends well
	followErr error
	// when the first of the follows that failed in a row did, zero once one ends well
	followFailingSince time.Time
	// the newest position a team hint named
	hinted uint64
	// hinted as it stood when the follow under way last read api (readProjection), set by the follower: what
	// checkWithheld judges that read's answer by. A hint noted after it names what api may have sequenced once it
	// answered, which the next follow, the one noteHint asked for, judges
	readHinted uint64
	// set once api serves less than this device holds proof of
	withheldSince time.Time
	// the refused runs alarmed at each pin, each once (raisesRunFork); its own lock
	forks *evsForkAlarms
	// when the holder first named a tip below floor, zero while its log reaches it (checkRollback)
	rollbackSince time.Time
	// since when a device's store has ended below a hinted position, zero for none (checkWithheld)
	behindSince time.Time
	// the last look at such a log came before its RollbackConfirmInterval was over, until confirmWait takes it
	confirmEarly bool
	// the lowest tip the rollback head_alarm was raised for since then, nil before it is
	rollbackTip *bridge.AuthPin
	// the heads this device verified, by config_head_sha256, with the settings each held: a restart from authlog/
	// trusts what it verified before rather than reading the head again
	verifiedHeads map[[sha256.Size]byte]*configVerifiedHead
	// the records this device's writer left out of the heads it pushed (config_records_in_force.go), oldest first
	leftOut []*ConfigLeftOutRecord
	// what this client's starts took from a base's rows (config_records_evidence.go), oldest first
	decided []*ConfigBaseDecided
	// what it notes of the rules its starts took as they found them (config_rules_taken.go), nil on the ios_extension legs
	rulesNotes configRulesNotes
	// where a reader that started at a base began, which entry callbacks fire after
	startBase uint64
	// while joining, a channel closed once the keychain next takes a generation of the config repo (watchConfigKey),
	// taken by the follower's next wait
	configKeyWait <-chan struct{}
	// a joining device's keychain held no generation of the config repo when last asked, and has taken its first since the
	// follower last looked, by whatever wake it came to be asked again
	configKeyLacked bool
	configKeyCame   bool
	// the vetoes this device holds off the log (config_client_veto.go)
	vetoes configVetoKeeper
	// what the follows read past an activation the log refused, under followLock, and its newest state; nil for none
	refused     *configRefusedRecovery
	refusedView atomic.Pointer[configRefusedView]
	// the refusal the log's reversal ended, until this device's log stands past that, under followLock; nil for none
	passed *configVetoPassing
	// this device's config writer for the network, nil for none
	writer atomic.Pointer[ConfigWriter]
	// The writer of a host whose follower only reads: it saves what a person confirmed, and folds the log as any config
	// writer does. It shares the client's lifetime, and Writer doesn't answer it.
	confirmedAclWriter *ConfigWriter
	// the hold upgrade_required was raised for, so each hold raises it once
	upgradeRaised *ConfigForkError
	// The confirmed log and state the newest follow's terminal page covered, empty while none does: what a read that
	// must have seen the whole log publishes at (MemberDeviceScope). Under stateLock. Minted only by followConfirmed
	// (cover), never by a rows-only pass, a joining device's start or a restore; ended by a read that fails, a page
	// that says More or names a tip past it, an apply that fails, a follow the page budget ends, withholding and a
	// fork. Kept in memory only: a restart has none until its first complete follow.
	coverage configClientCoverage
	// The newest position any page read named, verified or not: its tip, and past a page that says More, the position
	// after its last entry. Under stateLock. Only ever withholds the coverage, never a floor or a restart's pin.
	advertised uint64
}

// The confirmed log and its exact state at a follow's terminal page.
type configClientCoverage struct {
	log   *ConfigLog
	state *ConfigState
}

// This device's config writer for the network, nil while none runs: what an act saving a config head goes through.
func (self *ConfigClient) Writer() *ConfigWriter {
	return self.writer.Load()
}

// This device's config writer for a save a person's confirmed command makes, or that command's own flow: the general
// writer where one runs, else the one a host keeps for those saves (ConfirmedAclConfigRefProvider), ur daemon's and the
// apps', which signs each push exact-head and saves nothing else but its fold; nil for none. `ur acl push`, `ur bridge block` and a
// revocation's re-signed bridge block save through it (QD-1205).
func (self *ConfigClient) ConfirmedWriter() *ConfigWriter {
	if writer := self.Writer(); writer != nil {
		return writer
	}
	return self.confirmedAclWriter
}

// A config head this device verified at a base.
type configVerifiedHead struct {
	configVersion uint64
	// the base it was checked at (ConfigHeadCheck.baseChain): it stands for a start at that base alone, whose rows were
	// held to the head's records
	baseChain       [sha256.Size]byte
	settings        *protocol.ServiceSettings
	recoveryBodies  map[Id]*configRecoveryBody
	recoveryKnown   bool
	versioningRules *protocol.VersioningRules
	// SHA-256 of the head's Signed ServiceSettings and VersioningRules, nil for none, which a state the head anchors
	// holds beside the records, so its next base keeps a record that head carries (QD-1207)
	settingsRecordSha256        []byte
	versioningRulesRecordSha256 []byte
	// SHA-256 of the BridgeBlock record this device held from that base on, nil for none, which a state the head
	// anchors holds, so a restart keeps a block it held whose signer no longer stands (QD-1205)
	bridgeBlockRecordSha256 []byte
	// SHA-256 over the head's policy files and over the bridge's that an admin alone changes, which the next base's head
	// is compared with (config_base_changes.go)
	policySha256      []byte
	bridgeAdminSha256 []byte
}

// Holds the decrypted head with the version and digest the client verified for offline policy tests.
type configClientLocalHead struct {
	version uint64
	chain   [sha256.Size]byte
	head    *ConfigHead
}

// A client following args.NetworkId's log, started: it restores what authlog/ kept and follows at once, then on each
// hint and every FollowInterval, until ctx ends or Close.
func NewConfigClient(ctx context.Context, args *ConfigClientArgs) (*ConfigClient, error) {
	if args == nil || args.Projection == nil {
		return nil, errors.New("config client: no projection reader")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultConfigClientSettings()
	}
	logSettings := settings.LogSettings
	if logSettings == nil {
		logSettings = DefaultConfigLogSettings()
	}
	clock := args.Clock
	if clock == nil {
		clock = RealClock{}
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &ConfigClient{
		args:                  args,
		settings:              settings,
		logSettings:           logSettings,
		clock:                 clock,
		log:                   loggerOrDefault(settings.Log),
		ctx:                   cancelCtx,
		cancel:                cancel,
		forks:                 newEvsForkAlarms(),
		callbacks:             NewCallbackList[SidecarAuthorityEntryFunction](),
		bridgeJudgedCallbacks: NewCallbackList[func()](),
		wake:                  make(chan struct{}, 1),
		position:              NewMonitorValue[uint64](0),
		stopped:               NewMonitorValue[*ConfigForkError](nil),
		startedAt:             clock.Now(),
		startRead:             NewMonitorValue(false),
		followsEnded:          NewMonitorValue[uint64](0),
		verifiedHeads:         map[[sha256.Size]byte]*configVerifiedHead{},
		leftStores:            slices.Clone(args.leftStores),
	}
	// the keys rows name by hash (§6.9's keys row; D-TEAM-44), in memory; at a miss the head this client verified last,
	// then the projection reader's own look-up, api's or the holder's of a Community network's log. authlog/ keeps the
	// signers' of the entries it keeps, so a restart judges those with no look-up; it finds the others the same way
	if logSettings.SigningKeys == nil {
		copied := *logSettings
		var api SigningKeyFetcher
		if fetcher, ok := args.Projection.(SigningKeyFetcher); ok {
			api = fetcher
		}
		copied.SigningKeys = newConfigSigningKeyStoreOn(nil, func() SigningKeyConfigReader {
			if local := self.localHead.Load(); local != nil && local.head != nil {
				return local.head
			}
			return nil
		}, api)
		self.logSettings = &copied
	}
	if args.HeldRepoKey != nil && self.logSettings.BridgeBodyJudge == nil {
		copied := *self.logSettings
		judge := &BridgeBodyJudge{RepoKeyAt: self.heldConfigKey}
		if args.Heads != nil && copied.AclSpendCheck != nil {
			// it checks each head's bridge ledger, and a writer on it folds one (DESIGN-DETAILS 12.2.3). A log with no
			// spend check refuses every approval, so its own fold would differ from an honest writer's: it takes the
			// heads' rows unchecked, as a forwarding role does
			judge.ReadHead = self.judgedHead
		}
		copied.BridgeBodyJudge = judge
		self.logSettings = &copied
	}
	if newConfigRulesNotes != nil {
		self.rulesNotes = newConfigRulesNotes(self)
	}
	if err := self.restoreVetoes(); err != nil {
		// nothing to refuse an activation by but what is held from here on, which the next write keeps
		self.log.Errorf("[config]%s the vetoes this device held are not read: %v", args.NetworkId, err)
	}
	if err := self.restoreFromStore(); err != nil {
		// Scratch storage may be full while the sealed log still has a valid
		// pin. Retry construction rather than follow without that floor.
		if errors.Is(err, errConfigClientScratch) {
			cancel()
			return nil, err
		}
		// what authlog/ held does not restore: the first follow reads from api, held to the pin it kept
		self.log.Warningf("[config]%s the kept log does not restore: %v", args.NetworkId, err)
	}
	go self.run()
	return self, nil
}

// Stops following. Safe to call again.
func (self *ConfigClient) Close() {
	self.cancel()
}

// The network.
func (self *ConfigClient) NetworkId() Id {
	return self.args.NetworkId
}

// The log as this device verified it, nil before it trusts a genesis api served. A joining device's rows-only pass is
// never this log.
func (self *ConfigClient) Log() *ConfigLog {
	return self.configLog.Load()
}

// The newest verified S(n), nil before the first read and, on a joining device, before the full pass confirms a base.
// Safe for concurrent use, with no lock.
func (self *ConfigClient) State() *ConfigState {
	log := self.configLog.Load()
	if log == nil {
		return nil
	}
	return log.State()
}

// The newest state whose entries this client kept, before any entry callback hears of them (publish): State while no run
// of entries applies, and below it while a later entry of one waits, as a base's head does for up to FollowTimeout where
// the store hangs. A write that failed counts as kept, as it does for the callbacks. Never a state between an activation
// this device refused and its reversal, on which nothing acts (§7.9's precedence row). A bridge rule judged after its
// entry, its key having come late, is in it at the same pin (AddBridgeJudgedCallback). Nil before the first. What keeps
// a pin of its own, as a device role does, goes by it: a restart comes back with no newer one. Safe for concurrent use,
// with no lock.
func (self *ConfigClient) KeptState() *ConfigState {
	return self.keptState.Load()
}

// The config head state's newest base names, as this device holds it; nil while it holds none. Reads no store and asks
// nothing of api.
func (self *ConfigClient) heldHead(state *ConfigState) *ConfigHead {
	base := state.Base()
	if base == nil {
		return nil
	}
	return self.heldHeadAt(base.GetConfigVersion(), base.GetConfigHeadSha256())
}

// heldHead of the head at configVersion whose chain value is configHeadSha256.
func (self *ConfigClient) heldHeadAt(configVersion uint64, configHeadSha256 []byte) *ConfigHead {
	if held := self.localHead.Load(); held != nil && configVersion == held.version && bytes.Equal(configHeadSha256, held.chain[:]) {
		return held.head
	}
	if self.args == nil {
		return nil
	}
	if local, ok := self.args.Heads.(interface {
		CachedConfigHead(uint64, []byte) *ConfigHead
	}); ok {
		return local.CachedConfigHead(configVersion, configHeadSha256)
	}
	return nil
}

// The previous base's head as the check of the next one's bridge ledger reads it (BridgeBodyJudge.ReadHead): the one
// this device holds, else read as any base's is, within one follow's time. It runs inside a follow, past the read of
// the head it checks, and a head it cannot read withholds that base until a later follow reads both.
func (self *ConfigClient) judgedHead(configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if held := self.heldHeadAt(configVersion, configHeadSha256); held != nil {
		return held, nil
	}
	ctx, cancel := context.WithTimeout(withoutGkmPinWait(self.ctx), self.settings.FollowTimeout)
	defer cancel()
	return self.args.Heads.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// The newest state this client verified, the log a full start is still building included: while its pages apply,
// S(n-1) of the entry applying, which State answers only once the start is published. What evs's verifier judges the
// config repo's pushes at while a base's head is read (QD-804): a base lands on S(n-1), and the first page holds base 1.
// Nil before the first state; a joining device's rows-only pass, which no head confirmed, never answers here (QD-817).
// Safe for concurrent use, with no lock.
func (self *ConfigClient) VerifiedState() *ConfigState {
	if starting := self.starting.Load(); starting != nil {
		return starting.State()
	}
	return self.State()
}

// The newest verified (n, A_n), nil before the first read.
func (self *ConfigClient) Pin() *bridge.AuthPin {
	state := self.State()
	if state == nil {
		return nil
	}
	return state.Pin()
}

// The pin a joining device's rows-only pass reached, which no config head confirmed yet (QD-817): nil outside that
// pass, and once the full pass confirms a base.
func (self *ConfigClient) UnconfirmedPin() *bridge.AuthPin {
	log := self.unconfirmed.Load()
	if log == nil {
		return nil
	}
	return log.Pin()
}

// The state a joining device's rows-only pass reached at the end of the log: every entry's signature and rule judged up to
// the tip api named, no config head read, and nothing this device holds proof of withheld. What a device that isn't in yet
// may show its person, and never what it acts on. Nil until a read ended there, and once the full pass confirms a base.
func (self *ConfigClient) UnconfirmedState() *ConfigState {
	return self.unconfirmedTip.Load()
}

// UnconfirmedState by a follow of this call's own that read the log to its end: an error where it could not, whatever an
// earlier read said.
func (self *ConfigClient) ReadUnconfirmedState(ctx context.Context) (*ConfigState, error) {
	followCtx, cancel := context.WithTimeout(ctx, self.settings.FollowTimeout)
	defer cancel()
	self.followLock.Lock()
	defer self.followLock.Unlock()
	err := self.followWithLock(followCtx)
	if state := self.UnconfirmedState(); state != nil && self.unconfirmedRead {
		return state, nil
	}
	if err == nil {
		err = errConfigClientUnread
	}
	return nil, err
}

// Notes the end of a rows-only follow, whose last page was last.
func (self *ConfigClient) noteUnconfirmedTip(last *ConfigProjection) {
	log := self.unconfirmed.Load()
	var state *ConfigState
	if log != nil && self.WithheldSince().IsZero() && self.Fork() == nil {
		if reached := log.State(); last.endsAt(reached.Pin()) {
			state = reached
		}
	}
	self.unconfirmedTip.Store(state)
	self.unconfirmedRead = state != nil
	if self.args.joinRead != nil {
		self.args.joinRead()
	}
}

// The fork that stopped the log, nil while it follows: a joining device's rows-only log forks it as the confirmed log
// does, since what a rows-only verifier refuses as a fork every full reader refuses too, and so does a fork a start met,
// which no log holds (QD-1209). A hold answers here as a fork does, and so does a re-derivation's wait while it lasts
// (§16.6), a hold an earlier run kept until this one read past it, and the refusal of a base an earlier run kept, until
// this one meets that base again: every path that acts on the log stops for all of them. Safe for concurrent use: each
// log's fork is read under that log's lock.
func (self *ConfigClient) Fork() *ConfigForkError {
	for _, log := range []*ConfigLog{self.configLog.Load(), self.unconfirmed.Load()} {
		if log == nil {
			continue
		}
		if fork := log.Fork(); fork != nil {
			return fork
		}
	}
	if fork := self.startFork.Load(); fork != nil {
		return fork
	}
	if refused := self.refusedBase.Load(); refused != nil {
		return refused.fork()
	}
	return nil
}

// The stop the follows apply nothing past: a log's fork or hold, or the one a start met; never a re-derivation's wait
// or a refusal an earlier run kept, through which the log follows on to the base that ends it. Safe for concurrent use.
func (self *ConfigClient) stop() *ConfigForkError {
	for _, log := range []*ConfigLog{self.configLog.Load(), self.unconfirmed.Load()} {
		if log == nil {
			continue
		}
		if fork := log.stopped(); fork != nil {
			return fork
		}
	}
	return self.startFork.Load()
}

// When api began serving less than this device holds proof of, zero while it serves all of it.
func (self *ConfigClient) WithheldSince() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.withheldSince
}

// Waits until the log has applied position n, or ctx ends, or the client closes, or a fork stops the client (Fork),
// which it returns: the follow that records a fork, or whose start meets one, wakes every wait as it ends. A follow runs
// at once if n is past the newest hint, since whoever waits knows of an entry api holds (CORE-M2-02's act after its
// post). A joining device's rows-only pass moves nothing here: it answers once the full pass confirms n.
func (self *ConfigClient) WaitFor(ctx context.Context, n uint64) (*ConfigState, error) {
	self.noteHint(n)
	return self.waitApplied(ctx, n)
}

// Waits until the log has applied a position past n, for whoever follows the log's changes: unlike WaitFor it asks no
// follow and hints at no entry api holds, since none may exist yet. Ends otherwise as WaitFor does.
func (self *ConfigClient) WaitPast(ctx context.Context, n uint64) (*ConfigState, error) {
	return self.waitApplied(ctx, n+1)
}

// Waits until the log applied the newest position this device was told api holds. The answer is false where the log
// applied it already, where api withholds it, and where ctx ends or a fork stops the client first.
func (self *ConfigClient) waitHinted(ctx context.Context) bool {
	hinted, withheld := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.hinted, !self.withheldSince.IsZero()
	}()
	if state := self.State(); withheld || state == nil || hinted <= state.n {
		return false
	}
	_, err := self.waitApplied(ctx, hinted)
	return err == nil
}

// Waits as WaitFor does for a position n this device holds no proof api serves: the authorization pin of a statement
// evs served, which its reader judges at that pin once the log reaches it (QD-1202). It asks a follow now where n is
// past what either log applied, as a hint would, but records no hint, so a pin nobody proved, such as one a forged
// statement names, never counts api as withholding it (checkWithheld).
func (self *ConfigClient) WaitForPin(ctx context.Context, n uint64) (*ConfigState, error) {
	if self.appliedPosition() < n {
		self.requestFollow()
	}
	return self.waitApplied(ctx, n)
}

// WaitForPin for a reader that has something to give without it. Where the follows have failed for longer than one may
// take, as while no device is online that can bring this one a newer config key, what they lack isn't on its way, so the
// next follow that fails too ends the wait, with its error: only the first reads after such a start wait for long.
func (self *ConfigClient) waitForReadersPin(ctx context.Context, n uint64) (*ConfigState, error) {
	if self.appliedPosition() < n {
		self.requestFollow()
	}
	return self.waitAppliedUnless(ctx, n, func() error {
		since, err := self.followFailing()
		if err != nil && self.settings.FollowTimeout < clockOrReal(self.clock).Now().Sub(since) {
			return err
		}
		return nil
	})
}

// Waits until the log has applied position n, or ctx ends, or the client closes, or a fork stops the client. A fork
// leaves the position where it was, so the wait watches the fork the follows note beside it, and wakes on whichever
// moves. It reads the fork the client holds (stop), never older than the one noted, since a follow under way, whose
// callbacks may wait here too, can have recorded one its end has not noted yet. A re-derivation's wait stops no wait,
// since the log applies on through it.
func (self *ConfigClient) waitApplied(ctx context.Context, n uint64) (*ConfigState, error) {
	return self.waitAppliedUnless(ctx, n, nil)
}

// waitApplied, which lost ends too, asked after each follow that ends from now on short of n, with its error; nil asks
// nothing.
func (self *ConfigClient) waitAppliedUnless(ctx context.Context, n uint64, lost func() error) (*ConfigState, error) {
	var followed <-chan struct{}
	seen := uint64(0)
	if lost != nil && self.followsEnded != nil {
		seen, followed = self.followsEnded.Get()
	}
	for {
		if followed != nil {
			var ended uint64
			if ended, followed = self.followsEnded.Get(); seen < ended {
				seen = ended
				if err := lost(); err != nil && self.position.Value() < n {
					return nil, err
				}
			}
		}
		position, changed := self.position.Get()
		if n <= position {
			return self.State(), nil
		}
		_, forked := self.stopped.Get()
		if fork := self.stop(); fork != nil {
			return nil, fork
		}
		select {
		case <-changed:
		case <-forked:
		case <-followed:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.ctx.Done():
			return nil, ErrConfigClientClosed
		}
	}
}

// SidecarAuthorityCatchUp: one follow now, answering once it ran, and as ctx ends where another follow has the log. One
// that ended because its call did says nothing of the log.
func (self *ConfigClient) CatchUp(ctx context.Context) error {
	followCtx, cancel := context.WithTimeout(ctx, self.settings.FollowTimeout)
	defer cancel()
	err := self.follow(followCtx)
	stood := self.FollowError() == nil
	if err == nil || ctx.Err() == nil {
		self.noteFollowed(err)
	}
	self.followAfterCall(err, stood)
	return err
}

// Has the follower follow again after a call's own follow that failed, where the last one noted ended well: the failed
// one ended the coverage, and the follower would wait out its hour before the next.
func (self *ConfigClient) followAfterCall(err error, stood bool) {
	if err != nil && stood && !errors.Is(err, errConfigFollowBusy) {
		self.requestFollow()
	}
}

// The verified state once a follow found nothing after it, neither served nor named by a hint or a held pin: a row it
// lacks then, the log does not hold. An error where that can't be told, as while a device's store lags its team, and once
// ctx ends.
func (self *ConfigClient) newestState(ctx context.Context) (*ConfigState, error) {
	// the newest position named, and whether what the holder serves ends below it or below this device's own log
	named := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return max(self.hinted, self.floor.GetVersion()), !self.withheldSince.IsZero() || !self.rollbackSince.IsZero()
	}
	for {
		before := self.State()
		known, _ := named()
		if err := self.CatchUp(ctx); err != nil {
			return nil, err
		}
		state := self.State()
		newest, withheld := named()
		switch {
		case state == nil:
			return nil, ErrAgentPlanNoState
		case before == nil || before.n < state.n || known < newest:
			// a follow reads so many pages at most, and what was named since it read is the next one's
		case state.n < newest || withheld:
			return nil, ErrConfigClientWithheld
		default:
			return state, nil
		}
	}
}

// Answers once a follow since this client opened has read the log to its end, running one now where none has: from then
// on State shows every entry that api answered this device before it started, which the state kept over a restart may
// not.
func (self *ConfigClient) Followed(ctx context.Context) error {
	if self.followed.Load() {
		return nil
	}
	if err := self.CatchUp(ctx); err != nil {
		return err
	}
	if !self.followed.Load() {
		return fmt.Errorf("%w: the log has more to read", ErrConfigClientBehind)
	}
	return nil
}

// A team hint (§6.8's push, topic team): its version is a log position, which a follow fetches through. A resync
// follows too. Never blocks.
func (self *ConfigClient) ReceiveNotice(notice PushNotice) {
	if notice.Topic != PushTopicTeam {
		return
	}
	if notice.Resync {
		self.requestFollow()
		return
	}
	self.noteHint(notice.Version)
}

// Records a position this device knows api holds and asks for a follow when it is past the pin.
func (self *ConfigClient) noteHint(n uint64) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.hinted = max(self.hinted, n)
	}()
	if self.appliedPosition() < n {
		self.requestFollow()
	}
}

// The newest position either log applied: the confirmed log's, or a joining device's rows-only pass's past it. What
// api must serve before this device counts itself served (checkWithheld), and what a hint is new against.
func (self *ConfigClient) appliedPosition() uint64 {
	position := self.position.Value()
	if log := self.unconfirmed.Load(); log != nil {
		position = max(position, log.Pin().GetVersion())
	}
	return position
}

// Asks the follower for a follow now, without blocking.
func (self *ConfigClient) requestFollow() {
	select {
	case self.wake <- struct{}{}:
	default:
	}
}

// Calls callback with each entry applied from now on, in log order, on the follower's goroutine, after the entry is
// kept in authlog/ (publish); the answer removes it.
func (self *ConfigClient) AddEntryCallback(callback SidecarAuthorityEntryFunction) func() {
	callbackId := self.callbacks.Add(callback)
	var once sync.Once
	return func() {
		once.Do(func() {
			self.callbacks.Remove(callbackId)
		})
	}
}

// Calls callback each time bridge rules whose key came after their entries were judged and KeptState holds their
// verdicts, which no entry tells of, on the follower's goroutine; the answer removes it.
func (self *ConfigClient) AddBridgeJudgedCallback(callback func()) func() {
	callbackId := self.bridgeJudgedCallbacks.Add(callback)
	return sync.OnceFunc(func() {
		self.bridgeJudgedCallbacks.Remove(callbackId)
	})
}

// The follower: a follow at start, then on each wake and every FollowInterval (awaitFollow), backing off after a
// failure, and, while a joining device waits for its config key, as soon as the keychain takes one.
func (self *ConfigClient) run() {
	retry := time.Duration(0)
	for {
		release, err := self.args.beforeWork.begin(self.ctx)
		if err != nil {
			return
		}
		followCtx, cancel := context.WithTimeout(self.ctx, self.settings.FollowTimeout)
		err = self.follow(followCtx)
		cancel()
		release()
		if self.ctx.Err() != nil {
			return
		}
		self.followFailed.Store(err != nil)
		self.noteFollowed(err)
		if self.takeConfigKeyCame() {
			// the follows until now failed for want of this key, so one that fails from here on is no more of the same
			retry = 0
		}
		wait := self.settings.FollowInterval
		if err != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[config]%s follow: %v", self.args.NetworkId, err)
			}
			maxRetry := self.settings.FollowInterval
			if storeDiskFull(err) && 0 < self.settings.DiskRetryMaxInterval {
				maxRetry = min(maxRetry, self.settings.DiskRetryMaxInterval)
			}
			retry = min(max(2*retry, self.settings.RetryInterval), maxRetry)
			wait = retry
		} else {
			retry = 0
		}
		if confirm, asks := self.confirmWait(); asks {
			wait = min(wait, confirm)
		}
		if keyCame := self.awaitFollow(wait); keyCame {
			// the key a follow waited for, or one made since: what fails from here on is no more of the same
			retry = 0
		}
	}
}

// Waits until a follow is due: at a wake, once wait has passed, and at the config key the last follow waited for, which
// it answers true for. It ends with the client too.
func (self *ConfigClient) awaitFollow(wait time.Duration) bool {
	select {
	case <-self.ctx.Done():
	case <-self.wake:
	case <-self.clock.After(wait):
	case <-self.takeConfigKeyWait():
		return true
	}
	return false
}

// Whether a joining device's first config key came since the last ask. A notice may wake the follower ahead of the key's
// own channel, or the key come between a wake and the follow it starts, so the look at the keychain says it.
func (self *ConfigClient) takeConfigKeyCame() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	came := self.configKeyCame
	self.configKeyCame = false
	return came
}

// Keeps what the last follow ended with (FollowError). A call that waited for another's follow until its own end ran
// none, and says nothing of the log.
func (self *ConfigClient) noteFollowed(err error) {
	if errors.Is(err, errConfigFollowBusy) {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.followErr = err
		if err == nil {
			self.followFailingSince = time.Time{}
		} else if self.followFailingSince.IsZero() {
			self.followFailingSince = clockOrReal(self.clock).Now()
		}
	}()
	if self.followsEnded != nil {
		self.followsEnded.Update(func(count uint64) uint64 { return count + 1 })
	}
}

// What stopped the last follow, nil where it ended well or none has ended yet.
func (self *ConfigClient) FollowError() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.followErr
}

// What stopped the last follow and since when follows have failed, a zero time and nil as FollowError answers nil.
func (self *ConfigClient) followFailing() (since time.Time, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.followFailingSince, self.followErr
}

// Keeps the log in store from the next follow on, which it asks for: the store this device uses changed and its log
// went on, so a restart there starts from this device's own pin and never from nothing.
func (self *ConfigClient) keepIn(store SidecarStore) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.nextStore = store
	}()
	self.requestFollow()
}

// Takes the authlog/ keepIn named, which holds nothing of this follow's log until it is saved. Under followLock.
func (self *ConfigClient) takeNextStore() {
	store := func() SidecarStore {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		store := self.nextStore
		self.nextStore = nil
		return store
	}()
	if store != nil {
		if self.args.Store != nil {
			self.leftStores = append(self.leftStores, self.args.Store)
		}
		// a store the log comes back to is left no more, or what is kept there from now on would go
		self.leftStores = slices.DeleteFunc(self.leftStores, func(left SidecarStore) bool { return left == store })
		self.args.Store, self.saveDue = store, true
		self.keepVetoesIn(store)
	}
}

// Removes the copy of the log in each authlog/ it was kept in before, once the one in use holds it, so a store that comes
// back there never starts a restart from a position this device is long past; and the vetoes there, once the one in use
// holds those too. Under followLock.
func (self *ConfigClient) dropLeftStores() {
	if len(self.leftStores) == 0 || self.saveDue || !configClientKeepsLogOf(self.args.Store, self.args.GenesisChain) {
		// a save with no log to stand on yet writes nothing
		return
	}
	names, stored := []string{configClientFileName}, self.vetoesStored()
	if stored {
		names = append(names, configVetoFileName)
	}
	for _, left := range self.leftStores {
		if configStoreOfOtherLog(left, self.args.GenesisChain, self.settings.VetoDocumentMaxByteCount) {
			continue
		}
		for _, name := range names {
			if err := left.Remove(name); err != nil && !errors.Is(err, ErrSidecarStoreAbsent) {
				self.log.Warningf("[config]the log's copy beside the store it left stays: %v", err)
			}
		}
	}
	if stored {
		self.leftStores = nil
	}
}

// The channel the follow just armed for a joining device's config key, cleared, so a fired one wakes one wait alone;
// nil, which never fires, when none is armed.
func (self *ConfigClient) takeConfigKeyWait() <-chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	wait := self.configKeyWait
	self.configKeyWait = nil
	return wait
}

// One follow: pages of entries after this device's pin until api has no more, each applied as §7.9's apply row says.
// A fork it records, or its start meets, wakes every wait as it ends, and stops every follow after it, but one that
// refused an activation, past which each follow looks for its reversal (passRefused). errConfigFollowBusy where ctx ends
// while another follow has the log.
func (self *ConfigClient) follow(ctx context.Context) error {
	// a key of a head read here may be made at an entry of the page under way, which only this follow can apply
	ctx = withoutGkmPinWait(ctx)
	if !self.followLock.TryLock() {
		if err := recordLockContext(ctx, &self.followLock); err != nil {
			return fmt.Errorf("%w: %w", errConfigFollowBusy, err)
		}
	}
	defer self.followLock.Unlock()
	return self.followWithLock(ctx)
}

// follow, under followLock.
func (self *ConfigClient) followWithLock(ctx context.Context) error {
	self.unconfirmedRead = false
	defer self.noteStopped()
	self.saveDueVetoes()
	if fork := self.stop(); fork != nil && !self.passRefused(ctx, fork) {
		self.uncover()
		self.followHeld(ctx, fork)
		if self.saveDue {
			// the write that kept the stop failed: a restart without it would act on the state below
			self.saveDue = self.save(nil, 0) != nil
		}
		return fork
	}
	self.takeNextStore()
	var saveErr error
	if self.saveDue {
		// an earlier write to authlog/ failed: the store catches up before more is applied where it can, and the
		// follow goes on either way, so a store that stays broken never stops the log
		if saveErr = self.save(nil, 0); saveErr == nil {
			self.saveDue = false
		}
	}
	err := self.followPages(ctx)
	if err != nil && self.passRefused(ctx, self.stop()) {
		// met and reversed already, as by a restart
		err = self.followPages(ctx)
	}
	if fork := self.stop(); fork != nil {
		self.followHeld(ctx, fork)
	}
	if err == nil {
		self.noteStartRead()
	}
	self.dropLeftStores()
	var removed *ConfigRemovedError
	if errors.As(err, &removed) && self.args.sidecarId != (Id{}) {
		if removalErr := self.takeRemovalWithLock(ctx, self.args.sidecarId, removed.Entry); removalErr != nil {
			self.log.Infof("[config]%s a refusal's removal did not verify: %v", self.args.NetworkId, removalErr)
		}
	}
	if err == nil && self.saveDue {
		// nothing new was applied and kept since: the follower tries again at its retry interval
		err = saveErr
	}
	return err
}

// Reads on past hold for the removals of people and devices alone (config_held.go), and tells of them as publish tells of
// entries: kept first, then each entry's callbacks, then KEYS's AuthAdvanced with the state that no longer holds them.
// The position stays. For a fork, a joining device and a start that met the hold before any log stood it does nothing.
// Under followLock. A read that failed is tried again by the next follow, which a stopped client starts as any does.
func (self *ConfigClient) followHeld(ctx context.Context, hold *ConfigForkError) {
	log := self.configLog.Load()
	if log == nil || log.rowsOnly || !hold.Held() || hold.Rederiving {
		return
	}
	before := log.held.Load()
	walks := log.startHeld(hold)
	for range max(self.settings.MaxPagesPerFollow, 1) {
		if !walks {
			break
		}
		after := log.heldPosition()
		projection, err := self.readProjection(ctx, after)
		if err != nil {
			break
		}
		steps, err := log.walkHeld(projection, self.pageRowsSource(ctx, projection))
		if len(steps) != 0 {
			before = log.held.Load()
			self.publishHeld(log, steps)
		}
		walks = projection.More && log.heldPosition() != after
		if err = projection.finish(err); err != nil {
			self.onApplyError(log, err)
			break
		}
	}
	if log.held.Load() != before {
		// what a restart needs to go on here, and to answer the hold before its first read
		self.saveDue = self.save(nil, 0) != nil
	}
}

// Keeps and tells what entries past a hold removed.
func (self *ConfigClient) publishHeld(log *ConfigLog, steps []*configHeldStep) {
	if err := self.save(nil, 0); err != nil {
		self.saveDue = true
		self.log.Warningf("[config]%s the removals past the hold were not kept: %v", self.args.NetworkId, err)
	}
	for _, step := range steps {
		entry := step.authorityEntry()
		for _, callback := range self.callbacks.Get() {
			callback(entry)
		}
	}
	if self.args.Gkm != nil {
		self.args.Gkm.AuthAdvanced(log.State())
	}
}

// Moves what the waits watch beside the position to the fork that stopped this client (Fork), waking every wait once a
// follow recorded one or its start met one: the position a fork leaves where it was wakes none. Under followLock, on
// the way out of each follow, the one applier of either log and the one start, so no fork a follow finds goes unseen.
func (self *ConfigClient) noteStopped() {
	fork := self.Fork()
	if self.stopped.Set(fork) && fork != nil {
		vaultSupport{log: self.args.SupportLog}.configStopped(fork)
	}
}

// follow's pages, under followLock: a joining device's two passes until a base is confirmed, then pages after the
// confirmed log's pin.
func (self *ConfigClient) followPages(ctx context.Context) error {
	if self.joining() {
		return self.followJoining(ctx)
	}
	err := self.followConfirmed(ctx)
	if !errors.Is(err, ErrGkmKeyMissing) {
		self.ahead = nil
		return err
	}
	if aheadErr := self.followAhead(ctx); aheadErr != nil {
		self.log.Infof("[config]%s the state a newer config key comes at was not reached: %v", self.args.NetworkId, aheadErr)
	}
	return err
}

// The rows-only pass of a device that stands and lacks the key of a later base's head (the file header), under
// followLock. The next key the keychain takes wakes the follower, whose confirmed follow then goes on. A fork found here
// stops the client as one a start meets does, since a full reader would refuse it too.
func (self *ConfigClient) followAhead(ctx context.Context) error {
	configRepoId, known := self.configRepoId()
	if !known || self.args.Joiner == nil {
		return nil
	}
	_, taken := self.args.Joiner.RepoKeyHeld(configRepoId)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.configKeyWait = taken
	}()
	_, err := self.followRowsOnly(ctx, self.ahead, func(log *ConfigLog) error {
		self.ahead = log
		self.args.Joiner.AuthUnconfirmed(log.State(), configRepoId)
		return nil
	})
	if log := self.ahead; log != nil {
		if fork := log.Fork(); fork != nil {
			self.noteStartFork(fork)
		}
	}
	return err
}

// Pages of entries after the confirmed log's pin until api has no more, the first starting that log, under followLock.
// The one place the coverage is minted: a follow whose last page says no More (cover). A read that fails ends it as the
// read returns (noteCoverageRead), an apply that fails and the page budget here.
func (self *ConfigClient) followConfirmed(ctx context.Context) error {
	// the tip of the last page whose head met a key made at a later entry
	outrun := uint64(0)
	for range max(self.settings.MaxPagesPerFollow, 1) {
		log := self.configLog.Load()
		after := uint64(0)
		if log != nil {
			after = log.Pin().GetVersion()
		}
		projection, err := self.readProjection(ctx, after)
		if err != nil {
			return err
		}
		more, last, err := self.applyProjection(ctx, log, projection)
		if err = projection.finish(err); err != nil {
			self.uncover()
			if tip := projection.Tip.GetVersion(); errors.Is(err, ErrGkmAuthAhead) && outrun < tip {
				// the log went on while the head was read, and a key of it is judged at the later entry: a page that
				// holds the entry reads it, and one that ends where this one did says the key's entry is not served
				outrun = tip
				continue
			}
			return err
		}
		if !more {
			self.checkWithheld(last)
			self.checkRollback(last.Tip)
			self.cover(last)
			self.followed.Store(true)
			self.noteHolderCovered(last)
			self.rejudgeBridgeBodies()
			return nil
		}
	}
	// the page budget ended the follow with more to read: the published prefix is verified, not complete
	self.uncover()
	return nil
}

// Ends the coverage until a follow's terminal page mints it again.
func (self *ConfigClient) uncover() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.coverage = configClientCoverage{}
}

// Mints the coverage at the end of a confirmed follow whose last page said no More: on the confirmed log, held by no
// fork, not withheld, at exactly where that page ends the log (endsAt), which reaches every position any page
// advertised, a hint read before it named and the floor. Anything else ends it.
func (self *ConfigClient) cover(last *ConfigProjection) {
	log := self.configLog.Load()
	if last == nil || log == nil || log.rowsOnly || self.Fork() != nil {
		self.uncover()
		return
	}
	state := log.State()
	pin := state.Pin()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.withheldSince.IsZero() || pin.GetVersion() == 0 || !last.endsAt(pin) ||
		pin.GetVersion() < max(self.advertised, self.readHinted, self.floor.GetVersion()) {
		self.coverage = configClientCoverage{}
		return
	}
	self.coverage = configClientCoverage{log: log, state: state}
}

// Tells holderCovered of a follow that covered the log of a device's store, whose end is last, unless a hint noted since
// names a later entry. Under followLock.
func (self *ConfigClient) noteHolderCovered(last *ConfigProjection) {
	if self.args.holderCovered == nil || !last.byHolder {
		return
	}
	version, covered := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.coverage.state == nil {
			return 0, false
		}
		version := self.coverage.state.Pin().GetVersion()
		return version, self.hinted <= version
	}()
	if covered && self.args.holderCovered(version) {
		self.requestFollow()
	}
}

// Whether the newest confirmed follow's terminal page covered exactly this log at exactly this state. Under stateLock.
func (self *ConfigClient) coveredWithLock(log *ConfigLog, state *ConfigState) bool {
	return log != nil && state != nil && self.coverage.log == log && self.coverage.state == state
}

// The state this client holds where the newest follow covered it, so that what it does not hold does not stand in the
// network's log either: nil while no follow covers it, while api withholds or names a newer position, and past a fork.
// Safe for concurrent use.
func (self *ConfigClient) CoveredState() *ConfigState {
	log := self.configLog.Load()
	if log == nil || log.rowsOnly || self.Fork() != nil {
		return nil
	}
	state := log.State()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.withheldSince.IsZero() || !self.coveredWithLock(log, state) || state.n < max(self.hinted, self.floor.GetVersion()) {
		return nil
	}
	return state
}

// Records, before a page applies, what it says lies past this device: a failed read, a page that says More and a tip
// past the covered state each end the coverage, and the newest position named is what the next coverage must reach.
// For every read the follower makes, a start's and a joining device's passes included.
func (self *ConfigClient) noteCoverageRead(after uint64, projection *ConfigProjection, err error) {
	named := uint64(0)
	more := err != nil || projection == nil
	if !more {
		named = projection.Tip.GetVersion()
		if projection.More {
			more = true
			named = max(named, configProjectionNext(projection, after))
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.advertised = max(self.advertised, named)
	if more || (self.coverage.state != nil && self.coverage.state.Pin().GetVersion() < named) {
		self.coverage = configClientCoverage{}
	}
}

// The position after a page that says More: past its last entry, or past where it was asked from when that entry's
// position cannot be read. Entries the page holds are not verified yet, so this only ever withholds.
func configProjectionNext(projection *ConfigProjection, after uint64) uint64 {
	next := after
	if count := projection.entryCount(); count != 0 {
		var n uint64
		var err error
		if projection.index != nil {
			n, err = projection.index.entryPosition(count - 1)
		} else {
			n, err = configAuthEntryPosition(projection.Entries[count-1])
		}
		if err == nil {
			next = max(next, n)
		}
	}
	if next == math.MaxUint64 {
		return next
	}
	return next + 1
}

// Whether this client is joining its network (QD-817): it takes its config key through a key client, and no base is
// confirmed yet.
func (self *ConfigClient) joining() bool {
	if self.args.Joiner == nil {
		return false
	}
	log := self.configLog.Load()
	return log == nil || log.State().Base() == nil
}

// The config repo the Genesis this client trusts names, false before a start or the store read that Genesis.
func (self *ConfigClient) configRepoId() (Id, bool) {
	genesis := self.genesis.Load()
	if genesis == nil {
		return Id{}, false
	}
	configRepoId, err := IdFromBytes(genesis.GetConfigRepoId())
	return configRepoId, err == nil
}

// The config repo's key of generation as the keychain holds it (HeldRepoKey).
func (self *ConfigClient) heldConfigKey(generation uint64) *EvsRepoKey {
	configRepoId, ok := self.configRepoId()
	if !ok {
		return nil
	}
	return self.args.HeldRepoKey(configRepoId, generation)
}

// Judges again each bridge rule whose body this device could not open where its entry landed, with the keys it holds
// now, under followLock. While one still waits, the keychain's next generation of the config repo is armed for the
// follower's next wait, before the look, so a key taken meanwhile wakes it. The verdicts are the kept state's too, and
// the bridge callbacks hear of them: the network may add no entry for days, and until then a bridge would route none of
// those rules.
func (self *ConfigClient) rejudgeBridgeBodies() {
	log := self.configLog.Load()
	if self.args.HeldRepoKey == nil || log == nil || !log.State().Bridge().unopened() {
		return
	}
	if configRepoId, ok := self.configRepoId(); ok && self.args.Joiner != nil {
		_, taken := self.args.Joiner.RepoKeyHeld(configRepoId)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.configKeyWait = taken
		}()
	}
	judgedCount, err := log.RejudgeBridgeBodies()
	if err != nil {
		self.log.Warningf("[config]%s a bridge rule that waited for its key was not judged again: %v", self.args.NetworkId, err)
		return
	}
	if judgedCount == 0 || log.beforeReversal() {
		// before a reversal nothing acts on the log's state; the reversal's publish keeps the verdicts
		return
	}
	self.keptState.Store(log.State())
	for _, callback := range self.bridgeJudgedCallbacks.Get() {
		callback()
	}
}

// Whether the keychain holds a generation of the config repo; while it does not, the channel that closes once it takes
// one is armed for the follower's next wait. Asked before what the answer decides, so a key taken meanwhile wakes it.
func (self *ConfigClient) watchConfigKey(configRepoId Id) bool {
	held, changed := self.args.Joiner.RepoKeyHeld(configRepoId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held {
		self.configKeyWait = nil
		self.configKeyCame = self.configKeyCame || self.configKeyLacked
	} else {
		self.configKeyWait = changed
	}
	self.configKeyLacked = !held
	return held
}

// A joining device's follow, under followLock (the file header's two passes): the full pass first, which, once it
// confirms a base, ends the joining and follows on as any reader does; else the rows-only pass, while the keychain holds
// no generation of the config repo or a rows-only log is held already. Answers the full pass's error, a withheld head
// among them, so the follower retries at its retry interval as well as when the config key arrives. A fork the full
// pass's start meets ends the follow there, the rows-only pass not run (QD-1209).
func (self *ConfigClient) followJoining(ctx context.Context) error {
	configRepoId, known := self.configRepoId()
	held := false
	if known {
		held = self.watchConfigKey(configRepoId)
	}
	confirmErr := self.confirm(ctx)
	if self.startFork.Load() != nil {
		// the fork stops this client as a held log's does: no rows-only pass takes the log past it, or hands the key
		// client a state there that a full reader refuses
		return confirmErr
	}
	if !self.joining() {
		self.takeConfigKeyWait()
		if confirmErr != nil {
			return confirmErr
		}
		// past the floor the full pass reached, as any reader follows
		return self.followConfirmed(ctx)
	}
	if !known {
		// the full pass read the Genesis, if api served one
		if configRepoId, known = self.configRepoId(); !known {
			return confirmErr
		}
		held = self.watchConfigKey(configRepoId)
	}
	if held && self.unconfirmed.Load() == nil && !configKeyLacks(confirmErr) {
		// the config key was held before any rows-only pass: the full check alone, from base 1
		return confirmErr
	}
	if err := self.followUnconfirmed(ctx, configRepoId); err != nil {
		return err
	}
	return confirmErr
}

// Whether the keychain held no generation of the config repo as a joining device's last follow began.
func (self *ConfigClient) lacksConfigKey() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.configKeyLacked
}

// Whether a full pass stopped for want of a config key: the keychain holds a generation of the config repo, but a head
// is sealed under one made since, which the key client takes only at a state, and it has none before this log stands.
// The rows-only pass gives it the unconfirmed one, for the config repo's keys alone, as for a device that holds none.
func configKeyLacks(err error) bool {
	return errors.Is(err, ErrGkmUnavailable) || errors.Is(err, ErrGkmKeyMissing)
}

// The full pass of a joining device (QD-817): the log from the genesis api serves, every base's head judged in full,
// over as many pages as reach the floor (start), published only once it holds the floor and a base. Until then nothing
// is published, and VerifiedState answers the state each base being checked lands on. A device that stood before and
// starts with no log, as one whose kept entries don't reach back to a base, comes here too: the rules it takes past
// api's retention point are noted as applyProjection notes them (D-UI-101).
func (self *ConfigClient) confirm(ctx context.Context) error {
	projection, err := self.readProjection(ctx, 0)
	if err != nil {
		return err
	}
	first, err := configProjectionFirst(projection)
	if err != nil {
		return projection.finish(err)
	}
	var rules configRulesStart
	if self.rulesNotes != nil {
		rules = self.rulesNotes.beforeStart(nil)
	}
	started, last, err := self.start(ctx, nil, projection, false)
	if err = projection.finish(err); err != nil {
		return err
	}
	if started == nil || started.State().Base() == nil {
		// no base to confirm yet
		return nil
	}
	if rules != nil && 1 < first {
		rules.note(started)
	}
	err = self.publish(started, nil, nil, last.sourceSelection)
	if rules != nil {
		rules.compareHeld(started.State())
		rules.compareRead(started.State())
	}
	self.position.Set(started.Pin().GetVersion())
	return err
}

// A joining device's rows-only pass (QD-817; the file header's): pages after the rows-only log's pin, applied as a gate
// applies them with no config head opened, the log started where a full start would start it and held to the floor.
// Each page's newest state goes to Joiner.AuthUnconfirmed and its pin becomes the floor, kept in authlog/; a fork stops
// it, as a full reader's would.
func (self *ConfigClient) followUnconfirmed(ctx context.Context, configRepoId Id) error {
	last, err := self.followRowsOnly(ctx, self.unconfirmed.Load(), func(log *ConfigLog) error {
		return self.publishUnconfirmed(log, configRepoId)
	})
	if last != nil {
		self.checkWithheld(last)
		self.checkRollback(last.Tip)
		self.noteUnconfirmedTip(last)
	}
	return err
}

// Pages after log's pin, applied rows-only, publish hearing of the log after each: a log nil or behind api's retention
// point is started afresh. Answers the page that ended the pass, nil where none did, and with it publish's last error.
func (self *ConfigClient) followRowsOnly(ctx context.Context, log *ConfigLog, publish func(log *ConfigLog) error) (*ConfigProjection, error) {
	for range max(self.settings.MaxPagesPerFollow, 1) {
		after := uint64(0)
		if log != nil {
			after = log.Pin().GetVersion()
		}
		projection, err := self.readProjection(ctx, after)
		if err != nil {
			return nil, err
		}
		first, err := configProjectionFirst(projection)
		if err != nil {
			return nil, projection.finish(err)
		}
		if log == nil || (0 < first && log.Pin().GetVersion()+1 < first) {
			// the first page, or one past the log's next position once api's retention point passed its pin
			started, last, err := self.start(ctx, log, projection, true)
			if err = projection.finish(err); err != nil {
				return nil, err
			}
			if started == nil {
				return nil, nil
			}
			log = started
			saveErr := publish(log)
			if !last.More {
				return last, saveErr
			}
			continue
		}
		if projection.entryCount() == 0 {
			return projection, projection.finish(nil)
		}
		_, err = log.applyRun(projection, self.pageRowsSource(ctx, projection))
		err = projection.finish(err)
		saveErr := publish(log)
		if err != nil {
			self.onApplyError(log, err)
			return nil, err
		}
		if !projection.More {
			return projection, saveErr
		}
	}
	return nil, nil
}

// Keeps a joining device's rows-only log (QD-817): its pin becomes the floor no later start lands below, the log is kept
// in authlog/, and its newest state goes to the key client for the config group's join alone. No entry callback and no
// AuthAdvanced hears of it. Answers the store's error, which the next follow writes again.
func (self *ConfigClient) publishUnconfirmed(log *ConfigLog, configRepoId Id) error {
	self.unconfirmed.Store(log)
	state := log.State()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.raiseFloorWithLock(state.Pin())
	}()
	saveErr := self.save(nil, 0)
	self.saveDue = saveErr != nil
	if saveErr != nil {
		self.log.Warningf("[config]%s the rows-only log through %d was not kept: %v", self.args.NetworkId, state.Pin().GetVersion(), saveErr)
	}
	testHookBarrier("config_client.unconfirmed", self.args.NetworkId.String())
	self.args.Joiner.AuthUnconfirmed(state, configRepoId)
	return saveErr
}

// Moves the floor to pin unless it stands past it already: what no start lands below never falls.
func (self *ConfigClient) raiseFloorWithLock(pin *bridge.AuthPin) {
	if self.floor == nil || self.floor.GetVersion() <= pin.GetVersion() {
		self.floor = pin
	}
}

// The position of a page's first entry, 0 for a page with none.
func configProjectionFirst(projection *ConfigProjection) (uint64, error) {
	if projection.entryCount() == 0 {
		return 0, nil
	}
	if projection.index != nil {
		return projection.index.entryPosition(0)
	}
	return configAuthEntryPosition(projection.Entries[0])
}

const configAuthEntryPositionField = 2

// The routing decisions need n alone. Check the entire envelope's framing and
// skip the other values without copying their bodies. ApplyRun judges entries.
func configAuthEntryPosition(raw []byte) (uint64, error) {
	var n uint64
	for len(raw) != 0 {
		number, wireType, length := protowire.ConsumeTag(raw)
		if length < 0 || protowire.MaxValidNumber < number {
			return 0, ErrConfigEntryMalformed
		}
		raw = raw[length:]
		if number == configAuthEntryPositionField && wireType == protowire.VarintType {
			n, length = protowire.ConsumeVarint(raw)
		} else {
			length = protowire.ConsumeFieldValue(number, wireType, raw)
		}
		if length < 0 {
			return 0, ErrConfigEntryMalformed
		}
		raw = raw[length:]
	}
	return n, nil
}

// An empty response can acknowledge the held tip. When a response supplies
// entries, its last entry must be that tip and already have passed ApplyRun.
func configProjectionConfirmsTip(projection *ConfigProjection, tip *bridge.AuthPin) bool {
	if projection.More || projection.Tip.GetVersion() == 0 || !proto.Equal(projection.Tip, tip) {
		return false
	}
	count := projection.entryCount()
	if count == 0 {
		return true
	}
	if projection.index != nil {
		n, err := projection.index.entryPosition(count - 1)
		return err == nil && n == tip.GetVersion()
	}
	n, err := configAuthEntryPosition(projection.Entries[count-1])
	return err == nil && n == tip.GetVersion()
}

// A rows source over one page's rows, whose head check reads the head each base names through the head reader.
func (self *ConfigClient) pageRowsSource(ctx context.Context, projection *ConfigProjection) *configClientRowsSource {
	source := &configClientRowsSource{client: self, ctx: ctx, rows: map[[sha256.Size]byte][]byte{}, pageIndex: projection.index}
	for _, rows := range projection.Rows {
		source.rows[sha256.Sum256(rows)] = rows
	}
	return source
}

// One page of the log after position after, read from api for the follow under way, under followLock. The hints noted
// before the read are what its answer is judged by (readHinted, checkWithheld): api answers at most what it sequenced
// by then, so a hint noted once the read is under way, as this device's own base notes one as it lands (the writer's
// WaitFor after its post), is left to the next follow, which noteHint asked for.
func (self *ConfigClient) readProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.readHinted = self.hinted
	}()
	var projection *ConfigProjection
	var err error
	if reader, ok := self.args.Projection.(interface {
		readFollowerProjection(context.Context, uint64) (*ConfigProjection, error)
	}); ok {
		projection, err = reader.readFollowerProjection(ctx, after)
	} else {
		projection, err = self.args.Projection.ReadConfigProjection(ctx, after)
	}
	self.noteCoverageRead(after, projection, err)
	return projection, err
}

// Whether api served all this device knew of when the follow last read it, the page that ended the follow: a hint
// noted before that read, or a held pin, past what the follow applied is withheld (§7.9's retain row), which alarms
// once until api serves it. A hint noted after the read is no evidence against that answer, since api may have
// sequenced its position once it answered: the next follow judges it. A joining device counts its rows-only pass's
// position as served.
//
// A log a device holds ends where its store moved, and goes on in the next one: a hint past that end may reach this
// device before it hears of the move, from a peer that went over first. So a hint alone alarms there as a rollback does,
// if the log still ends below it RollbackConfirmInterval later. Under followLock.
func (self *ConfigClient) checkWithheld(projection *ConfigProjection) {
	position := self.appliedPosition()
	alarm, hinted, floor := false, uint64(0), uint64(0)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		hinted, floor = self.readHinted, self.floor.GetVersion()
		if max(hinted, floor) <= position {
			self.withheldSince, self.behindSince = time.Time{}, time.Time{}
			return
		}
		if !self.withheldSince.IsZero() {
			return
		}
		now := self.clock.Now()
		if projection.byHolder && floor <= position {
			if self.behindSince.IsZero() {
				self.behindSince = now
				// as checkRollback: the follower takes confirmWait's wait in place of its hour
				self.requestFollow()
			}
			if now.Sub(self.behindSince) < self.settings.RollbackConfirmInterval {
				self.confirmEarly = true
				return
			}
		}
		self.withheldSince = now
		alarm = true
	}()
	if alarm {
		vaultSupport{log: self.args.SupportLog}.configWithheld()
		self.log.Warningf("[config]%s api serves through %d of what this device holds proof of: a hint of %d, a pin of %d", self.args.NetworkId, projection.Tip.GetVersion(), hinted, floor)
		local := self.Pin()
		if unconfirmed := self.UnconfirmedPin(); unconfirmed != nil && local.GetVersion() < unconfirmed.GetVersion() {
			local = unconfirmed
		}
		self.emit(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmWithheld,
			Evidence: [2][]byte{configPinBytes(local), configPinBytes(projection.Tip)}})
	}
}

// Whether the holder's log, which served ends, still reaches the newest pin this device held (§7.9's restore row): one
// that ends below it was rolled back, since a log only grows, and takes this device nowhere. The first follow to read it
// so asks again RollbackConfirmInterval later, and one that then still names a tip below the pin raises head_alarm
// rollback (§6.4), once until the holder reaches the pin again or falls lower still. A holder that is slow or cut off
// answers no page, and an older one names no tip on a page with no entry: neither says anything of the log. The tip is
// the holder's word and no entry, so it stops no log and no sealing. Under followLock.
func (self *ConfigClient) checkRollback(served *bridge.AuthPin) {
	if served.GetVersion() == 0 {
		return
	}
	floor, alarm := func() (*bridge.AuthPin, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.floor.GetVersion() <= served.GetVersion() {
			self.rollbackSince = time.Time{}
			self.rollbackTip = nil
			return nil, false
		}
		now := self.clock.Now()
		if self.rollbackSince.IsZero() {
			self.rollbackSince = now
			// a CatchUp's follow found it: the follower, waiting out its hour, takes confirmWait's instead
			self.requestFollow()
		}
		if now.Sub(self.rollbackSince) < self.settings.RollbackConfirmInterval {
			self.confirmEarly = true
			return nil, false
		}
		if self.rollbackTip != nil && self.rollbackTip.GetVersion() <= served.GetVersion() {
			return nil, false
		}
		self.rollbackTip = served
		return self.floor, true
	}()
	if alarm {
		vaultSupport{log: self.args.SupportLog}.configRolledBack()
		self.log.Warningf("[config]%s the log ends at %d, below this device's pin at %d", self.args.NetworkId, served.GetVersion(), floor.GetVersion())
		self.emit(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmRollback,
			Evidence: [2][]byte{configPinBytes(floor), configPinBytes(served)}})
	}
}

// How long until the follower asks a holder that named a tip below the pin, or below a hint, again, and whether one waits
// on it. An interval that ended after the last look, which came short of it, leaves no wait: the follower asks at once,
// not at its next FollowInterval.
func (self *ConfigClient) confirmWait() (time.Duration, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	early := self.confirmEarly
	self.confirmEarly = false
	since := time.Time{}
	if self.rollbackTip == nil {
		since = self.rollbackSince
	}
	if self.withheldSince.IsZero() && !self.behindSince.IsZero() && (since.IsZero() || self.behindSince.Before(since)) {
		since = self.behindSince
	}
	if since.IsZero() {
		return 0, false
	}
	wait := since.Add(self.settings.RollbackConfirmInterval).Sub(self.clock.Now())
	return max(wait, 0), 0 < wait || early
}

// Applies one page: the first one starts the log at genesis or at the newest base it holds; a page that starts past
// this log's next position, as one does once api's retention point passed this device's pin, starts the log again at
// that page's newest base, held to the pin; any other applies on. Answers whether api has more, and the last page read,
// a start's past the first included.
func (self *ConfigClient) applyProjection(ctx context.Context, log *ConfigLog, projection *ConfigProjection) (bool, *ConfigProjection, error) {
	first, err := configProjectionFirst(projection)
	if err != nil {
		return false, nil, err
	}

	if log == nil || (0 < first && log.Pin().GetVersion()+1 < first) {
		var rules configRulesStart
		if self.rulesNotes != nil {
			rules = self.rulesNotes.beforeStart(log)
		}
		started, last, err := self.start(ctx, log, projection, false)
		if err != nil {
			return false, nil, err
		}
		if started == nil {
			return false, projection, nil
		}
		if log != nil && self.args.keepJoinFloor != nil {
			// A retained replacement lacks a verified consecutive prefix from the old live log.
			// It must independently carry the durable join proof before replacing that authority.
			if err := self.args.keepJoinFloor(nil, started.State(), last.sourceSelection); err != nil {
				return false, nil, err
			}
		}
		if rules != nil && 1 < first {
			rules.note(started)
		}
		err = self.publish(started, nil, nil, last.sourceSelection)
		if rules != nil {
			rules.compareHeld(started.State())
		}
		if log != nil {
			self.tellLanded(started, log.State())
		}
		if rules != nil {
			// the read may take long, and the rules in force wait for no comparison
			rules.compareRead(started.State())
		}
		self.position.Set(started.Pin().GetVersion())
		if fork := started.stopped(); fork != nil {
			// it stands before the activation it refuses, as the log it was started for did
			self.onApplyError(started, fork)
			return false, nil, fork
		}
		return last.More, last, err
	}

	if projection.entryCount() == 0 {
		// A quiet successor can prove the same tip to the live joined follower without applying an entry.
		if projection.sourceSelection != 0 && configProjectionConfirmsTip(projection, log.Pin()) {
			state := log.State()
			if keep := self.args.keepJoinFloor; keep != nil {
				if err := keep(nil, state, projection.sourceSelection); err != nil {
					return false, projection, err
				}
				if self.saveDue {
					err := self.save(nil, projection.sourceSelection)
					self.saveDue = err != nil
					if err != nil {
						return false, projection, err
					}
				}
			}
			if note := self.args.noteStoreState; note != nil && !self.saveDue {
				note(self, state, projection.sourceSelection)
			}
		}
		return false, projection, nil
	}
	before := log.State()
	verdicts, err := log.applyRun(projection, self.pageRowsSource(ctx, projection))
	sourceSelection := projection.sourceSelection
	if err != nil || (len(verdicts) == 0 && !configProjectionConfirmsTip(projection, log.Pin())) {
		// Keep any applied prefix and its callbacks through the existing
		// path. A refused or stale run cannot verify a new source.
		sourceSelection = 0
	}
	// kept before a callback or WaitFor hears of it, so whoever acted on an entry or waited on a position finds it
	// kept across a restart
	if saveErr := self.publish(log, before, verdicts, sourceSelection); saveErr != nil && err == nil {
		err = saveErr
	}
	self.position.Set(log.Pin().GetVersion())
	if err != nil {
		self.onApplyError(log, err)
		return false, nil, err
	}
	return projection.More, projection, nil
}

// A log built from a page and the pages after it, rows-only for a joining device's rows-only pass: at S(0) of the
// genesis this device trusts and every entry from 1 on, or at the newest base the page holds (StartAtBase, as
// restoreConfigLogAbove starts one, held to the pin this device held), then the pages after the first until it holds
// the floor, the newest pin this device held, a rows-only pass's included: no start stands below it or off its chain
// there (I-16), so a joining device's full pass re-reads every base its rows-only pass applied, and agrees with it, or
// is refused. A full start's log is what VerifiedState answers while it builds, so each base's head is judged at the
// state it lands on. Nil with no error when the page holds no entry and no log stands yet but S(0). Answers the last
// page read.
func (self *ConfigClient) start(ctx context.Context, log *ConfigLog, projection *ConfigProjection, rowsOnly bool) (*ConfigLog, *ConfigProjection, error) {
	signedGenesis := projection.SignedGenesis
	if log != nil {
		signedGenesis = log.signedGenesis
	}
	if len(signedGenesis) == 0 {
		return nil, nil, fmt.Errorf("%w: api served no genesis", ErrConfigClientGenesis)
	}
	if bridge.GenesisChain(signedGenesis) != self.args.GenesisChain {
		return nil, nil, ErrConfigClientGenesis
	}
	newLog := NewConfigLog
	if rowsOnly {
		newLog = NewConfigLogRowsOnly
	}
	started, err := newLog(self.logSettings, signedGenesis)
	if err != nil {
		return nil, nil, err
	}
	if !rowsOnly {
		started.vetoes = &self.vetoes.held
	}
	// a start that refuses an activation stands before it, as a log that met it does
	refusing := func(err error) bool {
		fork := &ConfigForkError{}
		return errors.As(err, &fork) && fork.Refused != nil && started.stopped() == fork
	}
	// the genesis this device trusts, whose config repo a joining device's key client is asked about
	self.genesis.CompareAndSwap(nil, started.State().Genesis())
	floor := self.floorPin()
	if projection.entryCount() == 0 {
		if log != nil {
			return nil, projection, nil
		}
		if err := started.checkFloor(floor); err != nil {
			self.checkRollback(projection.Tip)
			return nil, nil, err
		}
		return started, projection, nil
	}
	first, err := configProjectionFirst(projection)
	if err != nil {
		return nil, nil, err
	}
	if !rowsOnly {
		// each base of the start is checked on the state it lands on, which configLog holds only once the start is
		// published: the head reader's verifier finds it through VerifiedState meanwhile
		self.starting.Store(started)
		defer self.starting.Store(nil)
	}
	if refused := self.refusedBase.Load(); refused != nil && refused.N < first {
		// the log begins past the base this device refused, so it can't show another entry there
		fork := refused.fork()
		self.onApplyError(started, fork)
		self.startFork.CompareAndSwap(nil, fork)
		return nil, nil, fork
	}
	atBase := first != 1
	if atBase && log != nil {
		// fell behind api's retention point: the old pin is the floor, and the restart's anchor links it, or the newer
		// one this device saw an activation it refused reversed at
		if pin := log.Pin(); floor == nil || floor.GetVersion() < pin.GetVersion() {
			floor = pin
		}
	}
	refused := func(err error) error {
		fork := &ConfigForkError{}
		if errors.As(err, &fork) && fork.Held() {
			// a start at a base this release cannot read holds there, with upgrade_required and no fork alarm
			self.raiseUpgradeRequired(fork)
			return err
		}
		if atBase && (errors.Is(err, ErrConfigFork) || errors.Is(err, ErrConfigRunRefused)) {
			self.log.Errorf("[config]%s a start at api's newest base refused: %v", self.args.NetworkId, err)
			self.emit(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork, SidecarId: fork.BaseSignerId,
				Evidence: [2][]byte{configPinBytes(floor), nil}})
		}
		return err
	}
	if atBase {
		source := configRetainedRowsSource{next: self.pageRowsSource(ctx, projection), privateRestart: projection.index != nil}
		if err := started.restoreEntries(projection.entryCount(), projection.entryAt, source, floor); err != nil && !refusing(err) {
			self.holdStartFork(err, projection)
			return nil, nil, refused(err)
		}
	} else if _, err := started.applyRun(projection, self.pageRowsSource(ctx, projection)); err != nil && !refusing(err) {
		self.onApplyError(started, err)
		self.holdStartFork(err, projection)
		return nil, nil, err
	}
	// The next page can reuse this scratch space. Only the pin, selection and More are needed again.
	if err := projection.finish(nil); err != nil {
		return nil, nil, err
	}
	// the pages after the first, until the log holds the floor
	last := projection
	for pageCount := 1; started.stopped() == nil && floor != nil && started.Pin().GetVersion() < floor.GetVersion() && last.More && pageCount < max(self.settings.MaxPagesPerFollow, 1); pageCount += 1 {
		next, err := self.readProjection(ctx, started.Pin().GetVersion())
		if err != nil {
			return nil, nil, err
		}
		if _, err := started.applyRun(next, self.pageRowsSource(ctx, next)); err != nil && !refusing(err) {
			self.onApplyError(started, err)
			self.holdStartFork(err, next)
			return nil, nil, next.finish(err)
		}
		if err := next.finish(nil); err != nil {
			return nil, nil, err
		}
		last = next
	}
	// a start below the floor, or at another A_n there, is a page below the pin or a run refused, never a held fork: the
	// next follow starts again. One that refuses an activation may stand below a floor only a rows-only pass reached
	refusedBelow := started.stopped() != nil && started.Pin().GetVersion() < floor.GetVersion()
	if err := started.checkFloor(floor); err != nil && !refusedBelow {
		if !last.More {
			// the entries themselves say where the holder's log ends
			self.checkRollback(started.Pin())
		}
		return nil, nil, refused(err)
	}
	if fork := self.startsPastRefusal(started); fork != nil {
		self.onApplyError(started, fork)
		self.startFork.CompareAndSwap(nil, fork)
		return nil, nil, fork
	}
	if !rowsOnly && started.stopped() == nil {
		if fork := self.refusedStart(started); fork != nil {
			// the log this device stands on refuses what the rows hold, or none stands, and nothing is published
			if log != nil {
				log.stopAtFork(fork)
			} else {
				log = started
				self.noteStartFork(fork)
			}
			self.onApplyError(log, fork)
			return nil, nil, fork
		}
	}
	if atBase && !rowsOnly {
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if base := started.State().Base(); base != nil {
				self.startBase = base.GetVersion()
			}
		}()
	}
	return started, last, nil
}

// Holds the fork a start met, the first one (QD-1209). The start publishes nothing, but Fork answers the fork from now
// on, so the follows stop at it, as at a held log's fork, and every wait returns it; the head_alarm the start raised
// is the one it gets. An error that is no fork (configStartFork) holds nothing, and the next follow starts again. For
// the follower, under followLock.
func (self *ConfigClient) holdStartFork(err error, page *ConfigProjection) {
	if fork := page.startFork(err); fork != nil {
		self.noteStartFork(fork)
	}
}

// Stops this client at a fork or a hold no followed log carries, the first only. The follow that met a hold keeps it
// beside the log this device stood on as it ends (followHeld). Under followLock.
func (self *ConfigClient) noteStartFork(fork *ConfigForkError) {
	self.startFork.CompareAndSwap(nil, fork)
}

// The fork a start's err is, as a held log's fork carries it, or nil when err is none (QD-1209). An entry's fork is its
// own ConfigForkError. A restore whose anchor does not link (ErrConfigFork, config_replay.go's StartAtBase) is placed
// at the newest base of entries, the page the start anchored on, with the digest api's entry gives it there and what
// did not hold. A head or rows api withheld, a run refused and a page below the pin are no fork: the next follow reads
// them again.
func configStartFork(err error, entries [][]byte) *ConfigForkError {
	return (&ConfigProjection{Entries: entries}).startFork(err)
}

// Recover only the newest base's evidence, or the first entry when there was no base.
func (self *ConfigProjection) startFork(err error) *ConfigForkError {
	if hold := (&ConfigForkError{}); errors.As(err, &hold) && hold.Held() {
		// a hold the start met stops the follows as a fork does (§16.6's hold), raising no fork alarm
		return hold
	}
	if !errors.Is(err, ErrConfigFork) || errors.Is(err, ErrConfigHeadUnavailable) || errors.Is(err, ErrConfigRowsUnavailable) {
		return nil
	}
	fork := &ConfigForkError{}
	if errors.As(err, &fork) {
		return fork
	}
	fork = &ConfigForkError{Reason: fmt.Sprintf("a start's anchor: %v", err)}
	if self == nil {
		return fork
	}
	for i := self.entryCount() - 1; 0 <= i; i -= 1 {
		entry, raw, err := self.entryAt(i)
		if err != nil || (entry.GetKind() != bridge.AuthEntryKindBase && 0 < i) {
			continue
		}
		// the newest base, or the page's first entry where none parses as one
		fork.N, fork.Entry = entry.GetN(), bytes.Clone(raw)
		if chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody()); err == nil {
			fork.RemoteChain = chain
		}
		break
	}
	return fork
}

// Installs log as the one this client follows, after it applied verdicts on before: the log is kept in authlog/
// first, so an entry is in this client's store before any entry callback runs (DESIGN-DETAILS 12.2.5's rule, which
// the bridge's start gate replays from; QD-669), then each verdict's entry callbacks and KEYS's AuthAdvanced, in
// order. Its caller then moves the position WaitFor watches.
//
// Answers the store's error. A write that failed holds no callback back, since a judge that never heard of a
// revocation would enforce less than one whose store lags, and a lagging store only delays a restart's gate: the
// next follow writes it again (saveDue).
//
// A joining device's first confirmed base ends its rows-only pass (QD-817): the full pass that publishes it re-read
// every base that pass applied and holds its pin, so the rows-only log goes, and nothing judges by it again.
func (self *ConfigClient) publish(log *ConfigLog, before *ConfigState, verdicts []ConfigVerdict, sourceSelection uint64) error {
	state := log.State()
	confirming := state.Base() != nil && self.unconfirmed.Load() != nil
	if confirming {
		testHookBarrier("config_client.confirm.before", self.args.NetworkId.String())
	}
	if previous := self.configLog.Load(); previous != nil && previous != log {
		// a hold the log this one replaces was kept with, unless this one stands past all it read
		log.adoptHeld(previous.held.Load())
		state = log.State()
	}
	self.configLog.Store(log)
	if state.base != nil && (before == nil || before.base == nil || before.base.n != state.base.n) {
		vaultSupport{log: self.args.SupportLog}.configBase()
	}
	if confirming {
		self.unconfirmed.Store(nil)
		self.unconfirmedTip.Store(nil)
		testHookBarrier("config_client.confirm.after", self.args.NetworkId.String())
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.raiseFloorWithLock(state.Pin())
	}()
	saveErr := self.save(before, sourceSelection)
	self.saveDue = saveErr != nil
	if !log.beforeReversal() {
		self.keptState.Store(state)
	}
	if errors.Is(saveErr, errConfigReversalAhead) {
		// kept at the reversal, a few entries on
		saveErr = nil
	} else if saveErr != nil {
		self.log.Warningf("[config]%s the log through %d was not kept: %v", self.args.NetworkId, state.Pin().GetVersion(), saveErr)
	} else if note := self.args.noteStoreState; note != nil && sourceSelection != 0 {
		note(self, state, sourceSelection)
	}
	previous := before
	for _, verdict := range verdicts {
		after, err := state.StateAt(verdict.Pin)
		if err != nil || verdict.Pin.GetVersion() == state.n {
			// the newest: a log kept with a hold answers it without the people and devices removed since
			after = state
		}
		if previous != nil {
			entry := self.authorityEntry(log, previous, after, verdict)
			for _, callback := range self.callbacks.Get() {
				callback(entry)
			}
		}
		// nothing acts on a state between an activation this device refused and its reversal
		if passing := log.passingRefused(); self.args.Gkm != nil && (passing == nil || passing.through.GetVersion() <= after.n) {
			self.args.Gkm.AuthAdvanced(after)
		}
		previous = after
	}
	if len(verdicts) == 0 && self.args.Gkm != nil && !log.beforeReversal() {
		self.args.Gkm.AuthAdvanced(state)
	}
	if passed := self.passed; passed != nil && passed.through.GetVersion() <= state.n {
		self.passed = nil
		if self.args.RefusalEnded != nil {
			self.args.RefusalEnded(passed.proposalIds)
		}
	}
	self.settleVetoes(state)
	return saveErr
}

// Tells the entry callbacks once that the log, which stood at before, starts again at its newest state: a reader away
// past the holder's retention point gets none of the entries between. Without it the access rules, the directory and the
// alarms would stay at the state it left until the network's next entry, which may be days away.
func (self *ConfigClient) tellLanded(log *ConfigLog, before *ConfigState) {
	state := log.State()
	if state.n <= before.n || log.beforeReversal() {
		return
	}
	entry := &SidecarAuthorityEntry{Pin: state.Pin(), TimeMs: state.TimeMs(), Kind: bridge.AuthEntryKindBase, Applied: true, Landed: true}
	entry.countAdmissions(state)
	for _, callback := range self.callbacks.Get() {
		callback(entry)
	}
}

// A fork or a refused run stops here: head_alarm with both pins, and the fork reported to HeadStopState. A hold stops
// the log as a fork does, but nothing forked: upgrade_required, and no head_alarm (§16.6's hold).
func (self *ConfigClient) onApplyError(log *ConfigLog, err error) {
	fork := &ConfigForkError{}
	if errors.As(err, &fork) && fork.Held() {
		self.raiseUpgradeRequired(fork)
		return
	}
	if !errors.As(err, &fork) {
		runError := &ConfigRunError{}
		if errors.As(err, &runError) && runError.HasLocalChain && self.raisesRunFork(log.Pin(), runError) {
			self.emit(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork,
				Evidence: [2][]byte{configPinBytes(&bridge.AuthPin{Version: runError.N, Chain: runError.LocalChain[:]}),
					configPinBytes(&bridge.AuthPin{Version: runError.N, Chain: runError.RemoteChain[:]})}})
		}
		return
	}
	local := log.Pin()
	if fork.HasLocalChain {
		local = &bridge.AuthPin{Version: fork.N, Chain: bytes.Clone(fork.LocalChain[:])}
	}
	remote := &bridge.AuthPin{Version: fork.N, Chain: bytes.Clone(fork.RemoteChain[:])}
	localBytes, remoteBytes := configPinBytes(local), configPinBytes(remote)
	self.emit(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork, SidecarId: fork.BaseSignerId,
		Evidence: [2][]byte{localBytes, remoteBytes}})
	if self.args.ReportFork != nil {
		self.args.ReportFork(HeadFork{Kind: HeadForkAuth, Local: localBytes, Remote: remoteBytes, Refused: fork.Refused != nil})
	}
}

// Whether a refused run is a fork not yet alarmed at pin. The log goes on standing at its pin, so each follow, from its
// retry on, meets the same run again: refused at every read and alarmed at the first (§6.4's alarms row).
func (self *ConfigClient) raisesRunFork(pin *bridge.AuthPin, run *ConfigRunError) bool {
	held := evsForkPin{repoId: self.args.NetworkId, head: evsForkHead{version: pin.GetVersion(), chain: sha256.Sum256(pin.GetChain())}}
	return self.forks.raises(held, evsForkHead{version: run.N, chain: run.RemoteChain}, self.settings.HeadForkAlarmCount)
}

// Raises upgrade_required for a hold, once a hold (§16.6's hold): the features the network turned on that this
// release lacks, which the update that ends the hold brings.
func (self *ConfigClient) raiseUpgradeRequired(hold *ConfigForkError) {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.upgradeRaised == hold {
			return false
		}
		self.upgradeRaised = hold
		return true
	}()
	if !first {
		return
	}
	self.log.Warningf("[config]%s holds at base %d: %s", self.args.NetworkId, hold.N, hold.Reason)
	self.emit(authFeatureUpgradeEvent(hold))
}

// Raises an event, when the host takes them.
func (self *ConfigClient) emit(event SidecarEvent) {
	if self.args.Emit != nil {
		self.args.Emit(event)
	}
}

// A pin's deterministic bytes, as HeadCheck's evidence carries it; nil for nil.
func configPinBytes(pin *bridge.AuthPin) []byte {
	if pin == nil {
		return nil
	}
	pinBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(pin)
	if err != nil {
		return nil
	}
	return pinBytes
}

// The pin no start may land below, nil for none.
func (self *ConfigClient) floorPin() *bridge.AuthPin {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.floor == nil {
		return nil
	}
	return proto.Clone(self.floor).(*bridge.AuthPin)
}

// One applied entry as AddEntryCallback reports it: its verdict, its Signed and signers, what took effect there, the
// recovery windows it moved, the bindings its cascade voided, and the admissions and AdminSet after it.
func (self *ConfigClient) authorityEntry(log *ConfigLog, before *ConfigState, after *ConfigState, verdict ConfigVerdict) *SidecarAuthorityEntry {
	return self.authorityEntryOf(log, log.keptEntry(verdict.Pin.GetVersion()), before, after, verdict)
}

// authorityEntry of the entry kept, which reads nothing that the log's applying goroutine alone may read; nil for one the
// log keeps no more.
func (self *ConfigClient) authorityEntryOf(log *ConfigLog, kept *configKeptEntry, before *ConfigState, after *ConfigState, verdict ConfigVerdict) *SidecarAuthorityEntry {
	entry := &SidecarAuthorityEntry{Pin: proto.Clone(verdict.Pin).(*bridge.AuthPin), Kind: verdict.Kind, Applied: verdict.Accepted()}
	if kept != nil {
		entry.TimeMs = kept.entry.GetTimeMs()
		switch kept.entry.GetKind() {
		case bridge.AuthEntryKindStatement:
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(kept.entry.GetBody(), signed); err == nil {
				entry.Signed = signed
				if kept.statement != nil {
					entry.Signers = append(entry.Signers, kept.statement.signers...)
				} else if signer, err := configSignerOf(signed); err == nil {
					entry.Signers = []ConfigSigner{signer}
				}
			}
			if statement := kept.statement; statement != nil && verdict.Accepted() {
				switch {
				case statement.completes != nil:
					entry.Effects = append(entry.Effects, configAuthorityEffect(statement.completes))
				case statement.proposed != nil:
				default:
					entry.Effects = append(entry.Effects, configAuthorityEffect(statement))
				}
			}
		case bridge.AuthEntryKindTick:
			for _, activation := range kept.activations {
				entry.Effects = append(entry.Effects, configAuthorityEffect(activation.statement))
			}
		}
	}
	entry.Windows = configMovedWindows(before, after)
	if passing := log.passingRefused(); passing != nil && after.n < passing.through.GetVersion() {
		for i, window := range entry.Windows {
			entry.Windows[i].Reversed = window.State == SidecarRecoveryWindowActivated && self.vetoes.held.reversed(window.ProposalId, after.n)
		}
	}
	entry.VoidedBindings = configVoidedBindings(before, after)
	entry.countAdmissions(after)
	return entry
}

// The live admissions and the AdminSet's members at state.
func (self *SidecarAuthorityEntry) countAdmissions(state *ConfigState) {
	for _, sidecarId := range state.SidecarIds() {
		if row := state.SidecarRow(sidecarId); row.GetRevokedAt() == 0 {
			self.AdmissionCount += 1
		}
	}
	for _, memberId := range state.MemberIds() {
		if configRoleInAdminSet(state.Member(memberId).GetRole()) {
			self.AdminMemberIds = append(self.AdminMemberIds, memberId)
		}
	}
}

// A statement that took effect, as an entry's Effects names it.
func configAuthorityEffect(statement *configStatement) *SidecarAuthorityEffect {
	return &SidecarAuthorityEffect{
		Type:    statement.signedType,
		Body:    bytes.Clone(statement.bodyBytes),
		Signers: append([]ConfigSigner(nil), statement.signers...),
	}
}

// The recovery windows whose rows an entry changed: opened, moved by a recovery signature, or closed.
func configMovedWindows(before *ConfigState, after *ConfigState) []SidecarRecoveryWindow {
	windows := []SidecarRecoveryWindow{}
	for _, proposalId := range after.proposalIds() {
		proposal := after.proposals[proposalId]
		if !proposal.windowed() {
			continue
		}
		if previous := before.proposals[proposalId]; previous != nil && previous.closedAt == proposal.closedAt &&
			proto.Equal(previous.row, proposal.row) {
			continue
		}
		if window, ok := after.RecoveryWindow(proposalId[:]); ok {
			windows = append(windows, configAuthorityWindow(proposalId[:], window))
		}
	}
	return windows
}

// A recovery window as an entry reports it.
func configAuthorityWindow(proposalId []byte, window *ConfigRecoveryWindow) SidecarRecoveryWindow {
	state := SidecarRecoveryWindowPending
	switch {
	case window.Closed == ConfigProposalActivated:
		state = SidecarRecoveryWindowActivated
	case window.Closed == ConfigProposalVetoed:
		state = SidecarRecoveryWindowVetoed
	case window.ClosedAt != 0 || window.Expired:
		state = SidecarRecoveryWindowExpired
	}
	return SidecarRecoveryWindow{
		ProposalId:     bytes.Clone(proposalId),
		State:          state,
		Start:          window.Row.GetWindowEntry(),
		MemberId:       window.MemberId,
		SidecarId:      window.SidecarId,
		RecoverySigned: window.Row.GetWindowEntry() != 0,
	}
}

// The recovery bindings an entry's cascade voided: a member's newest binding no cascade voided before the entry and one
// voids after it (§7.9's cascade).
func configVoidedBindings(before *ConfigState, after *ConfigState) []SidecarVoidedBinding {
	voided := []SidecarVoidedBinding{}
	for _, memberId := range after.MemberIds() {
		bindings := after.Member(memberId).GetBindings()
		if len(bindings) == 0 {
			continue
		}
		newest := bindings[0]
		if after.bindingVoided(newest) && !before.bindingVoided(newest) {
			voided = append(voided, SidecarVoidedBinding{MemberId: memberId, KeySha256: bytes.Clone(newest.GetKeySha256()), Signer: bytes.Clone(newest.GetSigner())})
		}
	}
	return voided
}

// A rows source over one page's rows, whose head check reads the head the base names through ConfigHeadReader, or
// takes a head this device verified before.
type configClientRowsSource struct {
	client    *ConfigClient
	ctx       context.Context
	rows      map[[sha256.Size]byte][]byte
	pageIndex configProjectionIndex
}

// A sealed page that cannot be reread is no evidence about the holder.
var errConfigPageRowsRead = errors.New("config: local page rows read failed")

// The page's rows, else what the log keeps.
func (self *configClientRowsSource) Rows(networkId Id, rowsSha256 []byte) ([]byte, error) {
	if len(rowsSha256) == sha256.Size {
		if self.pageIndex != nil {
			source, err := self.pageIndex.OpenRows([sha256.Size]byte(rowsSha256))
			if errors.Is(err, ErrConfigRowsUnavailable) {
				return nil, fmt.Errorf("%w: api served no rows at %x: %w", ErrConfigRowsUnavailable, rowsSha256, err)
			}
			var rows []byte
			if err == nil {
				rows, err = configProjectionBytes(source)
			}
			if err != nil {
				return nil, fmt.Errorf("%w: %w: %w", ErrConfigRowsUnavailable, errConfigPageRowsRead, err)
			}
			return rows, nil
		}
		if rows, found := self.rows[[sha256.Size]byte(rowsSha256)]; found {
			return rows, nil
		}
	}
	// withheld, as a run's prefetch calls rows it cannot fetch: a start's anchor that wraps this as its fork holds none
	// (configStartFork), and the next follow reads the page again
	return nil, fmt.Errorf("%w: api served no rows at %x", ErrConfigRowsUnavailable, rowsSha256)
}

// The base's head, read and checked (CheckConfigBase), and remembered as verified. A head this device verified before
// at the same version stands for a restart's anchor; every other check reads it, an anchor's under the base's own rows
// (readConfigHeadForCheck).
func (self *configClientRowsSource) CheckHead(check *ConfigHeadCheck) (*ConfigHeadFacts, error) {
	return self.checkHead(configHeadVerification{ConfigHeadCheck: check})
}

// The retained entries and parsed rows are private to this synchronous check.
func (self *configClientRowsSource) checkHead(check configHeadVerification) (*ConfigHeadFacts, error) {
	headSha256 := check.Header.GetConfigHeadSha256()
	if len(headSha256) != sha256.Size {
		return nil, fmt.Errorf("%w: a config_head_sha256 of %d bytes", ErrConfigHeadMismatch, len(headSha256))
	}
	if check.Previous == nil {
		if verified := self.client.verifiedHead(headSha256, check.Header.GetConfigVersion(), check.baseChain); verified != nil {
			needsRecovery := false
			if !verified.recoveryKnown {
				rows := check.anchorRows
				if rows == nil {
					rows = &bridge.ProjectionRows{}
					needsRecovery = proto.Unmarshal(check.Rows, rows) != nil
				}
				for _, member := range rows.GetMembers() {
					needsRecovery = needsRecovery || len(member.GetRecoveryKeySha256()) != 0
				}
			}
			if verified.recoveryKnown || !needsRecovery {
				return &ConfigHeadFacts{
					Settings:                    verified.settings,
					VersioningRules:             verified.versioningRules,
					recoveryBodies:              verified.recoveryBodies,
					settingsRecordSha256:        bytes.Clone(verified.settingsRecordSha256),
					versioningRulesRecordSha256: bytes.Clone(verified.versioningRulesRecordSha256),
					bridgeBlockRecordSha256:     bytes.Clone(verified.bridgeBlockRecordSha256),
					policySha256:                bytes.Clone(verified.policySha256),
					bridgeAdminSha256:           bytes.Clone(verified.bridgeAdminSha256),
				}, nil
			}
		}
	}
	if self.client.args.Heads == nil {
		return nil, fmt.Errorf("%w: no config head reader", ErrConfigHeadUnavailable)
	}
	head, err := readConfigHeadForCheck(self.ctx, self.client.args.Heads, check.ConfigHeadCheck)
	if err != nil {
		return nil, err
	}
	if check.records != nil {
		check.records.ctx, check.records.progress = self.ctx, self.client.noteStartProgress
		defer self.client.startProgress.Store(nil)
		if err := check.records.holdHead(head); err != nil {
			return nil, err
		}
		self.client.keepReplay(check.records)
	}
	if check.Previous != nil && check.PreviousHead == nil {
		check.PreviousHead = func() (*ConfigHead, error) { return self.client.headOfBase(self.ctx, check.Previous.Base()) }
	}
	facts, err := checkConfigBase(head, check, check.CompileRows)
	if check.records != nil && (!errors.Is(err, ErrConfigHeadUnavailable) || errors.Is(err, errConfigReplaySaved)) {
		// it came to an end, or the kept one is of no use
		self.client.dropReplay()
	}
	if errors.Is(err, ErrConfigCompileUnavailable) {
		// no acl compile is registered (C-05): this reader cannot judge the base, which withholds it, never a fork
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, err)
	}
	if err != nil {
		return nil, err
	}
	self.client.rememberHead(headSha256, check.Header.GetConfigVersion(), check.baseChain, facts, true)
	self.client.keepDecided(facts.decided)
	self.client.localHead.Store(&configClientLocalHead{version: check.Header.GetConfigVersion(), chain: [sha256.Size]byte(headSha256), head: head})
	return facts, nil
}

// The head a base names: the one this device read last where that is it, else read again.
func (self *ConfigClient) headOfBase(ctx context.Context, base *bridge.ProjectionHeader) (*ConfigHead, error) {
	if base == nil {
		return nil, fmt.Errorf("%w: no base before", ErrConfigHeadUnavailable)
	}
	if local := self.localHead.Load(); local != nil && local.head != nil && local.version == base.GetConfigVersion() && bytes.Equal(local.chain[:], base.GetConfigHeadSha256()) {
		return local.head, nil
	}
	return self.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
}

// How far a start's replay of the head's records has come, for a page that shows it.
type ConfigStartProgress struct {
	// The entries applied so far, and how many there are.
	Done  uint64
	Total uint64
}

// Records how far the start has got, for StartProgress to report.
func (self *ConfigClient) noteStartProgress(done uint64, total uint64) {
	self.startProgress.Store(&ConfigStartProgress{Done: done, Total: total})
}

// The replay under way, nil for none: a start at a base this device hasn't checked before applies every entry of the
// network's log (config_records_replay.go), which takes a while for a long one.
func (self *ConfigClient) StartProgress() *ConfigStartProgress {
	return self.startProgress.Load()
}

// A head this device verified at configVersion, for a base with the digest baseChain; nil for none.
func (self *ConfigClient) verifiedHead(headSha256 []byte, configVersion uint64, baseChain [sha256.Size]byte) *configVerifiedHead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	verified := self.verifiedHeads[[sha256.Size]byte(headSha256)]
	if verified == nil || verified.configVersion != configVersion || verified.baseChain != baseChain {
		return nil
	}
	return verified
}

// Remembers a head this device verified, keeping only those its current and previous bases name once more land.
func (self *ConfigClient) rememberHead(headSha256 []byte, configVersion uint64, baseChain [sha256.Size]byte, facts *ConfigHeadFacts, recoveryKnown bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.verifiedHeads[[sha256.Size]byte(headSha256)] = &configVerifiedHead{
		configVersion:               configVersion,
		baseChain:                   baseChain,
		settings:                    facts.Settings,
		versioningRules:             facts.VersioningRules,
		recoveryBodies:              facts.recoveryBodies,
		recoveryKnown:               recoveryKnown,
		settingsRecordSha256:        bytes.Clone(facts.settingsRecordSha256),
		versioningRulesRecordSha256: bytes.Clone(facts.versioningRulesRecordSha256),
		bridgeBlockRecordSha256:     bytes.Clone(facts.bridgeBlockRecordSha256),
		policySha256:                bytes.Clone(facts.policySha256),
		bridgeAdminSha256:           bytes.Clone(facts.bridgeAdminSha256),
	}
}

// HeadCheckAuthSource's ChainAt: A_version as the log keeps it, false before its retention point or past its pin.
func (self *ConfigClient) ChainAt(version uint64) ([]byte, bool) {
	state := self.State()
	if state == nil {
		return nil, false
	}
	chain, ok := state.chainAt(version)
	if !ok {
		return nil, false
	}
	return bytes.Clone(chain[:]), true
}

// HeadCheckAuthSource's FetchAuth: a follow through through's position. The follower may have applied that position
// while this one waited for it, and then no hint has it follow again where this one fails.
func (self *ConfigClient) FetchAuth(ctx context.Context, through *bridge.AuthPin) error {
	self.noteHint(through.GetVersion())
	err := self.follow(ctx)
	self.followAfterCall(err, self.FollowError() == nil)
	return err
}

// HeadCheckAuthSource's AuthProof: the entries after position after through this device's pin, verbatim, a base as its
// header, which every entry is, at most RetainedEntryByteCount (§6.5, §7.9's retain row). ErrHeadCheckProofNotFound when the log
// keeps no entry from after+1 or the run passes the bound.
func (self *ConfigClient) AuthProof(after uint64) ([][]byte, error) {
	return self.authProofAt(after, nil)
}

// Copies the retained proof after a position, checking the expected snapshot when supplied. It waits for no follow: the
// devices of a team prove the log to each other while its holder answers nothing.
func (self *ConfigClient) authProofAt(after uint64, expected *ConfigState) ([][]byte, error) {
	log := self.configLog.Load()
	if log == nil {
		return nil, ErrHeadCheckProofNotFound
	}
	state := log.State()
	if expected != nil && state != expected {
		return nil, ErrHeadCheckProofNotFound
	}
	entries := [][]byte{}
	byteCount := 0
	next := after + 1
	for _, kept := range log.keptEntries() {
		if kept.n < next || state.n < kept.n {
			continue
		}
		byteCount += len(kept.entryBytes)
		if kept.n != next || self.settings.RetainedEntryByteCount < byteCount {
			return nil, ErrHeadCheckProofNotFound
		}
		entries = append(entries, bytes.Clone(kept.entryBytes))
		next += 1
	}
	if next <= state.n {
		return nil, ErrHeadCheckProofNotFound
	}
	return entries, nil
}

// HeadCheckAuthSource's VerifyAuthProof: the entries chain from this device's A_n, each at the next position, to
// through, and each statement's signature verifies under the signer this device's state names. It applies nothing.
// A base's rows and head, and a statement's rule at its own position, are not judged here: a proof shows the chain
// went on, and FetchAuth's follow judges every entry.
func (self *ConfigClient) VerifyAuthProof(ctx context.Context, entries [][]byte, through *bridge.AuthPin) error {
	return verifyConfigAuthProofAt(self.State(), entries, through)
}

// Checks the chain and statement signatures from the given snapshot through the target pin.
func verifyConfigAuthProofAt(state *ConfigState, entries [][]byte, through *bridge.AuthPin) error {
	if state == nil || len(entries) == 0 || through == nil {
		return ErrHeadCheckProofInvalid
	}
	chain := state.chain
	n := state.n
	for _, entryBytes := range entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return ErrHeadCheckProofInvalid
		}
		if entry.GetN() != n+1 || !bytes.Equal(entry.GetPrevChain(), chain[:]) || !bytes.Equal(entry.GetNetworkId(), state.networkId.Bytes()) {
			return ErrHeadCheckProofInvalid
		}
		next, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		if err != nil {
			return ErrHeadCheckProofInvalid
		}
		if entry.GetKind() == bridge.AuthEntryKindStatement {
			signed := &bridge.Signed{}
			if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
				return ErrHeadCheckProofInvalid
			}
			purpose, ok := ConfigStatementPurpose(bridge.SignedType(signed.GetType()))
			if !ok {
				return ErrHeadCheckProofInvalid
			}
			if _, err := state.verifySigner(signed, purpose, bridge.SignedType(signed.GetType()), entry.GetTimeMs()); err != nil {
				return ErrHeadCheckProofInvalid
			}
		}
		chain, n = next, entry.GetN()
	}
	if n != through.GetVersion() || !bytes.Equal(chain[:], through.GetChain()) {
		return ErrHeadCheckProofInvalid
	}
	return nil
}

// The most of one projection page this device reads. Our servers put up to 4 MiB of entries and bases' rows on a page
// (ConfigSequencerSettings.ReadPageByteCount), or one entry with 4 MiB of rows, a third more in base64: under the bound of
// other answers a device that was away for some weeks, or joins, could never read the log again.
const configProjectionReplyMaxByteCount = 8 * 1024 * 1024

// GET /network/config/projection?after= (§7.9's read row; plan-TEAM-genesis-custody #3): the entries after a position,
// with their bases' rows and, from 0, the Signed Genesis. 503 while entry 1 exists without its genesis. A removed
// client's 401 that carries its removal is a *ConfigRemovedError.
func (self *SidecarApi) GetConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	route := "GET /network/config/projection"
	query := url.Values{"after": []string{strconv.FormatUint(after, 10)}}
	reply := &sidecarConfigProjectionReply{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:                route,
		operation:            "config_projection",
		method:               "GET",
		url:                  self.settings.ApiUrl + "/network/config/projection?" + query.Encode(),
		bearer:               true,
		responseMaxByteCount: configProjectionReplyMaxByteCount,
		refusal: func(status int, body []byte) error {
			return configRemovedRefusal(route, status, body)
		},
	}, nil, reply)
	if err != nil {
		return nil, err
	}
	projection := &ConfigProjection{SignedGenesis: reply.Genesis, Entries: reply.Entries, Rows: reply.Rows, More: reply.More}
	if reply.Tip != nil {
		if reply.Tip.N == 0 || len(reply.Tip.Chain) != sha256.Size {
			return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
		}
		projection.Tip = &bridge.AuthPin{Version: reply.Tip.N, Chain: reply.Tip.Chain}
	}
	return projection, nil
}

// ConfigProjectionReader over SidecarApi.
func (self *SidecarApi) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return self.GetConfigProjection(ctx, after)
}

// GET /network/config/projection's answer (sidecartest/fake_api_config.go answers alike).
type sidecarConfigProjectionReply struct {
	Genesis []byte                 `json:"genesis,omitempty"`
	Entries [][]byte               `json:"entries"`
	Rows    [][]byte               `json:"rows"`
	Tip     *sidecarConfigPinReply `json:"tip,omitempty"`
	More    bool                   `json:"more"`
}
