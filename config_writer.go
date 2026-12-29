// ConfigWriter (TEAM-M2-09): a config writer's side of §7.9's log, on an AdminSet member's member device that is not
// read_only. It saves config heads to the config repo's file-mode main ref and publishes the base that names each, as
// DESIGN-DETAILS 5.2.4's WriterPublishBase says:
//
//	fold     folded_through is the previous base's, or the tip when folding, and always the tip once the tail would
//	         pass 4,096 entries, or where the network's mail waits for its tag:mail indexers' rules, which a base writes
//	         over the mail repos its fold holds (configMailIndexersWait), turning mail on publishing one where they wait
//	         (FoldForMailIndexers), or where an audit opt-in stands that the previous fold lacks, which a document's audit
//	         block reaches nothing without (configAuditOptInUnfolded); a fold saves a head holding the entries in (the
//	         previous fold, the tip] as records, BASE entries included. A policy's save folds too where a member or a role
//	         changed since the previous fold, since a rule that names somebody compiles over the members at the fold. A
//	         head that turns team_roles on always folds through the tip its base is signed at (headTurnsTeamRolesOn)
//	compile  rows = compile(head, L(folded_through)), L the previous base's rows when the fold did not move, else this
//	         device's state at folded_through, the open proposals and the replay ring with it
//	verdicts tail_verdicts carries this device's own verdict at every tail position, which it held as a reader
//	shrinks  shrunk_repo_ids the repos whose key holders the base's own change shrinks, from the tip's state and the
//	         one the base gives, at this device's clock, computed again at every re-sign (QD-746)
//	publish  POST /network/config/projection {Signed ProjectionHeader, rows, config_pushes}; on 409 the device catches
//	         up and re-signs at the new tip, keeping its fold and its compile while folded_through stays within 1,024
//	         of the tip and no other base landed, so a stream of statements never starves it; a base that landed
//	         meanwhile replans from its rows, so no stale compile is signed. A tip that moved while the base was
//	         planned, before its edit and any push, or between the plan and its signing, is the same race seen first
//	         here, and is caught up the same way: a plan is signed only at the tip it was made or kept at. Where
//	         another writer's base already names this publish's head, or one pushed past it, folded as far, the
//	         publish lands at that base
//
// The fold loop (run) folds once the oldest unfolded statement or tick is 1,024 positions behind the tip or 24 h old,
// at once at a start after being offline, after a random delay of up to 10 min that another base cancels. A config
// head with no base, saved by a writer that never published, shows as pending, and after 10 min this writer publishes
// its base, as any config writer may.
//
// SaveHead is the path every other change to the config repo goes through: §17's bridge files edit the head, which
// saves with the fold where it is and lands as a base.
//
// A head that holds no bridge block, an older network's or one bootstrapped before the bridge shipped, gets the
// network's first from this writer's next head, whatever saves it, and a block whose signer no longer stands is signed
// again there, through BridgeBlock, whichever head and bases carried it since (§17.4's first block row; QD-1205).
// SaveBridgeBlock saves a head for that alone, as a revocation's own flow does on the device that made it, so the
// re-sign comes at once even where no other save follows, as in ur daemon, whose one writer saves only what a person
// confirmed (ConfigClient.ConfirmedWriter).
//
// The network's K_sock goes the same way (§9.4; socket_key_rotate.go), where this device's member may change the access
// policy: made in this writer's next head where the network has none, rotated once a key holder's departure makes that
// due, and its previous key cleared in the first head past the overlap. SaveBridgeBlock saves a head for a due rotation
// alone too, so a member's or a member device's removal rotates it at once.
//
// It signs heads, bases and that block only; statements are CORE's acts (C-01). The clock, the delay's randomness and
// the block's draw come through ConfigWriterSettings, so a test steers all three. Every leg, no connect type. Safe for
// concurrent use; one publish runs at a time.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	// This device writes no config head at the newest state: not a config writer, an ephemeral sidecar, or a log
	// that stopped at a fork.
	ErrConfigWriterNotWriter = errors.New("config writer: not a config writer here")
	// The config repo's ref moved since the head was read: read it again and save on top.
	ErrConfigHeadConflict = errors.New("config head conflict")
	// The base did not land within ConfigWriterSettings.PublishAttemptCount attempts: the tip kept moving while it was
	// planned or at api, or api kept finding other shrinks at its time than this device's clock gave (QD-746). It wraps
	// the last attempt's ErrConfigTipMoved.
	ErrConfigWriterGaveUp = errors.New("config writer: the tip kept moving")
	// The role that signs a record of this save was taken between the save's push and its base, so no base carries the
	// record. Its text, and what follows it, is the person's own.
	ErrConfigWriterRoleChanged = errors.New("your role changed while this was being saved")
	// A base would keep both the newest base's fold and its head: it says nothing new, so none is published.
	ErrConfigWriterNothing = errors.New("config writer: nothing new to publish")
)

// The points a fault schedule holds a writer at (§22.8), keyed by the network id. The plan's: after the plan read the
// config head and before it judges under the follow lock whether the log moved since it took its state, so an entry
// applied there moves the tip under the plan. The signing's: after a plan was made or kept and before signBase judges
// under the follow lock whether the log moved past the tip the plan was made or kept at, so an entry applied there, a
// base above all, moves the tip between the plan and its signing.
const (
	configWriterBarrierPlanTip = "config_writer.plan.tip"
	configWriterBarrierSignTip = "config_writer.sign.tip"
)

// A head push signed and not yet sent: what a base names and carries before its head lands (plan-TEAM-api-config-head-
// reach #2, #4).
type ConfigHeadPush struct {
	// A native writer holds the sealed request, including any parts and receipts, until commit.
	deliver func(ctx context.Context, networkId Id, repoId Id) error
	Head    *ConfigHead
	// The ref's version after the push, and its chain value C_v, which a base names as config_head_sha256.
	Version uint64
	Chain   [sha256.Size]byte
	// The Signed EvsPush, which a base's config_pushes carries.
	SignedPush []byte
	// The push's one-part payload, which the commit posts beside SignedPush: EvsClient's config kind fills it
	// (evs_config_push.go); nil for a ref that keeps its own.
	Payload []byte
}

// A confirmed edit compares the signed parent with the exact head it previewed.
func (self *ConfigHeadPush) extends(version uint64, chain [sha256.Size]byte) bool {
	signed, statement := &bridge.Signed{}, &protocol.EvsPush{}
	return self != nil && self.Version == version+1 && proto.Unmarshal(self.SignedPush, signed) == nil &&
		signed.GetType() == uint32(bridge.SignedType_SIGNED_EVS_PUSH) && proto.Unmarshal(signed.GetBody(), statement) == nil &&
		statement.GetBaseVersion() == version && bytes.Equal(statement.GetBaseChain(), chain[:])
}

// The current verified main-ref head, including a pending head that no base names yet.
type ConfigHeadTipReader interface {
	// A nil head at version 0 before the first push.
	CurrentConfigHead(ctx context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error)
}

// A verified config ref position. A native EVS reader also reports whether the host that
// answered its fresh read enforces the signed exact-head flag.
type ConfigHeadTip struct {
	Head              *ConfigHead
	Version           uint64
	Chain             [sha256.Size]byte
	SupportsExactHead bool
	// the newest base's head, what Head holds as it is there instead of as it was pushed, and what others changed since
	// (configHeadsInForce)
	published *ConfigHead
	leftOut   []*ConfigLeftOutRecord
	pending   []*ConfigLeftOutRecord
}

// A host can supply an exact ref only for explicitly confirmed ACL edits. The ordinary
// follower keeps its existing head reader and never runs its periodic writer on this ref.
type ConfirmedAclConfigRefProvider interface {
	ConfirmedAclConfigRef() ConfigHeadRef
}

// The config repo's file-mode main ref as a writer saves heads to it (§11.8).
type ConfigHeadRef interface {
	ConfigHeadTipReader
	// Signs, and does not send, the push that makes head the ref's version after version: its Signed EvsPush and the
	// chain value it gives.
	PrepareConfigHead(ctx context.Context, head *ConfigHead, version uint64) (*ConfigHeadPush, error)
	// Sends a prepared push: ErrConfigHeadConflict when the ref moved since. A push already applied is success.
	CommitConfigHead(ctx context.Context, push *ConfigHeadPush) error
	// The Signed EvsPush of each version in (after, through], oldest first, which a base adding them carries.
	ConfigHeadPushes(ctx context.Context, after uint64, through uint64) ([][]byte, error)
}

// One base as POST /network/config/projection takes it.
type ConfigBasePublish struct {
	SignedHeader []byte
	Rows         []byte
	// The Signed Genesis, base 1's alone (plan-TEAM-genesis-custody #2).
	Genesis []byte
	// The Signed EvsPush of each config version the base adds (plan-TEAM-api-config-head-reach).
	ConfigPushes [][]byte
}

// Where a config writer publishes bases: SidecarApi.PostConfigProjection, or a test's fake api. ErrConfigTipMoved for
// api's 409, after which the writer re-signs; an ErrConfigRefused for its 403.
type ConfigBasePublisher interface {
	PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error)
}

// Signs a record or base by this device's identity key: Sidecar.Sign with no agent.
type ConfigSignFunction func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error)

// Tunables of a ConfigWriter. §7.9's 4,096-entry tail cap is a protocol constant, not these.
type ConfigWriterSettings struct {
	// §7.9's fold row: fold once the oldest unfolded statement or tick is this many positions behind the tip, 1,024,
	// or this old, 24 h.
	FoldEntryCount int
	FoldAge        time.Duration
	// The most a due fold waits before publishing, a random fraction of it, so two writers rarely race: 10 min.
	// Another base landing meanwhile cancels it. Non-positive publishes at once.
	FoldDelayMax time.Duration
	// A head saved with no base past this long is published by this writer (§7.9's state row): 10 min.
	PendingHeadTimeout time.Duration
	// How often the loop looks again with nothing landing: 1 min, so a pending head and a fold due by age are seen
	// within it.
	CheckInterval time.Duration
	// How many times one publish plans and signs a base, again after each tip that moved, at api's 409 or while the
	// base was planned, before it gives up until the next pass: 16. Non-positive makes one attempt.
	PublishAttemptCount int
	// How long one publish may take: 60 s.
	PublishTimeout time.Duration
	// How many times SaveBridgeBlock tries: 4. A try after another writer's head landed at the ref first reads the head
	// that landed, so one that leaves the block nothing to do ends it. Non-positive tries once.
	BridgeBlockAttemptCount int
	// How long SaveBridgeBlock waits before trying again after an answer that refuses nothing (a 429 or 503 from gkm or
	// evs) or gkm's wait: 2 s, the time a gate takes to load the revocation its hint names. Non-positive tries again at
	// once.
	BridgeBlockRetryWait time.Duration
	// How long a save or a base that somebody waits for asks again while BeforeBase holds it (ErrConfigBaseMovedOwed), and
	// how long it waits between: 90 s, past MovedAgainSaveHold and the looks at the store about it, and 5 s. A head it
	// pushed before the hold keeps its place, and the writer is free for other saves between the tries. None of it counts
	// against the bound of a request that asks, the daemon's 30 s (pauseRequest). Non-positive HeldBaseWait answers the
	// hold at once. A base past the network's one a minute (§7.9) waits the time that api named, within HeldBaseWait too:
	// a person who changes two things in a minute has both.
	HeldBaseWait      time.Duration
	HeldBaseRetryWait time.Duration
	// How long a revocation's answer waits for its own SaveBridgeBlock (Sidecar.saveBridgeBlockAfter), which goes on
	// after that: 10 s, past the time a save takes with its gates a hint behind. Non-positive waits for none of it.
	RevocationAnswerWait time.Duration
	// The fold delay's randomness, a fraction in [0, 1). Nil is crypto/rand.
	Random func() float64
	// The first bridge block's draw (ConfigWriterArgs.BridgeBlock). Nil is crypto/rand's reader.
	BridgeBlockRandom io.Reader
	// K_sock's overlap and when a rotation is due (§9.4). Nil is DefaultSocketKeyRingSettings.
	SocketKeyRing *SocketKeyRingSettings
	// The clock; nil is real time.
	Clock Clock
	// Ids only (I-13). Nil is the leg's default.
	Log Logger
}

// §7.9's values.
func DefaultConfigWriterSettings() *ConfigWriterSettings {
	return &ConfigWriterSettings{
		FoldEntryCount:          1024,
		FoldAge:                 24 * time.Hour,
		FoldDelayMax:            10 * time.Minute,
		PendingHeadTimeout:      10 * time.Minute,
		CheckInterval:           time.Minute,
		PublishAttemptCount:     16,
		PublishTimeout:          60 * time.Second,
		BridgeBlockAttemptCount: 4,
		BridgeBlockRetryWait:    2 * time.Second,
		HeldBaseWait:            90 * time.Second,
		HeldBaseRetryWait:       5 * time.Second,
		SocketKeyRing:           DefaultSocketKeyRingSettings(),
		RevocationAnswerWait:    10 * time.Second,
	}
}

// The bridge ledger's fold a writer's plan calls (FoldBridgeLedger, DESIGN-DETAILS 12.2.3): the ledger files of a head
// folded through foldedThrough from previous, the head being extended, and state, the writer's tip, with entryTimeMs
// answering the entries the fold holds. It answers the fold reached, which a body the writer could not open can hold
// below the one asked. BridgeBodyJudge.Fold is one.
type ConfigBridgeFold func(previous *ConfigHead, state *ConfigState, foldedThrough uint64, entryTimeMs func(n uint64) (int64, bool)) (*BridgeLedgerFold, error)

// The network's bridge block on a head a writer's plan is about to save (§17.4's first block row; QD-1205): head with
// the network's first block drawn with random where it holds none, or with the block every reader of state's newest
// base holds signed again where head carries its record and that record's signer no longer stands, each signed by sign
// and only where readers at state take sign's block; head itself otherwise. WithBridgeBlock is one.
type ConfigBridgeBlock func(state *ConfigState, head *ConfigHead, sign ConfigSignFunction, random io.Reader) (*ConfigHead, error)

// What a ConfigWriter runs on.
type ConfigWriterArgs struct {
	// This device, which signs heads and bases.
	SidecarId Id
	Sign      ConfigSignFunction
	// The verified state the writer stands on, which it catches up after a 409.
	Client    *ConfigClient
	Heads     ConfigHeadRef
	Publisher ConfigBasePublisher
	Settings  *ConfigWriterSettings
	// The bridge ledger's fold. Nil folds no bridge statement: a fold stops below the first one, or keeps the previous
	// fold where §7.9's fold rule does not allow that, so no head this writer saves misses its ledger.
	BridgeFold ConfigBridgeFold
	// The bridge ledger's fold for one plan, asked at the state the plan stands on, in BridgeFold's place: a writer's
	// read of gkm, which that fold freezes an unformed body by (BridgeBodyJudge.FormedThrough), syncs a group, which can
	// wait on the config log, so it is made here, before the plan holds the log. Nil takes BridgeFold.
	BridgeFoldFor func(ctx context.Context, state *ConfigState) ConfigBridgeFold
	// The bridge block this writer's next head draws where a head holds none, or signs again where its signer no longer
	// stands, which the follower's writers take (WithBridgeBlock). Nil does neither: no writer runs on the ios_extension
	// legs, which link no block draw, and a network's block then waits for a writer that has one.
	BridgeBlock ConfigBridgeBlock
	// Asked before each plan of a base at the state it is planned at, an error holding the base: §11.13.1's vouch row
	// has none pass an EvsMoved a device that is gone signed, before another signs it again. own is true for a base the
	// fold loop publishes with nobody asking. Nil holds none.
	BeforeBase func(ctx context.Context, state *ConfigState, own bool) error
}

// One device's config writer.
type ConfigWriter struct {
	args     *ConfigWriterArgs
	settings *ConfigWriterSettings
	clock    Clock
	log      Logger
	random   func() float64

	ctx    context.Context
	cancel context.CancelFunc

	// one publish at a time
	publishLock sync.Mutex
	// a base landing, which cancels a fold's delay
	baseLanded chan struct{}
	// an entry landing, which may make a fold due
	entryLanded    chan struct{}
	removeCallback func()
	// closed once the fold loop has returned; a writer newConfigWriter makes alone runs none, and it stays open
	runDone chan struct{}
	// configHeadRecordsRefused; a test of what readers do with another build's head sets one that refuses nothing
	recordsRefused func(state *ConfigState, head *ConfigHead) ([]*configRefusedRecord, error)
	// checkOwnBase; a test of what readers do with another build's base sets one that takes every base
	ownBaseCheck func(log *ConfigLog, state *ConfigState, header *bridge.ProjectionHeader, plan *configWriterPlan) error

	stateLock sync.Mutex
	// the newest head the store held with no base naming it, and since when this writer saw it
	pendingVersion uint64
	pendingSince   time.Time
	// the base past which this writer left the next one to the device of somebody else, and its member's rights then
	// (leave); 0 for none
	leftBase   uint64
	leftRights MemberRights
}

// A writer on args, its fold loop started; a device that is no config writer runs it idle until it becomes one.
func NewConfigWriter(ctx context.Context, args *ConfigWriterArgs) (*ConfigWriter, error) {
	if args == nil || args.Client == nil || args.Heads == nil || args.Publisher == nil || args.Sign == nil {
		return nil, errors.New("config writer: missing args")
	}
	self := newConfigWriter(ctx, args)
	args.Client.writer.Store(self)
	self.start()
	return self, nil
}

// Starts the fold loop, which ends with Close.
func (self *ConfigWriter) start() {
	self.removeCallback = self.args.Client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		if entry.Kind == bridge.AuthEntryKindBase {
			configSignal(self.baseLanded)
		}
		configSignal(self.entryLanded)
	})
	go self.run()
}

// A writer whose fold loop isn't started, as BootstrapNetwork and tests take it.
func newConfigWriter(ctx context.Context, args *ConfigWriterArgs) *ConfigWriter {
	settings := args.Settings
	if settings == nil {
		settings = DefaultConfigWriterSettings()
	}
	clock := settings.Clock
	if clock == nil {
		clock = RealClock{}
	}
	random := settings.Random
	if random == nil {
		random = configCryptoFraction
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	writer := &ConfigWriter{
		args:        args,
		settings:    settings,
		clock:       clock,
		log:         loggerOrDefault(settings.Log),
		random:      random,
		ctx:         cancelCtx,
		cancel:      cancel,
		baseLanded:  make(chan struct{}, 1),
		entryLanded: make(chan struct{}, 1),
		runDone:     make(chan struct{}),

		recordsRefused: configHeadRecordsRefused,
	}
	writer.ownBaseCheck = writer.checkOwnBase
	return writer
}

// Stops the fold loop. Safe to call again.
func (self *ConfigWriter) Close() {
	self.cancel()
	if self.removeCallback != nil {
		self.removeCallback()
	}
	self.args.Client.writer.CompareAndSwap(self, nil)
}

// A fraction in [0, 1) from crypto/rand.
func configCryptoFraction() float64 {
	var data [8]byte
	if _, err := cryptorand.Read(data[:]); err != nil {
		return 0
	}
	return float64(binary.BigEndian.Uint64(data[:])>>11) / float64(uint64(1)<<53)
}

// Signals a buffered channel without blocking.
func configSignal(channel chan struct{}) {
	select {
	case channel <- struct{}{}:
	default:
	}
}

// Saves a head edit makes from the current one, the fold where it is, and publishes its base: the path §17's bridge
// files and every other config file a writer changes take. Answers the base's pin.
func (self *ConfigWriter) SaveHead(ctx context.Context, edit func(head *ConfigHead) (*ConfigHead, error)) (*bridge.AuthPin, error) {
	return self.publish(ctx, false, edit, nil)
}

// SaveHead folded through the tip, for an edit that names what the log gained since the newest base's fold, a member who
// just joined: compile judges a head by the rows at its fold. Answers the base's pin.
func (self *ConfigWriter) SaveHeadFolded(ctx context.Context, edit func(head *ConfigHead) (*ConfigHead, error)) (*bridge.AuthPin, error) {
	return self.publish(ctx, true, edit, nil)
}

// Publishes the base that resumes a re-seeded log at its next position (§7.9's site loss row; Sidecar.ReseedNetwork).
// api ends the network's re-seed mode only at that base, so one is due though the log ends at a base with nothing after
// it, as a network at rest leaves it: folded through the tip, it always has something to say. Answers the base's pin.
func (self *ConfigWriter) PublishResumeBase(ctx context.Context) (*bridge.AuthPin, error) {
	return self.publish(ctx, true, nil, nil)
}

// Publishes a base at the tip: folding through it when fold is set or the tail would pass the cap, else keeping the
// previous base's fold, over the store's current head, a pending one included. Answers the base's pin.
func (self *ConfigWriter) PublishBase(ctx context.Context, fold bool) (*bridge.AuthPin, error) {
	return self.publish(ctx, fold, nil, nil)
}

// Saves a head only for the network's bridge block or K_sock, and publishes its base: the block's first drawn where the
// head holds none, or the block every reader holds signed again where its signer no longer stands
// (ConfigWriterArgs.BridgeBlock; QD-1205), and K_sock made where the head holds none or rotated where that is due (§9.4;
// socket_key_rotate.go), as a revocation this device made needs at once (Sidecar.saveBridgeBlockAfter). Nil, with nothing
// saved, where neither needs a head, so it publishes no fold of its own; where no BridgeBlock is installed the block never
// does. A head that waits for its base gets it all the same: a try that was held, refused or cut off after its push leaves
// the block in one, which no reader takes before a base names it, and ur daemon's writer runs no loop that would publish
// it. Up to
// BridgeBlockAttemptCount tries, each bounded by PublishTimeout: another writer's head landing at the ref first is read
// and planned on again at once, and an answer that refuses nothing, gkm's or evs's 429 or 503, or gkm's wait for a
// covering generation or for the log, is tried again after BridgeBlockRetryWait, since right after a revocation their
// gates may not have loaded it yet, which its hint brings. One try at most waits for a log that does not come
// (gkm_pin_wait.go). Answers the base's pin.
func (self *ConfigWriter) SaveBridgeBlock(ctx context.Context) (*bridge.AuthPin, error) {
	return self.publishWhereNeeded(ctx, &configWriterRequest{blockOnly: true})
}

// Publishes a base folded through the tip only where the network's mail waits for its tag:mail indexers' rules
// (configMailIndexersWait), as turning the network's mail on leaves them where the head named tag:mail first
// (Sidecar.foldForMailIndexers): the fold loop would write them only once a fold is due, and ur daemon's writer runs
// none. Nil, with nothing saved, where no rule waits. Tried again as SaveBridgeBlock is. Answers the base's pin.
func (self *ConfigWriter) FoldForMailIndexers(ctx context.Context) (*bridge.AuthPin, error) {
	return self.publishWhereNeeded(ctx, &configWriterRequest{mailIndexersOnly: true})
}

// One publish of request, whose first plan answers ErrConfigWriterNothing where nothing needs it, which this answers
// nil: the tries and waits are SaveBridgeBlock's.
func (self *ConfigWriter) publishWhereNeeded(ctx context.Context, request *configWriterRequest) (*bridge.AuthPin, error) {
	var last error
	for range max(self.settings.BridgeBlockAttemptCount, 1) {
		retryWait := self.settings.BridgeBlockRetryWait
		pin, err := func() (*bridge.AuthPin, error) {
			attemptCtx, cancel := context.WithTimeout(ctx, self.settings.PublishTimeout)
			defer cancel()
			return self.publishRequest(attemptCtx, request)
		}()
		var transient interface{ RefusesNothing() bool }
		switch {
		case err == nil:
			return pin, nil
		case errors.Is(err, ErrConfigWriterNothing):
			return nil, nil
		case errors.Is(err, ErrConfigHeadConflict):
			last = err
			if err := self.args.Client.CatchUp(ctx); err != nil {
				return nil, err
			}
		case errors.As(err, &transient) && transient.RefusesNothing(), errors.Is(err, ErrGkmWait), errors.Is(err, ErrGkmAuthAhead),
			errors.Is(err, ErrConfigBaseMovedOwed), 0 < configBaseLimitedWait(err) && configBaseLimitedWait(err) <= self.settings.HeldBaseWait:
			last = err
			retryWait = max(retryWait, configBaseLimitedWait(err))
			if behind := (*GkmLogBehindError)(nil); errors.As(err, &behind) {
				// this try waited for the log as long as a key call does, so the further ones ask at once
				ctx = withoutGkmPinWait(ctx)
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			func() {
				defer pauseRequest(ctx)()
				select {
				case <-ctx.Done():
				case <-self.clock.After(retryWait):
				}
			}()
			// select takes either of two ready cases at random: a wait that ended as ctx did tries nothing more, so no
			// attempt plans, pushes or signs on the dead context
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		default:
			return nil, err
		}
	}
	return nil, last
}

// What one publish holds across re-signs: its fold, the head it names and the pushes that reach it, and the rows.
type configWriterPlan struct {
	// the base the plan stands on
	previousN     uint64
	foldedThrough uint64
	head          *ConfigHead
	configVersion uint64
	headChain     [sha256.Size]byte
	pushes        [][]byte
	rows          []byte
	threshold     uint32
	// set alone by a plan that renews a share's signer (RenewShareSigner)
	renewal *bridge.ConfigShareRenewal
	// the tip (n, A_n) the plan was made or last kept at, the only one signBase signs it at: its fold, rows and pushes
	// were judged against the newest base there
	tipN     uint64
	tipChain [sha256.Size]byte
	// set alone where another writer's base already names the head an earlier plan of this publish saved or stood on,
	// or one pushed past it, with the fold this plan would publish: that base's (n, A_n), which the publish answers
	landed *bridge.AuthPin
}

// What one publish asks of its plans.
type configWriterRequest struct {
	// fold through the tip, where the fold rule does not already
	fold bool
	// the change the first plan makes to the head, nil for none; a later plan re-reads the head it saved
	edit func(head *ConfigHead) (*ConfigHead, error)
	// the head a confirmed save previewed, which the plan must stand on; nil for whichever is current
	expected *ConfigHeadTip
	// the first plan saves a head only where the bridge block step or K_sock's changes it (SaveBridgeBlock), answering
	// ErrConfigWriterNothing otherwise, whatever the fold would do, unless the head that stands still waits for its base
	blockOnly bool
	// the first plan folds through the tip where a member or a role changed since the previous fold (AclSave)
	members bool
	// the first plan folds only where the network's mail waits for its indexers' rules (FoldForMailIndexers), answering
	// ErrConfigWriterNothing otherwise
	mailIndexersOnly bool
	// the writer's own loop asks, with nobody waiting for the base (ConfigWriterArgs.BeforeBase)
	own bool
}

// One publish as it goes on, from tip to tip and past a hold (publishOn).
type configWriterPublish struct {
	// what is asked still, less what a head that stands already holds
	request *configWriterRequest
	// the newest plan made in full, nil before the first
	plan *configWriterPlan
}

// One publish (DESIGN-DETAILS 5.2.4's WriterPublishBase), planned and signed at each new tip up to PublishAttemptCount
// times (publishRequest). Held by BeforeBase, it asks again each HeldBaseRetryWait for up to HeldBaseWait, with the head
// it pushed already kept as its own, and answers the hold where that is over, or ctx or the writer ends first. Refused
// as past the network's bases a minute, it asks again when api says, in the same way, and answers a refusal that would
// last longer, as the day's, at once.
func (self *ConfigWriter) publish(ctx context.Context, fold bool, edit func(head *ConfigHead) (*ConfigHead, error), expected *ConfigHeadTip) (*bridge.AuthPin, error) {
	publishing := &configWriterPublish{request: &configWriterRequest{fold: fold, edit: edit, expected: expected}}
	waitEnd := self.clock.Now().Add(self.settings.HeldBaseWait)
	for {
		pin, err := self.publishOn(ctx, publishing)
		wait := configBaseLimitedWait(err)
		if errors.Is(err, ErrConfigBaseMovedOwed) {
			wait = self.settings.HeldBaseRetryWait
		}
		if now := self.clock.Now(); wait <= 0 || !now.Before(waitEnd) || waitEnd.Before(now.Add(wait)) && !errors.Is(err, ErrConfigBaseMovedOwed) {
			return pin, err
		}
		func() {
			defer pauseRequest(ctx)()
			select {
			case <-ctx.Done():
			case <-self.ctx.Done():
			case <-self.clock.After(wait):
			}
		}()
		if self.ctx.Err() != nil {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %w", err, ctx.Err())
		}
	}
}

// How long api asks to wait before it takes another base of the network, where err is that refusal, else 0. The refusal
// takes nothing: the head that the base names stands, and the plan is made again where its tip moved meanwhile.
func configBaseLimitedWait(err error) time.Duration {
	limited := (*SidecarApiError)(nil)
	if !errors.As(err, &limited) || limited.Route != sidecarApiConfigBaseRoute || limited.Status != http.StatusTooManyRequests {
		return 0
	}
	return time.Duration(limited.RetryAfterMs) * time.Millisecond
}

// The publish request asks for, planned and signed at each new tip up to PublishAttemptCount times. The tip moves under
// a base four ways, which it treats alike: api answers 409 to the base signed; the log applies an entry while the plan
// reads the config head, which plan answers ErrConfigTipMoved before the request's edit, its block and any push; evs
// answers the plan's push 412 GATE_CLOSED, a shrink landed that the plan's state did not hold, and commits nothing
// (11.8's rebuild row); or the log applies one between the plan and its signing, which signBase answers
// ErrConfigTipMoved rather than sign a plan judged against a base no longer the newest. Each way the writer catches up
// and plans again at the new tip, where a confirmed save's own check answers ErrAclSaveStale if its state moved: a
// plan made in full is kept, its fold and compile, where plan keeps one, and an edit or a block not yet made is made
// there; past the bound it gives up with the last moved tip. Where another writer's base already names the head a
// plan of this publish saved or stood on, or one pushed past it, folded as far as the next plan would, nothing is left
// to publish, and the publish answers that base.
func (self *ConfigWriter) publishRequest(ctx context.Context, request *configWriterRequest) (*bridge.AuthPin, error) {
	return self.publishOn(ctx, &configWriterPublish{request: request})
}

// publishRequest from where publishing stands, which it leaves for a later call to go on from.
func (self *ConfigWriter) publishOn(ctx context.Context, publishing *configWriterPublish) (*bridge.AuthPin, error) {
	self.publishLock.Lock()
	defer self.publishLock.Unlock()
	// one attempt, which leaves plan and request as they were where its plan fails: a confirmed save whose push landed
	// keeps requiring that push's head when it plans again (plan's expected rule), and an edit or a block is made once
	attempt := func() (*bridge.AuthPin, error) {
		plan, request := publishing.plan, publishing.request
		if state := self.args.Client.State(); state != nil && self.args.BeforeBase != nil {
			if err := func() error {
				defer pauseRequest(ctx)()
				return self.args.BeforeBase(ctx, state, request.own)
			}(); err != nil {
				return nil, err
			}
		}
		next, err := self.plan(ctx, plan, request)
		if err != nil {
			return nil, err
		}
		if next.landed != nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[config]%s the base at %d already names config head %d of this publish's plan or past it", self.args.Client.NetworkId(), next.landed.GetVersion(), plan.configVersion)
			}
			return next.landed, nil
		}
		// the head the first plan saved holds its edit, its block and the fold its members asked for, pushed or found
		// there, never made again
		plan = next
		publishing.plan, publishing.request = next, &configWriterRequest{fold: request.fold, expected: request.expected, own: request.own}
		signedHeader, err := self.signBase(plan)
		if err != nil {
			return nil, err
		}
		pin, err := self.args.Publisher.PublishConfigBase(ctx, &ConfigBasePublish{SignedHeader: signedHeader, Rows: plan.rows, ConfigPushes: plan.pushes})
		if err == nil && self.log.V(1).Enabled() {
			self.log.Infof("[config]%s published a base at %d folding through %d", self.args.Client.NetworkId(), pin.GetVersion(), plan.foldedThrough)
		}
		return pin, err
	}
	var moved error
	for range max(self.settings.PublishAttemptCount, 1) {
		pin, err := attempt()
		if err == nil {
			if _, err := self.args.Client.WaitFor(ctx, pin.GetVersion()); err != nil {
				return pin, err
			}
			return pin, nil
		}
		if !errors.Is(err, ErrConfigTipMoved) {
			return nil, err
		}
		if self.log.V(1).Enabled() {
			self.log.Infof("[config]%s the tip moved under a base: %v", self.args.Client.NetworkId(), err)
		}
		moved = err
		// catch up and plan again at the new tip
		if err := self.args.Client.CatchUp(ctx); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrConfigWriterGaveUp, moved)
}

// The plan for a base at the client's tip, which it records as the tip the plan was made or kept at. A plan from the
// attempt before is kept, its fold and compile, while no other base landed and its fold stays within FoldEntryCount of
// the tip; else the fold, the head and the rows are planned anew from the newest base. Its own ErrConfigTipMoved only
// where the log applied an entry while the head was read, which it finds before the edit, the block and any push, or
// where evs refused the push at its closed gate, so nothing of this plan stands at the ref.
// ErrConfigWriterNothing where the base would keep the newest base's fold and head;
// but where a plan from the attempt before was made, so this publish's head was pushed or stood on already, the newest
// base naming that head or one pushed past it published it, and the plan answers that base as landed. ErrConfigBaseLeft
// where the base would change what this device's member may not (config_base_changes.go). A plan that turns team_roles on
// is made anew at every tip.
func (self *ConfigWriter) plan(ctx context.Context, previous *configWriterPlan, request *configWriterRequest) (*configWriterPlan, error) {
	fold, edit, expected := request.fold, request.edit, request.expected
	state := self.args.Client.State()
	if state == nil {
		return nil, ErrConfigWriterNotWriter
	}
	// before a kept plan too: a base over a state that a newer entry may have changed is signed by nobody
	if fork := self.args.Client.Fork(); fork != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigWriterNotWriter, fork)
	}
	if err := configCheckBaseWriter(state, self.args.SidecarId); err != nil {
		if previous != nil {
			// the head it pushed stands on the ref, and the next writer publishes what of it readers take
			return nil, fmt.Errorf("%w since this save began, so look whether the change is in force before you save it again: %w",
				ErrConfigWriterNotWriter, err)
		}
		return nil, fmt.Errorf("%w: %w", ErrConfigWriterNotWriter, err)
	}
	base := state.Base()
	if base == nil {
		return nil, fmt.Errorf("%w: no base yet, which BootstrapNetwork publishes", ErrConfigWriterNotWriter)
	}
	kept := previous != nil
	if previous != nil {
		// the head an attempt before pushed was judged at that attempt's tip. Where a signer's role went since, a record
		// this device signed ends the publish, whose change would not be in force, and another's is left out anew below
		refused, err := self.recordsRefused(state, previous.head)
		if err != nil {
			return nil, err
		}
		if err := configOwnRecordRefused(refused, self.args.SidecarId); err != nil {
			return nil, err
		}
		kept = len(refused) == 0
		if previous.foldedThrough != state.n {
			turnsOn, err := state.headTurnsTeamRolesOn(previous.head)
			if err != nil {
				return nil, err
			}
			kept = kept && !turnsOn
		}
	}
	if kept && previous.previousN == base.GetVersion() && state.n-previous.foldedThrough <= uint64(max(self.settings.FoldEntryCount, 1)) &&
		state.n-previous.foldedThrough <= configTailMax {
		// kept, the same plan, at this tip, which signBase signs it at, past entries the tail's verdicts carry; the
		// plan is this publish's alone, under publishLock. It ends where its head changes what this device's member
		// might change when it was planned, and may not now
		if err := configCheckHeadChanges(state, self.args.SidecarId, previous.head); err != nil {
			return nil, configOwnChangeRefused(err)
		}
		previous.tipN, previous.tipChain = state.n, state.chain
		return previous, nil
	}

	head, version, chain, err := self.args.Heads.CurrentConfigHead(ctx)
	if err != nil {
		return nil, err
	}
	if head == nil || version < base.GetConfigVersion() {
		return nil, fmt.Errorf("%w: the config repo holds version %d, below the newest base's %d", ErrConfigHeadConflict, version, base.GetConfigVersion())
	}
	if expected != nil {
		requiredVersion, requiredChain := expected.Version, expected.Chain
		if previous != nil {
			// The approved push already landed. Re-sign only for its result.
			requiredVersion, requiredChain = previous.configVersion, previous.headChain
		}
		if version != requiredVersion || chain != requiredChain {
			return nil, fmt.Errorf("%w: the confirmed config head moved", ErrConfigHeadConflict)
		}
	}

	// what stands at the ref, which the next push extends and is compared with, and what of it a base may name
	pushed := head
	if head, err = self.headOnLog(ctx, state, head, version); err != nil {
		return nil, err
	}

	// the fold and the records it adds, read under the client's follow lock: the log's kept entries are its follower's.
	// A bridge statement unfolded at the tip folds through it, so a filing stays unfolded across a base only when it
	// lands between this head's writing and the base's acceptance (DESIGN-DETAILS 12.2.3's writer rule)
	foldedThrough := base.GetFoldedThrough()
	if !fold {
		if fold, err = configMailIndexersWait(head, state); err != nil {
			return nil, err
		}
		if request.mailIndexersOnly && !fold {
			return nil, ErrConfigWriterNothing
		}
	}
	if fold || configTailMax < state.n-foldedThrough || state.Bridge().Len() != 0 {
		foldedThrough = state.n
	}
	foldedThrough = max(foldedThrough, head.FoldedThrough())
	if base.GetFoldedThrough() < foldedThrough && foldedThrough < base.GetVersion() {
		// the head was saved with a fold, and a base that doesn't name it landed past that fold: a base folds as far as the
		// one before it did, or at least through that one
		foldedThrough = state.n
	}
	var records []ConfigFoldRecord
	var compileRows *ConfigCompileRows
	var ledgerFold *BridgeLedgerFold
	// the newest base's rows, which a base by a member who may not change the policy is compared with
	mayChangePolicy := configBaseMayChange(state, self.args.SidecarId, configPolicySigns)
	var before *bridge.ProjectionRows
	var beforeAcl *protocol.AclRows
	var socketKey *socketKeyRotation
	foldBridge := self.args.BridgeFold
	if self.args.BridgeFoldFor != nil {
		foldBridge = self.args.BridgeFoldFor(ctx, state)
	}
	testHookBarrier(configWriterBarrierPlanTip, state.NetworkId().String())
	err = func() error {
		self.args.Client.followLock.Lock()
		defer self.args.Client.followLock.Unlock()
		log := self.args.Client.configLog.Load()
		if log == nil || log.State().n != state.n {
			// publish catches up and plans again, as after api's 409
			return fmt.Errorf("%w: the log moved past %d while the base was planned", ErrConfigTipMoved, state.n)
		}
		if fork := self.args.Client.Fork(); fork != nil {
			return fmt.Errorf("%w: %w", ErrConfigWriterNotWriter, fork)
		}
		if request.members && foldedThrough < state.n {
			moved, err := log.membersMovedSince(state, foldedThrough)
			if err != nil {
				return err
			}
			if _, kept := log.keptForFold(head.FoldedThrough()+1, state.n); moved && kept {
				foldedThrough = state.n
			} else if moved {
				self.log.Warningf("[config]%s a policy is saved over the members at %d: the entries through %d are not all kept", state.NetworkId(), foldedThrough, state.n)
			}
		}
		if unfolded, err := configAuditOptInUnfolded(log, state, foldedThrough); err != nil {
			return err
		} else if unfolded {
			foldedThrough = state.n
		}
		// the ledger at the fold, which can stop it below a body this writer could not open
		if head.FoldedThrough() < foldedThrough {
			var err error
			if ledgerFold, err = self.bridgeFold(foldBridge, head, state, foldedThrough, log.EntryTimeMs); err != nil {
				return err
			}
			foldedThrough = ledgerFold.FoldedThrough
		}
		known := false
		records, known = log.foldedRecords(head.FoldedThrough()+1, foldedThrough)
		if !known {
			return fmt.Errorf("the entries through %d are not all kept", foldedThrough)
		}
		var err error
		if compileRows, err = log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: foldedThrough}); err != nil {
			return err
		}
		if !mayChangePolicy {
			before, beforeAcl, err = log.newestBaseRows(state)
			return err
		}
		if socketKey, err = self.args.Client.socketKeyRotation(state, head, self.clock.Now(), self.socketKeySettings()); err != nil {
			// a file nobody can read keeps no other change from its head: a save of socket/key itself mends it
			self.log.Warningf("[config]%s whether K_sock is due to rotate is not known: %v", state.NetworkId(), err)
			socketKey = nil
		}
		return nil
	}()
	if err != nil {
		return nil, err
	}

	// the head: the current one, its records those in force, with the edit, the network's bridge block where it holds
	// none or its signer no longer stands, K_sock where it holds none or its rotation is due, the bridge ledger and the
	// fold, saved when any changes it
	inForce, err := newConfigHeadsInForce(ctx, self.args.Client.args.Heads, self.args.Heads, state, self.args.SidecarId, head, version, self.recordsRefused)
	if err != nil {
		return nil, err
	}
	next, leftOut := inForce.head, inForce.leftOut
	if previous != nil && slices.ContainsFunc(leftOut, func(record *ConfigLeftOutRecord) bool {
		return record.ConfigVersion == previous.configVersion && record.SignerId == self.args.SidecarId
	}) {
		// what this publish itself pushed, whose edit isn't made again
		return nil, configOwnChangeRefused(ErrConfigBaseChange)
	}
	if edit != nil {
		if next, err = edit(next); err != nil {
			return nil, err
		}
	}
	if foldedThrough != state.n {
		turnsOn, err := state.headTurnsTeamRolesOn(next)
		if err != nil {
			return nil, err
		}
		if turnsOn && fold {
			return nil, fmt.Errorf("a base that turns team_roles on folds through the tip at %d, and this device can fold no further than %d", state.n, foldedThrough)
		}
		if turnsOn {
			// nothing is saved yet, so it is planned again with the fold it needs
			folding := *request
			folding.fold = true
			return self.plan(ctx, previous, &folding)
		}
	}
	edited := next
	if self.args.BridgeBlock != nil {
		if next, err = self.args.BridgeBlock(state, next, self.args.Sign, self.settings.BridgeBlockRandom); err != nil {
			return nil, err
		}
	}
	// an edit that writes socket/key itself stands as it is, and a confirmed save whose push landed changes nothing more
	settlesSocketKey := false
	if next.sameFile(head, ConfigHeadSocketKeyPath) && (expected == nil || previous == nil) {
		if next, settlesSocketKey, err = socketKey.step(state, self.args.SidecarId, next, self.clock.Now()); err != nil {
			return nil, err
		}
	}
	if request.blockOnly && configHeadsEqual(next, edited) && version == base.GetConfigVersion() {
		// neither needs a head, and the newest base names the one that stands: the save asked for one only for them. A
		// head past it may hold the block or the key of a try that was held, refused or cut off before its base
		return nil, ErrConfigWriterNothing
	}
	if ledgerFold != nil {
		if next, err = ledgerFold.Apply(next); err != nil {
			return nil, err
		}
	}
	if next, err = next.WithFold(records, foldedThrough); err != nil {
		return nil, err
	}
	headChanged := !configHeadsEqual(next, pushed)
	var rows []byte
	if headChanged && settlesSocketKey {
		// the first head past a rotation's overlap clears the previous key, and none is saved for that alone (§9.4)
		if next, err = socketKey.settle(next, self.clock.Now(), self.socketKeySettings()); err != nil {
			return nil, err
		}
	}
	if headChanged && previous != nil && expected != nil {
		return nil, fmt.Errorf("%w: publication now requires a further config head edit", ErrConfigHeadConflict)
	}
	if headChanged || foldedThrough != base.GetFoldedThrough() || version != base.GetConfigVersion() {
		// Refuse, before preparing a new head or publishing a pending one, a head turning implicit_tag_owners on whose
		// tags file is not the inventory its settings seal, which the compile would refuse (acl_compile_implicit_tags.go)
		settings, _, err := next.ServiceSettings()
		if err != nil {
			return nil, err
		}
		if err := configCheckImplicitTagSeal(next, settings); err != nil {
			return nil, err
		}
		// and one with a record the edit filed that readers would refuse for its signer
		refused, err := self.recordsRefused(state, next)
		if err != nil {
			return nil, err
		}
		if 0 < len(refused) {
			return nil, refused[0].err
		}
		// and one with a change this device's member may not make, the edit's, or one that another device pushed and no
		// base names yet, whose base readers and api would refuse (config_base_changes.go)
		if err := configCheckHeadChanges(state, self.args.SidecarId, next); err != nil {
			if edit != nil && configCheckHeadChanges(state, self.args.SidecarId, inForce.head) == nil {
				return nil, err
			}
			return nil, self.leave(state, err)
		}
		if !mayChangePolicy {
			if rows, err = CompileProjectionRows(next, compileRows); err != nil {
				return nil, err
			}
			opened := &bridge.ProjectionRows{}
			if err := proto.Unmarshal(rows, opened); err != nil {
				return nil, err
			}
			acl, err := configRowsAcl(opened)
			if err != nil {
				return nil, err
			}
			if err := configCheckPolicyRows(before, beforeAcl, compileRows, aclHeadTimeMs(next), acl); err != nil {
				return nil, self.leave(state, err)
			}
		}
	}
	if headChanged {
		push, err := self.args.Heads.PrepareConfigHead(ctx, next, version)
		if err != nil {
			return nil, err
		}
		// Prepare may read the ref again. Even at the same version a restored or forked
		// ref must never substitute another chain for the one whose files the edit saw.
		if expected != nil && !push.extends(version, chain) {
			return nil, fmt.Errorf("%w: the prepared push does not extend the selected version and chain", ErrConfigHeadConflict)
		}
		if err := self.args.Heads.CommitConfigHead(ctx, push); err != nil {
			if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED) {
				// evs holds a shrink this plan's state or generation does not cover, and committed nothing
				return nil, fmt.Errorf("%w: %w", ErrConfigTipMoved, err)
			}
			return nil, err
		}
		version, chain = push.Version, push.Chain
		if 0 < len(leftOut) {
			for _, record := range leftOut {
				record.LeftOutVersion = version
				self.log.Warningf("[config]%s head %d leaves out %s of head %d, whose signer %s may not sign it",
					self.args.Client.NetworkId(), version, record.Record, record.ConfigVersion, record.SignerId)
			}
			self.args.Client.keepLeftOut(leftOut)
		}
	}
	if foldedThrough == base.GetFoldedThrough() && version == base.GetConfigVersion() {
		// a plan this publish made before pushed its head or stood on one, and the newest base names that head, or one
		// pushed past it on the ref, with the fold this plan would publish: another writer's base published it. A
		// confirmed save gets here only on the exact head it pushed (the expected rule above)
		if previous != nil && bytes.Equal(base.GetConfigHeadSha256(), chain[:]) &&
			(previous.configVersion < version || previous.configVersion == version && previous.headChain == chain) {
			return &configWriterPlan{landed: &bridge.AuthPin{Version: state.base.n, Chain: bytes.Clone(state.base.chain[:])}}, nil
		}
		return nil, ErrConfigWriterNothing
	}
	pushes, err := self.args.Heads.ConfigHeadPushes(ctx, base.GetConfigVersion(), version)
	if err != nil {
		return nil, err
	}
	if rows == nil {
		if rows, err = CompileProjectionRows(next, compileRows); err != nil {
			return nil, err
		}
	}
	return &configWriterPlan{
		previousN:     base.GetVersion(),
		foldedThrough: foldedThrough,
		head:          next,
		configVersion: version,
		headChain:     chain,
		pushes:        pushes,
		rows:          rows,
		threshold:     state.threshold,
		tipN:          state.n,
		tipChain:      state.chain,
	}, nil
}

// head, which stands at the ref at version, as a base may name it. Whoever may push a head writes its folds and its
// bridge ledger too, and every reader refuses a base whose head says there what the log doesn't, as a fork that stops
// them all. So they are held to the log here, as a reader holds them, before anything is built on them: where they
// aren't the log's, the newest base's stand in their place, and what else was pushed stays. ErrConfigHeadUnavailable
// where that can't be judged now.
func (self *ConfigWriter) headOnLog(ctx context.Context, state *ConfigState, head *ConfigHead, version uint64) (*ConfigHead, error) {
	base := state.Base()
	if version == base.GetConfigVersion() {
		return head, nil
	}
	published, err := self.args.Client.headOfBase(ctx, base)
	if err != nil {
		return nil, err
	}
	err = func() error {
		self.args.Client.followLock.Lock()
		defer self.args.Client.followLock.Unlock()
		log := self.args.Client.configLog.Load()
		if log == nil || log.State().n != state.n {
			return fmt.Errorf("%w: the log moved past %d while the base was planned", ErrConfigTipMoved, state.n)
		}
		return log.checkHeadFold(state, published, head)
	}()
	if err == nil {
		return head, nil
	}
	if errors.Is(err, ErrConfigHeadUnavailable) || !errors.Is(err, ErrConfigHeadMismatch) && !errors.Is(err, ErrConfigHeadMalformed) {
		return nil, err
	}
	self.log.Warningf("[config]%s the folds of head %d aren't the log's, so the next head has those of head %d: %v",
		state.NetworkId(), version, base.GetConfigVersion(), err)
	return head.withFoldOf(published)
}

// Whether head's folds and bridge ledger are those of published, the head of state's newest base, and past them the
// log's: ErrConfigHeadMismatch, or ErrConfigHeadMalformed, where a reader of a base that names head would refuse them.
func (self *ConfigLog) checkHeadFold(state *ConfigState, published *ConfigHead, head *ConfigHead) error {
	from, through := state.Base().GetFoldedThrough(), head.FoldedThrough()
	if through < from || state.n < through {
		return fmt.Errorf("%w: the head folds through %d, the newest base through %d and the log ends at %d", ErrConfigHeadMismatch, through, from, state.n)
	}
	for index := uint64(1); index <= published.FoldCount(); index += 1 {
		// a new device reads the network's log from them
		if path := ConfigFoldPath(index); !head.sameFile(published, path) {
			return fmt.Errorf("%w: fold %d isn't the newest base's", ErrConfigHeadMismatch, index)
		}
	}
	records, known := self.foldedRecords(from+1, through)
	if !known {
		return fmt.Errorf("the entries through %d are not all kept", through)
	}
	if err := configCheckFold(head, from, through, len(records), func(i int) ConfigFoldRecord { return records[i] }); err != nil {
		return err
	}
	if check := self.bridgeFoldCheck(state, &bridge.ProjectionHeader{Version: state.n + 1, FoldedThrough: through}); check != nil {
		return check(head)
	}
	return nil
}

// Whether somebody joined or left, or a member's role changed, after foldedThrough: what a base that folds that far
// compiles its rules without.
func (self *ConfigLog) membersMovedSince(state *ConfigState, foldedThrough uint64) (bool, error) {
	rows, folded, err := self.foldSource(state, foldedThrough)
	if err != nil {
		return false, err
	}
	roles := map[Id]bridge.MemberRole{}
	if folded != nil {
		for memberId, member := range folded.members {
			roles[memberId] = member.GetRole()
		}
	}
	for _, member := range rows.GetMembers() {
		memberId, err := IdFromBytes(member.GetMemberId())
		if err != nil {
			return false, err
		}
		roles[memberId] = member.GetRole()
	}
	if len(roles) != len(state.members) {
		return true, nil
	}
	for memberId, member := range state.members {
		if role, held := roles[memberId]; !held || role != member.GetRole() {
			return true, nil
		}
	}
	return false, nil
}

// K_sock's tunables.
func (self *ConfigWriter) socketKeySettings() *SocketKeyRingSettings {
	if self.settings.SocketKeyRing == nil {
		return DefaultSocketKeyRingSettings()
	}
	return self.settings.SocketKeyRing
}

// Whether head's tags name the network's mail indexers and a mail repo stands, while the newest base has no rule that
// names them: tag:mail's kind default compiles over the repos a base folds, so with mail turned on after the fold the
// indexers would refuse every letter until a fold, which ur daemon's writer runs on no clock. Folded once, the rules
// stand, and AclState gives the default on each later mail repo (AclState.addMailIndexerRights).
func configMailIndexersWait(head *ConfigHead, state *ConfigState) (bool, error) {
	tags := head.File(ConfigHeadTagsPath)
	if tags == nil {
		return false, nil
	}
	table := &protocol.ConfigAtomTable{}
	if err := proto.Unmarshal(tags, table); err != nil {
		return false, fmt.Errorf("the config head's tags: %w", err)
	}
	if !slices.ContainsFunc(table.GetAtoms(), func(atom *protocol.ConfigAtomName) bool { return atom.GetName() == aclMailIndexerTag }) {
		return false, nil
	}
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	return acl.mailIndexersUnnamed(), nil
}

// Whether an AuditOptIn stands at state that the rows at foldedThrough lack. Validation takes a document's audit block
// by the opt-in standing at the tip, and compile gives the block its kinds and repos only with the opt-in among the rows
// its base folds: a base that kept the older fold would name the reader and let it read nothing until the next fold.
// Once folded, the opt-in is among each later base's rows. The caller holds the client's followLock.
func configAuditOptInUnfolded(log *ConfigLog, state *ConfigState, foldedThrough uint64) (bool, error) {
	standing := state.aclRows.GetAudit().GetAuditOptIn()
	if len(standing) == 0 || state.n <= foldedThrough {
		return false, nil
	}
	rows, err := log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: foldedThrough})
	if err != nil {
		return false, err
	}
	return !bytes.Equal(rows.AclStatements.GetAudit().GetAuditOptIn(), standing), nil
}

// The bridge ledger's fold through foldedThrough over the head being extended, by foldBridge. With none, the fold
// stops below the first bridge statement it would take, or stays at the head's where §7.9's fold rule does not allow
// that: a writer that cannot judge a statement never folds one into a head. The ledger the head holds is still written
// at the fold it reaches, as every reader computes it there: its manifest names that fold, and a row whose time ran out
// leaves. A fold stopped below a body still waiting alarms config_key_waiting, and each body it froze void as
// unformed is logged config_key_void (DESIGN-DETAILS 12.2.3); both lines name the body's generation and its filer, on
// every plan, so an admin can revoke a filer that keeps the fold held (QD-774).
func (self *ConfigWriter) bridgeFold(foldBridge ConfigBridgeFold, head *ConfigHead, state *ConfigState, foldedThrough uint64, entryTimeMs func(n uint64) (int64, bool)) (*BridgeLedgerFold, error) {
	if foldBridge != nil {
		fold, err := foldBridge(head, state, foldedThrough, entryTimeMs)
		if err != nil {
			return nil, err
		}
		if stopped := fold.Stopped; stopped != nil {
			self.log.Warningf("[config]%s config_key_waiting: the fold stops at %d below the bridge body at %d, of generation %d, filed by %s", state.NetworkId(), fold.FoldedThrough, stopped.Statement.N, stopped.Generation, stopped.Statement.Signer)
		}
		for _, voided := range fold.Voided {
			self.log.Warningf("[config]%s config_key_void: the fold through %d freezes void the bridge body at %d, of generation %d above every generation gkm names, filed by %s", state.NetworkId(), fold.FoldedThrough, voided.Statement.N, voided.Generation, voided.Statement.Signer)
		}
		return fold, nil
	}
	reached := foldedThrough
	for _, statement := range state.Bridge().Statements() {
		if head.FoldedThrough() < statement.N && statement.N <= reached {
			reached = statement.N - 1
			break
		}
	}
	if base := state.Base(); reached != head.FoldedThrough() && (base == nil || reached < base.GetVersion()) {
		reached = head.FoldedThrough()
	}
	if reached < foldedThrough {
		self.log.Warningf("[config]%s no bridge fold is installed: the fold stops at %d", state.NetworkId(), reached)
	}
	rows, err := NewBridgeLedgerHeadRows(head, nil)
	if err != nil {
		return nil, err
	}
	return FoldBridgeLedger(rows, &BridgeLedgerReader{State: state, EntryTimeMs: entryTimeMs}, reached)
}

// Whether two heads hold the same files, by size and SHA-256, reading none.
func configHeadsEqual(a *ConfigHead, b *ConfigHead) bool {
	return a.sameFiles(b)
}

// The plan's Signed ProjectionHeader at the client's tip: version tip+1, prev_chain A_tip, the tail's verdicts as this
// device holds them, and the repos the base's own change shrinks at this device's clock. Signed only at the tip the
// plan was made or kept at, judged under the follow lock it signs under: an entry the log applied since moves the tip,
// and a base among them leaves the plan's fold, rows and pushes judged against a base no longer the newest, which api
// refuses (403: config_version or folded_through below the newest base's, or pushes that walk from another head).
// ErrConfigTipMoved there, so publish plans again at the new tip, keeping the plan where no base landed, as after
// api's 409. A base that readers would refuse is signed by nobody (checkOwnBase).
func (self *ConfigWriter) signBase(plan *configWriterPlan) ([]byte, error) {
	testHookBarrier(configWriterBarrierSignTip, self.args.Client.NetworkId().String())
	var header *bridge.ProjectionHeader
	err := func() error {
		self.args.Client.followLock.Lock()
		defer self.args.Client.followLock.Unlock()
		log := self.args.Client.configLog.Load()
		if log == nil {
			return ErrConfigClientClosed
		}
		state := log.State()
		if state.n != plan.tipN || state.chain != plan.tipChain {
			return fmt.Errorf("%w: the log moved past %d before the base was signed", ErrConfigTipMoved, plan.tipN)
		}
		verdicts := []uint8{}
		for k := plan.foldedThrough + 1; k <= state.n; k += 1 {
			kept := log.keptEntry(k)
			if kept == nil || !kept.verdictHeld {
				return fmt.Errorf("no verdict held at %d for the tail", k)
			}
			verdicts = append(verdicts, kept.verdict.tailBits())
		}
		rowsSha256 := sha256.Sum256(plan.rows)
		header = &bridge.ProjectionHeader{
			NetworkId:        state.networkId.Bytes(),
			Version:          state.n + 1,
			PrevChain:        bytes.Clone(state.chain[:]),
			FoldedThrough:    plan.foldedThrough,
			ConfigVersion:    plan.configVersion,
			ConfigHeadSha256: bytes.Clone(plan.headChain[:]),
			RowsSha256:       rowsSha256[:],
			RowsByteCount:    uint32(len(plan.rows)),
			Threshold:        plan.threshold,
			TailVerdicts:     configEncodeTailVerdicts(verdicts),
		}
		authFeatures, err := ProjectionHeaderAuthFeatures(plan.rows)
		if err != nil {
			return fmt.Errorf("the base's features: %w", err)
		}
		header.AuthFeatures = authFeatures
		// the repos the base's own change shrinks, from this tip and the state the base gives, at this device's clock:
		// api stamps the entry's time and answers 409 when its own differ, and this re-signs (QD-746)
		shrunkRepoIds, err := log.BaseShrunkRepoIds(header, plan.rows, self.clock.Now().UnixMilli())
		if err != nil {
			return fmt.Errorf("the base's own shrinks: %w", err)
		}
		header.ShrunkRepoIds = shrunkRepoIds
		if header.ShareRenewal = plan.renewal; plan.renewal != nil && len(shrunkRepoIds) != 0 {
			return fmt.Errorf("%w: it would shrink a repo's holders", ErrConfigShareRenewal)
		}
		return self.ownBaseCheck(log, state, header, plan)
	}()
	if err != nil {
		return nil, err
	}
	return self.signRecord(bridge.SignedType_SIGNED_PROJECTION_HEADER, header)
}

// What every reader checks of the base's head (CheckConfigBase), run by this device before it signs: a base that they
// refuse stops their logs as a fork, and api, which opens no head, would take it. The caller holds the client's
// followLock.
func (self *ConfigWriter) checkOwnBase(log *ConfigLog, state *ConfigState, header *bridge.ProjectionHeader, plan *configWriterPlan) error {
	records, known := log.foldedRecords(state.Base().GetFoldedThrough()+1, header.GetFoldedThrough())
	if !known {
		return fmt.Errorf("the entries through %d are not all kept", header.GetFoldedThrough())
	}
	compileRows, err := log.foldRows(state, header)
	if err != nil {
		return err
	}
	check := &ConfigHeadCheck{
		Previous:        state,
		Header:          header,
		SignerId:        self.args.SidecarId,
		Folded:          records,
		FoldedKnown:     true,
		Rows:            plan.rows,
		CompileRows:     compileRows,
		GenesisChain:    state.genesisChain,
		BridgeFoldCheck: log.bridgeFoldCheck(state, header),
		PreviousHead:    func() (*ConfigHead, error) { return self.args.Client.headOfBase(self.ctx, state.Base()) },
	}
	if _, err := CheckConfigBase(plan.head, check, compileRows); err != nil {
		return fmt.Errorf("the base isn't published, since readers would refuse it: %w", err)
	}
	return nil
}

// A record signed by this device's identity key, as Signed's bytes.
func (self *ConfigWriter) signRecord(signedType bridge.SignedType, body proto.Message) ([]byte, error) {
	return configSignRecord(self.args.Sign, signedType, body)
}

// body signed under its type's purpose by sign, as Signed's bytes.
func configSignRecord(sign ConfigSignFunction, signedType bridge.SignedType, body proto.Message) ([]byte, error) {
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		return nil, err
	}
	purpose, ok := ConfigStatementPurpose(signedType)
	if !ok {
		return nil, fmt.Errorf("no purpose for %s", signedType)
	}
	signed, err := sign(purpose, signedType, bodyBytes)
	if err != nil {
		return nil, err
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(signed)
}

// Leaves the base after state's newest one to the device of somebody who may make the change err names,
// ErrConfigBaseLeft: until another base lands, or this device's member's rights change, the fold loop signs none. Any
// other error is err itself.
func (self *ConfigWriter) leave(state *ConfigState, err error) error {
	if !errors.Is(err, ErrConfigBaseChange) {
		return err
	}
	memberId, _ := configRowMember(state.SidecarRow(self.args.SidecarId))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.leftBase, self.leftRights = state.base.n, state.Rights(memberId)
	return fmt.Errorf("%w: %w", ErrConfigBaseLeft, err)
}

// Whether the base after state's newest one is left to another device (leave).
func (self *ConfigWriter) leaves(state *ConfigState) bool {
	memberId, _ := configRowMember(state.SidecarRow(self.args.SidecarId))
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.leftBase == state.base.n && self.leftRights == state.Rights(memberId)
}

// The fold loop: a fold due now waits its random delay, which another base cancels, then publishes; a pending head
// past its timeout gets its base; otherwise the loop waits for an entry, a base, CheckInterval or the time age makes a
// fold due, whichever comes first, that time waited for itself (QD-1425). No publish starts once the writer has closed,
// a delay, an entry or a timer taken as it closed included, so no base is signed on its dead context.
func (self *ConfigWriter) run() {
	defer close(self.runDone)
	// select takes any of its ready cases at random: a case taken as the writer closed reads as the end
	for self.ctx.Err() == nil {
		var foldAt time.Time
		if due, dueAt := self.foldDue(); due {
			delay := time.Duration(self.random() * float64(self.settings.FoldDelayMax))
			select {
			case <-self.ctx.Done():
				return
			case <-self.baseLanded:
				// another writer's base: look again, the fold most likely done
				continue
			case <-self.clock.After(delay):
			}
			if self.ctx.Err() != nil {
				return
			}
			if due, _ := self.foldDue(); due {
				self.publishWithTimeout(true)
			}
			continue
		} else {
			foldAt = dueAt
		}
		// a base that did not land is tried again as after any other look, never at once: one that is held stays so for
		// up to MovedAgainHold
		if self.pendingDue() && self.publishWithTimeout(false) {
			continue
		}
		waitAt := self.clock.Now().Add(self.settings.CheckInterval)
		if !foldAt.IsZero() && foldAt.Before(waitAt) {
			waitAt = foldAt
		}
		select {
		case <-self.ctx.Done():
		case <-self.entryLanded:
		case <-ClockAfterAt(self.clock, waitAt):
		}
	}
}

// One publish bounded by PublishTimeout, and whether it landed; its failure is logged for the next pass.
func (self *ConfigWriter) publishWithTimeout(fold bool) bool {
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.PublishTimeout)
	defer cancel()
	_, err := self.publishRequest(ctx, &configWriterRequest{fold: fold, own: true})
	if err != nil && self.ctx.Err() == nil {
		self.log.Warningf("[config]%s a base did not land: %v", self.args.Client.NetworkId(), err)
	}
	return err == nil
}

// Whether a fold is due at the client's state (§7.9's fold row): the oldest statement or tick past the newest base's
// folded_through is FoldEntryCount positions behind the tip, or FoldAge old by this device's clock. Not due, the time
// age makes it due, zero for never.
func (self *ConfigWriter) foldDue() (bool, time.Time) {
	state := self.args.Client.State()
	if state == nil || state.Base() == nil || configCheckBaseWriter(state, self.args.SidecarId) != nil || self.leaves(state) {
		return false, time.Time{}
	}
	foldedThrough := state.Base().GetFoldedThrough()
	oldestN, oldestTimeMs := uint64(0), int64(0)
	func() {
		self.args.Client.followLock.Lock()
		defer self.args.Client.followLock.Unlock()
		log := self.args.Client.configLog.Load()
		if log == nil {
			return
		}
		for k := foldedThrough + 1; k <= log.State().n; k += 1 {
			kept := log.keptEntry(k)
			if kept != nil && kept.entry.GetKind() != bridge.AuthEntryKindBase {
				oldestN, oldestTimeMs = k, kept.entry.GetTimeMs()
				return
			}
		}
	}()
	if oldestN == 0 {
		return false, time.Time{}
	}
	if uint64(max(self.settings.FoldEntryCount, 1)) <= state.n-oldestN+1 {
		return true, time.Time{}
	}
	dueAt := time.UnixMilli(oldestTimeMs).Add(self.settings.FoldAge)
	if !self.clock.Now().Before(dueAt) {
		return true, time.Time{}
	}
	return false, dueAt
}

// Whether a head the store holds with no base naming it has waited past PendingHeadTimeout (§7.9's state row).
func (self *ConfigWriter) pendingDue() bool {
	state := self.args.Client.State()
	if state == nil || state.Base() == nil || configCheckBaseWriter(state, self.args.SidecarId) != nil || self.leaves(state) {
		return false
	}
	ctx, cancel := context.WithTimeout(self.ctx, self.settings.PublishTimeout)
	defer cancel()
	_, version, _, err := self.args.Heads.CurrentConfigHead(ctx)
	if err != nil {
		return false
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if version <= state.Base().GetConfigVersion() {
		self.pendingVersion, self.pendingSince = 0, time.Time{}
		return false
	}
	if self.pendingVersion != version {
		self.pendingVersion, self.pendingSince = version, now
		self.log.Warningf("[config]%s config head %d has no base yet", self.args.Client.NetworkId(), version)
		return false
	}
	return self.settings.PendingHeadTimeout <= now.Sub(self.pendingSince)
}

// The config head the store holds with no base naming it, and since when this writer saw it; 0 for none.
func (self *ConfigWriter) PendingHead() (uint64, time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pendingVersion, self.pendingSince
}

// POST /network/config/projection (§7.9's base row): a config writer's base with its rows, base 1's genesis and the
// pushes that walk to its head. Answers the entry's (n, A_n): a new entry, or for a retry of a base api holds, that
// entry. An ordinary 409 is ErrConfigTipMoved and a 403 is ErrConfigRefused. A moved Store's 409, or that of a log
// api takes no entry of, remains a *SidecarApiError, so the writer does not retry it as a moved tip.
func (self *SidecarApi) PostConfigProjection(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	route := sidecarApiConfigBaseRoute
	if base == nil || len(base.SignedHeader) == 0 || len(base.Rows) == 0 {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     route,
		operation: "config_projection_publish",
		method:    "POST",
		url:       self.settings.ApiUrl + "/network/config/projection",
		bearer:    true,
	}, &sidecarConfigProjectionPublishWire{
		SignedHeader: base.SignedHeader,
		Rows:         base.Rows,
		Genesis:      base.Genesis,
		ConfigPushes: base.ConfigPushes,
	}, reply)
	if err != nil {
		apiError := &SidecarApiError{}
		if errors.As(err, &apiError) {
			switch apiError.Status {
			case http.StatusConflict:
				if !apiError.localStoreMoved() && !self.noteHostedLogStopped(err) {
					return nil, fmt.Errorf("%w: %w", ErrConfigTipMoved, err)
				}
			case http.StatusForbidden:
				return nil, fmt.Errorf("%w: %w", ErrConfigRefused, err)
			}
		}
		return nil, err
	}
	if reply.N == 0 || len(reply.Chain) != sha256.Size {
		return nil, fmt.Errorf("sidecar api %s: %w", route, ErrSidecarApiReply)
	}
	return &bridge.AuthPin{Version: reply.N, Chain: reply.Chain}, nil
}

// The route a base is published on, which a refusal of one names: an identifier.
const sidecarApiConfigBaseRoute = "POST /network/config/projection"

// ConfigBasePublisher over SidecarApi.
func (self *SidecarApi) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	return self.PostConfigProjection(ctx, base)
}

// POST /network/config/projection's body (sidecartest/fake_api_config.go reads alike).
type sidecarConfigProjectionPublishWire struct {
	SignedHeader []byte   `json:"signed_header"`
	Rows         []byte   `json:"rows"`
	Genesis      []byte   `json:"genesis,omitempty"`
	ConfigPushes [][]byte `json:"config_pushes,omitempty"`
}
