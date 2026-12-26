// The config repo's head reader over evs (QD-804; §7.9's BASE row, §11.8's replay row, §11.9): ConfigClient's
// ConfigHeadReader for a network whose config repo is an EvsRepo. A base names a config head as (config_version,
// config_head_sha256), the version v of the config repo's file-mode main ref and its chain value C_v. The reader
// answers the files that ref held at v, every path of the head, only when C_v is the ref's chain value there on the
// chain from C_0 through pushes config writers signed, and refuses rather than guesses.
//
// It reads as a replaying reader does (§11.8's replay row), from the ref's log and each push's record, never from
// evs's folded tables or its head: a table is evs's own fold, which may leave a path out (Q-EVS-6's disclosed limit),
// and a head read answers the newest version only, while a base names a version that later pushes may have passed.
//
//	chain    C_0 = SHA-256("UR evs 1.0 ref" || repo_id || ref_id), then each statement as received, in version order;
//	         the chain passes through this device's pin as the read asked at it before it read the log, never as
//	         another call of the client raised it since, and its value at v is the one the base names
//	writers  every statement after the newest point this device already vouches for, its pin (unless the pin was
//	         taken past the catch-up budget, which is evs's word) or else C_0, is judged by the verifier at its own
//	         authorization pin: its signature under its signer's admitted identity key, and §11.8's refs table, where
//	         a shared ref of the config repo takes pushes from config writers alone (ACL's kind default). A main ref
//	         that is not a shared file-mode ref is no config head's
//	anchor   a reader that starts at a base b (DESIGN-DETAILS 5.2.4's StartAtBase) holds no state before b, so none at
//	         the pins of the pushes of the head b names, and reads that head through ReadConfigHeadAtAnchor, which
//	         judges those statements by descent under b's own rows, as api judges a head (QD-814; judgeAtAnchor): the
//	         chain from C_0 to C_v under §11.7's version rules, and each push's signature under the identity key b's
//	         rows admit for its signer. The config-writer role at each push's own pin is left unjudged. Every push
//	         after the anchor is judged in full at its own pin, by ReadConfigHead. The repo must be the config repo
//	         the trusted genesis names, whose kind no read receipt covers, so an anchor's files are decrypted without
//	         the receipt gate, which asks a verified state such a reader does not hold yet
//	tree     each push's record is read by its push id and version and checked against its signed statement, then
//	         applied in order: a directory's delta names its children, each name opened under the push's epoch and
//	         checked against its token, a file's entry stands until a later push writes or removes it, and a removal
//	         takes the path and everything below it. Across a path epoch every standing name is tokenized again in the
//	         push's epoch, so a change is found by the token path its statement names
//	files    each file standing at v is rebuilt from its entry as ReadHead rebuilds one: the receipt gate, its chain
//	         of records, and its size and oid held to its sealed fields; then kept on disk, a blob of the evs client's
//	         store, and read from there when the head's reader asks for it (owner decision 815)
//	owner    the signer of the push that turned the compute block's anonymous_eu on, carried while the value stays on,
//	         whoever writes the block again and whichever file holds it (QD-2143; creditAnonymousEu)
//
// What it answers (ConfigHeadReader's contract):
//
//	the head          C_v is the ref's at v, through config writers' pushes; the pin is raised to (v, C_v) first, with
//	                  the walk from the replay, judged against the pin as it then stands (evs_pin_walk.go): a head
//	                  another raise passed meanwhile stands where that raise's walk places it, and where nothing
//	                  does the read is made again, at most EvsSettings.ReadStaleRetryCount times, before it withholds
//	                  with ErrEvsReadStale
//	unavailable       evs serves no version v yet, or a log that does not pass through this device's pin, or a
//	                  record that is not its statement's; this device's state is behind a push's authorization pin or
//	                  no longer retains it, which is unjudged and never allowed (§7.9's state by pin); at an anchor, a
//	                  push whose signer the base's rows do not admit, which is as unjudged; a key it does not hold; a
//	                  push this reader does not replay (below). Each withholds the base
//	mismatch          the verified chain holds another value at v, or the chain the base names holds a push the
//	                  verifier refuses, a non-writer's among them: the base is a fork
//	malformed         the files at v are no config head (NewConfigHead's refusals)
//
// Not replayed, so unavailable: a FORCE, BASE, IMMUTABLE, CONSUME, ERASE, CLOSURE, DROP or CUT push on the ref, and a
// format-2 statement. A DELETE empties the tree, and a PATH_EPOCH push changes none of it.
//
// A device following in order whose base names a head with a push pinned before its window, its previous base, still
// withholds that base: ReadConfigHead never judges by descent. It heals by starting again at a later base, as one that
// fell behind api's retention point does, where ReadConfigHeadAtAnchor takes the head.
//
// The replay is kept in memory between reads, the tree at the last version read with each file version it read, so a
// follower checking bases in order reads each push once and each file version once; a read of an older version
// replays from the first. The newest heads answered are kept, so the base a device stands on is not read twice.
//
// No file's bytes stay in memory (owner decision 815): a version read is streamed from its reconstruction's blob into a
// blob of its own on a budget of none (blob.go), so every byte of it is in the sealed store, and hashed as it goes;
// the replay and every head answered from it hold its size, its SHA-256 and that blob, sharing it, and no limit holds
// a file's size but the head's own. The replay then lets go of the version's entry, which carries a small file's
// sealed record inline. A head reads the blob when a caller asks for the file, and a read that fails marks the version:
// the cache no longer answers the head, and the next read replays from the first push, the entry being gone. The blob
// is closed, its chunks removed, once nothing holds the version.
//
// On desktop and mobile legs, and on the ios_extension leg since QD-973 (owner decision 491), where the forwarding
// role's reader is built over it (bridge_forward_heads.go). Safe for concurrent use; one read replays at a time. Nothing here creates, derives or
// unwraps a key but through the read's keys (evs_read.go), whose derivations are hooked.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A push on the config repo's main ref that is no config head's, or that this reader does not replay.
	errEvsConfigHeadPush = errors.New("evs config head: push not replayed")
	// At an anchor, a push whose signer the base's rows do not admit: no key to judge it by, so it withholds.
	errEvsConfigHeadUnadmitted = errors.New("evs config head: a signer the base's rows do not admit")
)

// Tunables of an EvsConfigHeadReader.
type EvsConfigHeadSettings struct {
	// The push records one read asks for: 64, the most one read names (§11.9's request row; evs's ReadObjectMaxCount).
	PushReadCount int
	// The most files a head may hold before the read is withheld: 262,144, past a bridge ledger's 65,536 rule shards
	// and a fold a day for a century. Non-positive withholds every head.
	HeadMaxFileCount int
	// The most bytes a head's files may hold together before the read is withheld, since the store keeps them and
	// every compile of the head reads them: 256 MiB. Non-positive withholds every head.
	HeadMaxByteCount int64
	// The heads kept after they are answered, newest first out last, their files on disk: 2, the bases a ConfigClient
	// keeps rows for, its current and previous. Non-positive keeps none.
	HeadCacheCount int
	// The heads kept in the device's store for a restart with the store away (evs_config_head_kept.go): 2, as in memory.
	// Non-positive keeps none.
	KeptHeadCount int
}

// 64 records a read, 262,144 files and 256 MiB a head, 2 heads kept in memory and 2 over a restart.
func DefaultEvsConfigHeadSettings() *EvsConfigHeadSettings {
	return &EvsConfigHeadSettings{
		PushReadCount:    64,
		HeadMaxFileCount: 262144,
		HeadMaxByteCount: 256 * 1024 * 1024,
		HeadCacheCount:   2,
		KeptHeadCount:    2,
	}
}

// What an EvsConfigHeadReader runs on.
type EvsConfigHeadReaderArgs struct {
	// The network's config repo, the one its Genesis names, on the network's EvsClient: its verifier's Config judges
	// each push, its Gkm opens the repo and its pins hold the main ref's.
	Repo *EvsRepo
	// Keeps the heads bases name over a restart, and answers them while the store's holder is away
	// (evs_config_head_kept.go): for the reader the device's own policy is read through, and for no reader made for
	// one errand.
	KeepHeads bool
	// Nil for DefaultEvsConfigHeadSettings.
	Settings *EvsConfigHeadSettings
}

// One named path of the replayed tree.
type evsConfigHeadPath struct {
	names     [][]byte
	directory bool
	// a file's standing version, nil for a directory and before a push writes the file
	version *evsConfigHeadVersion
}

// One push's version of a file.
type evsConfigHeadVersion struct {
	// A version needs its signed entry and checked push until reconstruction. Keeping only
	// the push releases both copies of its signature at the end of each payload batch.
	entry         *protocol.EvsEntryVersion
	entryBytes    []byte
	push          *protocol.EvsPush
	commitVersion uint64
	tokenPath     EvsTokenPath
	// the version as kept on disk once read, nil before (owner decision 815)
	file *configHeadFile
}

// The file version holding the network's compute block after a push that changed which one does.
type evsConfigHeadBlock struct {
	// nil where the push left no file to hold a block
	version *evsConfigHeadVersion
	// the push's signer
	signerId Id
}

// The standing compute block's anonymous_eu: whether it is on, and whose push turned it on (creditAnonymousEu).
type evsConfigHeadAnonymousEu struct {
	on bool
	// zero while off, and where a version that could not be read as a policy leaves nobody to credit
	signerId Id
}

// The main ref's tree as its pushes through version leave it.
type evsConfigHeadReplay struct {
	refId   Id
	version uint64
	// C at version, which this reader vouched for when it replayed to it
	chain [sha256.Size]byte
	// every named path by evsExportKey of its names, the root included
	paths map[string]*evsConfigHeadPath
	// each path's key by its token path's bytes in epoch, 0 before the first push
	epoch         uint64
	tokenPathKeys map[string]string
	// the version holding the compute block, nil for none
	block *evsConfigHeadVersion
	// each change of block since anonymousEu was settled, oldest first: one payload batch's at most
	unsettledBlocks []*evsConfigHeadBlock
	anonymousEu     evsConfigHeadAnonymousEu
}

// The tree of a ref nothing was pushed to: its root alone, at C_0.
func newEvsConfigHeadReplay(repoId Id, refId Id) *evsConfigHeadReplay {
	return &evsConfigHeadReplay{
		refId:         refId,
		chain:         EvsChainStart(repoId, refId),
		paths:         map[string]*evsConfigHeadPath{"": {names: [][]byte{}, directory: true}},
		tokenPathKeys: map[string]string{"": ""},
	}
}

// A head this reader answered.
type evsConfigCachedHead struct {
	version uint64
	chain   [sha256.Size]byte
	head    *ConfigHead
}

// ConfigHeadReader over the config repo's main ref on evs.
type EvsConfigHeadReader struct {
	repo     *EvsRepo
	settings *EvsConfigHeadSettings

	// one read replays at a time: held from a read's first call to evs to its answer
	turn chan struct{}
	// the replay the last read left, nil before the first; only the turn's holder reads or changes it
	replay *evsConfigHeadReplay

	stateLock sync.Mutex
	// most recently answered last
	cachedHeads []*evsConfigCachedHead

	// whether heads are kept over a restart, and the newest this reader kept, under keptLock, which orders the writes
	keepHeads   bool
	keptLock    sync.Mutex
	keptVersion uint64
	keptChain   [sha256.Size]byte
}

var _ ConfigHeadAnchorReader = (*EvsConfigHeadReader)(nil)
var _ ConfigHeadTipReader = (*EvsConfigHeadReader)(nil)

// A reader of args.Repo's main ref as config heads.
func NewEvsConfigHeadReader(args *EvsConfigHeadReaderArgs) (*EvsConfigHeadReader, error) {
	if args == nil || args.Repo == nil {
		return nil, errors.New("evs config head reader: no repo")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEvsConfigHeadSettings()
	}
	if settings.PushReadCount <= 0 {
		return nil, errors.New("evs config head reader: no push records a read")
	}
	return &EvsConfigHeadReader{repo: args.Repo, settings: settings, keepHeads: args.KeepHeads, turn: make(chan struct{}, 1)}, nil
}

// A locally held verified head for an offline policy test.
func (self *EvsConfigHeadReader) CachedConfigHead(version uint64, chain []byte) *ConfigHead {
	if len(chain) != sha256.Size {
		return nil
	}
	return self.cachedHead(version, [sha256.Size]byte(chain))
}

// Opens the current main-ref head through the same verified replay as a base's head.
func (self *EvsConfigHeadReader) CurrentConfigHead(ctx context.Context) (*ConfigHead, uint64, [sha256.Size]byte, error) {
	tip, err := self.CurrentConfigHeadTip(ctx)
	if err != nil {
		return nil, 0, [sha256.Size]byte{}, err
	}
	return tip.Head, tip.Version, tip.Chain, nil
}

// Reads the host's exact-head capability alongside the same authenticated fresh ref and
// verifies its history. An older host's absent field permits an ordinary read-only preview.
func (self *EvsConfigHeadReader) CurrentConfigHeadTip(ctx context.Context) (*ConfigHeadTip, error) {
	refId, err := self.repo.resolveRefId(ctx, EvsMainRefName, nil)
	if err != nil {
		return nil, err
	}
	tip, err := self.repo.readHeadSummary(ctx, refId, true)
	if err != nil {
		return nil, err
	}
	position := &ConfigHeadTip{Version: tip.Version, Chain: tip.Chain, SupportsExactHead: tip.Head.GetSupportsExactHead()}
	if tip.Version == 0 {
		return position, nil
	}
	position.Head, err = self.read(ctx, tip.Version, tip.Chain[:], nil)
	if err != nil {
		return nil, err
	}
	return position, nil
}

// A head answered before at configVersion with chain, nil for none.
func (self *EvsConfigHeadReader) cachedHead(configVersion uint64, chain [sha256.Size]byte) *ConfigHead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, cached := range self.cachedHeads {
		if cached.version == configVersion && cached.chain == chain {
			if cached.head.unreadable() {
				// a file it keeps on disk did not read: read again rather than answer it
				self.cachedHeads = slices.Delete(self.cachedHeads, i, i+1)
				return nil
			}
			self.cachedHeads = append(slices.Delete(self.cachedHeads, i, i+1), cached)
			return cached.head
		}
	}
	return nil
}

// Keeps a head answered, the least recently answered out past HeadCacheCount.
func (self *EvsConfigHeadReader) cacheHead(configVersion uint64, chain [sha256.Size]byte, head *ConfigHead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.settings.HeadCacheCount <= 0 {
		return
	}
	self.cachedHeads = append(self.cachedHeads, &evsConfigCachedHead{version: configVersion, chain: chain, head: head})
	if over := len(self.cachedHeads) - self.settings.HeadCacheCount; 0 < over {
		self.cachedHeads = slices.Delete(self.cachedHeads, 0, over)
	}
}

// ConfigHeadReader: see the file header for what each answer means.
func (self *EvsConfigHeadReader) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	head, err := self.read(ctx, configVersion, configHeadSha256, nil)
	if err == nil {
		self.keepHead(configVersion, [sha256.Size]byte(configHeadSha256), head)
	}
	return head, err
}

// ConfigHeadAnchorReader: ReadConfigHead's answers for the head the base a reader starts at names, its pushes after
// this device's pin judged by descent under anchor, the admissions of the base's own rows (the file header's anchor
// row). A nil anchor, or one whose genesis names another config repo than this reader's, withholds.
func (self *EvsConfigHeadReader) ReadConfigHeadAtAnchor(ctx context.Context, configVersion uint64, configHeadSha256 []byte, anchor ConfigHeadAnchor) (*ConfigHead, error) {
	if anchor == nil {
		return nil, fmt.Errorf("%w: no base rows to judge the anchor's pushes by", ErrConfigHeadUnavailable)
	}
	if configRepoId, err := IdFromBytes(anchor.Genesis().GetConfigRepoId()); err != nil || configRepoId != self.repo.repoId {
		return nil, fmt.Errorf("%w: the repo read is not the config repo the anchor's genesis names", ErrConfigHeadUnavailable)
	}
	head, err := self.read(ctx, configVersion, configHeadSha256, anchor)
	if err == nil {
		self.keepHead(configVersion, [sha256.Size]byte(configHeadSha256), head)
	}
	return head, err
}

// One read of the head at configVersion: at an anchor when anchor is set, else judged at each push's own pin.
func (self *EvsConfigHeadReader) read(ctx context.Context, configVersion uint64, configHeadSha256 []byte, anchor ConfigHeadAnchor) (*ConfigHead, error) {
	named, err := EvsChainFromBytes(configHeadSha256)
	if err != nil {
		return nil, fmt.Errorf("%w: a config_head_sha256 of %d bytes", ErrConfigHeadMismatch, len(configHeadSha256))
	}
	if configVersion == 0 {
		// version 0 is the ref before its first push, which holds no head
		return nil, fmt.Errorf("%w: no head at config version 0", ErrConfigHeadUnavailable)
	}
	if head := self.cachedHead(configVersion, named); head != nil {
		return head, nil
	}
	select {
	case self.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrConfigHeadUnavailable, ctx.Err())
	}
	defer func() { <-self.turn }()
	// The turn's holder waits for no key pinned above this device's state: the follow that would bring the state reads a
	// base's head and a new head's rows in this turn too, so each would wait for the other. The head is withheld, and
	// read again with the next follow.
	ctx = withoutGkmPinWait(ctx)
	// a read that waited its turn behind one of the same head
	if head := self.cachedHead(configVersion, named); head != nil {
		return head, nil
	}
	for staleCount := 0; ; staleCount += 1 {
		head, err := self.readWithTurn(ctx, configVersion, named, anchor)
		if errors.Is(err, ErrEvsReadStale) && staleCount < self.repo.client.settings.ReadStaleRetryCount {
			continue
		}
		if anchor == nil && errors.Is(err, ErrEvsHolderOffline) {
			// the head this device verified before it started again, while the holder of the log is away
			if kept, keptErr := self.readKeptHead(configVersion, named); keptErr == nil {
				head, err = kept, nil
			} else if !errors.Is(keptErr, ErrSidecarStoreAbsent) {
				self.repo.client.log.Warningf("[evs]the config head kept at version %d does not read: %v", configVersion, keptErr)
			}
		}
		if err != nil {
			return nil, err
		}
		self.cacheHead(configVersion, named, head)
		return head, nil
	}
}

// One read, by the turn's holder: the chain and its writers through version, the pin, the tree and its files. With
// anchor, the pushes after the trusted point are judged at the anchor (judgeAtAnchor), else at each one's own pin.
func (self *EvsConfigHeadReader) readWithTurn(ctx context.Context, version uint64, named [sha256.Size]byte, anchor ConfigHeadAnchor) (*ConfigHead, error) {
	repo := self.repo
	client := repo.client
	unavailable := func(what string, err error) error {
		return fmt.Errorf("%w: %s: %w", ErrConfigHeadUnavailable, what, err)
	}
	refId, err := repo.resolveRefId(ctx, nil, nil)
	if err != nil {
		return nil, unavailable("the main ref's id", err)
	}
	// the pin as this read asks at it, before the log is read, its read in flight until the raise
	done := client.pins.beginRead(repo.repoId, refId)
	defer done()
	ask, err := client.pins.ask(repo.repoId, refId)
	if err != nil {
		return nil, unavailable("the main ref's pin", err)
	}
	pin, pinned := ask.pin, ask.pin != nil
	// a mismatch with the pin asked at is a fork, unless a verified reseed lowered the pin meanwhile, the log read
	// being the re-seeded history: read again
	reseeded := func() bool {
		return client.pins.reseedCount(repo.repoId, refId) != ask.reseeds
	}

	replay := self.replay
	// a replay of another ref, past the version asked, or past a pin a reseed lowered starts again, and so does one
	// holding a file version whose blob did not read, whose entry it let go once the version was kept
	if replay == nil || replay.refId != refId || version < replay.version || (pinned && pin.Version < replay.version) || replay.unreadable() {
		replay = newEvsConfigHeadReplay(repo.repoId, refId)
	}

	// the newest point this device vouches for: its pin, unless that was taken on evs's word, else the replay's own
	trustedVersion, trustedChain := replay.version, replay.chain
	if pinned && pin.VerifiedSince.IsZero() {
		trustedVersion, trustedChain = pin.Version, pin.Chain
	}

	// the log after the replay, through the version asked and the trusted point, chained as received
	through := max(version, trustedVersion)
	blob, _, err := client.spoolLog(ctx, repo.repoId, refId, replay.version+1, evsLogPageLimits{through: through}, evsLogConfig)
	if err != nil {
		return nil, unavailable("the main ref's log", err)
	}
	defer client.closeLogTranscript(blob)
	cursor := newEvsLogCursor(blob)
	defer cursor.reader.Close()
	// Keep the checked push and chain for version rules, the pin and its subscribers. The two copies
	// of each signed envelope live only while reading that statement or opening its payload batch.
	var statements []*EvsVerifiedStatement
	chain := replay.chain
	// a push through version that is no config head's, the first
	var refused error
	for offset := range through - replay.version {
		statementVersion := replay.version + offset + 1
		readStatement, err := cursor.next(ctx)
		if err != nil {
			return nil, unavailable("the main ref's log", err)
		}
		if readStatement == nil {
			return nil, fmt.Errorf("%w: evs serves the main ref through version %d, not %d", ErrConfigHeadUnavailable, statementVersion-1, through)
		}
		if readStatement.GetVersion() != statementVersion {
			return nil, fmt.Errorf("%w: the log holds version %d where %d was due", ErrConfigHeadUnavailable, readStatement.GetVersion(), statementVersion)
		}
		statement, err := ParseEvsStatement(readStatement.GetStatement())
		if err != nil {
			return nil, unavailable(fmt.Sprintf("the statement at version %d", statementVersion), err)
		}
		push := statement.Push
		if !bytes.Equal(push.GetRepoId(), repo.repoId.Bytes()) || !bytes.Equal(push.GetRefId(), refId.Bytes()) {
			return nil, fmt.Errorf("%w: the log holds another ref's statement at version %d", ErrConfigHeadUnavailable, statementVersion)
		}
		pushId, err := IdFromBytes(push.GetPushId())
		if err != nil {
			return nil, unavailable(fmt.Sprintf("the push id at version %d", statementVersion), err)
		}
		if statementVersion <= version && refused == nil &&
			(protocol.EvsRefKind(push.GetRefKind()) != protocol.EvsRefKind_EVS_REF_SHARED || protocol.EvsRefMode(push.GetRefMode()) != protocol.EvsRefMode_EVS_REF_FILE) {
			refused = fmt.Errorf("%w: the push at version %d is not a shared file-mode ref's", ErrEvsStatementRefused, statementVersion)
		}
		chain = EvsChainNext(chain, pushId, statement.Sha256)
		if statementVersion <= version {
			statement.Signed, statement.Bytes = nil, nil
			if pinned && version <= pin.Version && statementVersion <= trustedVersion {
				// No pin raise and no new judgment for this prefix. Only its digest and chain remain.
				statement = &EvsStatement{Sha256: statement.Sha256}
			}
			statements = append(statements, &EvsVerifiedStatement{Version: statementVersion, Statement: statement, Chain: chain})
		}
	}
	if cursor.left != 0 {
		return nil, unavailable("the main ref's log", ErrEvsChainBroken)
	}
	cursor.reader.Close()
	chainAt := func(at uint64) [sha256.Size]byte {
		if at == through {
			// A later trusted pin can exceed the requested head. Only its final chain is needed there.
			return chain
		}
		if at == replay.version {
			return replay.chain
		}
		return statements[at-replay.version-1].Chain
	}

	// the log is this device's pinned history
	if chainAt(trustedVersion) != trustedChain {
		// evs serves another log than the one the replay was built on, or than the pin's: the next read starts again
		self.replay = nil
		if pinned && reseeded() {
			return nil, unavailable("the main ref's pin", ErrEvsReadStale)
		}
		if pinned {
			client.verifier.alarmFork(repo.repoId, refId, pin, trustedVersion, chainAt(trustedVersion))
		}
		return nil, fmt.Errorf("%w: the log evs serves does not pass through this device's pin at version %d", ErrConfigHeadUnavailable, trustedVersion)
	}
	if pinned && replay.version <= pin.Version && pin.Version <= through && chainAt(pin.Version) != pin.Chain {
		if reseeded() {
			self.replay = nil
			return nil, unavailable("the main ref's pin", ErrEvsReadStale)
		}
		client.verifier.alarmFork(repo.repoId, refId, pin, pin.Version, chainAt(pin.Version))
		return nil, fmt.Errorf("%w: the log evs serves does not pass through this device's pin at version %d", ErrConfigHeadUnavailable, pin.Version)
	}

	// every push after the trusted point through the version asked: at an anchor by descent under the base's rows,
	// else each at its own authorization pin
	if trustedVersion < version {
		judgment := newEvsLogCursor(blob)
		defer judgment.reader.Close()
		for range trustedVersion - replay.version {
			if _, err := judgment.next(ctx); err != nil {
				return nil, unavailable("the main ref's log", err)
			}
		}
		judged := statements[trustedVersion-replay.version:]
		var err error
		if anchor != nil {
			err = self.judgeAnchorLog(ctx, anchor, refId, judged, trustedVersion, trustedChain, judgment)
		} else {
			// A pin above the state is withheld, never waited for (QD-1202). The follower reads a base's
			// head on its own follow, and CurrentConfigHeadTip already waited through every pin below it.
			input := &evsWalkInput{ctx: ctx, cursor: judgment, placed: judged}
			_, err = client.verifier.withholdingAhead().walkInput(ctx, repo.repoId, refId, trustedVersion, trustedChain, input, version)
			if input.err != nil {
				return nil, unavailable("the main ref's log", input.err)
			}
		}
		judgment.reader.Close()
		if err != nil {
			// what proves nothing against a signer withholds; anything else is a push no config writer validly signed
			quiet := errors.Is(err, ErrSidecarStoreFailed) || errors.Is(err, ErrEvsFormatUnsupported) || errors.Is(err, ErrEvsNoConfig) ||
				errors.Is(err, ErrGkmAuthAhead) || errors.Is(err, ErrGkmAuthNotRetained) || errors.Is(err, errEvsConfigHeadUnadmitted)
			if quiet {
				return nil, unavailable("the pushes after this device's pin", err)
			}
			refused = err
		}
	}
	if refused != nil {
		if chainAt(version) == named {
			// the chain the base names holds the refused push, so no log evs could serve makes the head a writer's
			client.log.Warningf("[evs]the config head at version %d of repo %s rests on a refused push", version, repo.repoId)
			return nil, fmt.Errorf("%w: the head's chain holds a push no config writer validly signed: %w", ErrConfigHeadMismatch, refused)
		}
		return nil, unavailable("the pushes evs serves", refused)
	}
	if chainAt(version) != named {
		client.log.Warningf("[evs]the config repo %s holds another chain value at version %d than the one named", repo.repoId, version)
		return nil, fmt.Errorf("%w: the main ref's chain at version %d is another", ErrConfigHeadMismatch, version)
	}

	// pinned before anything it backs is opened, with the walk from the replay, judged against the pin as it stands
	// now: a version another call of the client raised it past stands where that raise's walk places it.
	// The pin records authenticated history. As with a missing payload, a later scratch read failure
	// withholds the head and drops the replay. A retry must place a fresh log on the durable pin.
	pinVersion := version
	if pinned && version <= pin.Version {
		pinVersion = pin.Version
	} else {
		push := statements[version-replay.version-1].Statement.Push
		raised := &EvsVerifiedHead{
			RepoId: repo.repoId, RefId: refId, Version: version, Chain: named, FromVersion: replay.version,
			Statements: statements[:version-replay.version], ask: ask, fromChain: replay.chain, ownStart: true,
			// the group the pin keeps, as a head's summary gives it
			Head: &protocol.EvsHeadSummary{RefId: refId.Bytes(), Version: version, Chain: named[:], GroupId: push.GetGroupId()},
		}
		if err := client.verifier.Pin(raised); err != nil {
			return nil, unavailable("the main ref's pin", err)
		}
	}

	// the tree at the version asked; a replay a failed push leaves half applied is dropped
	keys := newEvsReadKeys(repo)
	// with the ask, so an object gone where the pin fell since is a stale read, made again, and no object evs withholds
	pinnedHead := &EvsVerifiedHead{RepoId: repo.repoId, RefId: refId, Version: pinVersion, ask: ask}
	// The pin and any subscriber now own their evidence. Keep only the digest and chain needed to
	// restore each batch. Never edit a statement a subscription can still deliver.
	pending := make([]evsLogPlacement, len(statements))
	for i, placed := range statements {
		pending[i] = evsLogPlacementOf(placed)
	}
	statements = nil
	self.replay = nil
	apply := newEvsLogCursor(blob)
	defer apply.reader.Close()
	for 0 < len(pending) {
		count := min(len(pending), self.settings.PushReadCount)
		batch := make([]*EvsVerifiedStatement, 0, count)
		for _, placed := range pending[:count] {
			full, err := apply.restore(ctx, placed)
			if err != nil {
				return nil, unavailable("the main ref's log", err)
			}
			batch = append(batch, full)
		}
		pending = pending[count:]
		payloads, err := self.readPayloads(ctx, pinnedHead, batch)
		if err != nil {
			return nil, unavailable("the pushes' records", err)
		}
		for _, statement := range batch {
			err := replay.apply(ctx, keys, statement, payloads[statement.Version])
			payloads[statement.Version].Close()
			if err != nil {
				// the batch's later pushes take their changes on disk with them
				for _, content := range payloads {
					content.Close()
				}
				return nil, unavailable(fmt.Sprintf("the push at version %d", statement.Version), err)
			}
			replay.version, replay.chain = statement.Version, statement.Chain
			replay.noteBlock(statement.Statement.Push)
		}
		// each batch settled before the next, so no more than a batch's versions are held to be read
		if err := self.creditAnonymousEu(ctx, pinnedHead, keys, replay, anchor != nil); err != nil {
			return nil, unavailable("the compute block's versions", err)
		}
	}

	files, err := self.readFiles(ctx, pinnedHead, keys, replay, anchor != nil)
	// the replay stands as far as it came, with the files it read, whatever the files' read came to
	self.replay = replay
	if err != nil {
		if errors.Is(err, ErrConfigHeadMalformed) {
			return nil, err
		}
		return nil, unavailable("the head's files", err)
	}
	head, err := newConfigHead(files, nil)
	if err != nil && !errors.Is(err, ErrConfigHeadMalformed) {
		return nil, unavailable("the head's files", err)
	}
	if err != nil {
		return nil, err
	}
	head.anonymousEuSignerId = replay.anonymousEu.signerId
	return head, nil
}

// The anchor's judgment (QD-814; the file header's anchor row) of statements, the pushes after the trusted point
// (fromVersion, fromChain) through the version asked, for a reader starting at a base b, which holds no state at
// their authorization pins: the head's descent, as api judges it. Each push's signature must verify under the identity
// key b's rows admit for its signer, a revoked sidecar's included, and the pushes must keep §11.7's version rules on
// the chain they make, whose value at the version asked the caller holds to the C_v b names. Nothing judges the
// config-writer role at a push's own pin, which needs the state there. A signer b's rows do not admit leaves the push
// unjudgeable, errEvsConfigHeadUnadmitted, which withholds; a signature that fails, or a rule broken, is a push no
// config writer validly signed, alarmed as walk alarms one.
//
// The accepted gap: a config writer removed before b, whose identity b's rows still admit, could have a past push
// taken here as a writer's. Its push stands inside a head that b's signer, a config writer at b, signed for, and what
// it wrote is bound by the compile check from the next base on; every push after the anchor is judged in full at its
// own pin.
func (self *EvsConfigHeadReader) judgeAtAnchor(anchor ConfigHeadAnchor, refId Id, statements []*EvsVerifiedStatement, fromVersion uint64, fromChain [sha256.Size]byte) error {
	return self.judgeAnchorLog(context.Background(), anchor, refId, statements, fromVersion, fromChain, nil)
}

// An in-memory anchor walk supplies its original envelopes. A replay restores one signed statement
// at a time, checking its placement digest before the same signature and version-rule judgment.
func (self *EvsConfigHeadReader) judgeAnchorLog(ctx context.Context, anchor ConfigHeadAnchor, refId Id, statements []*EvsVerifiedStatement, fromVersion uint64, fromChain [sha256.Size]byte, cursor *evsLogCursor) error {
	client := self.repo.client
	for _, statement := range statements {
		if cursor != nil {
			full, err := cursor.restore(ctx, evsLogPlacementOf(statement))
			if err != nil {
				return fmt.Errorf("%w: reading an anchor statement: %w", ErrSidecarStoreFailed, err)
			}
			statement = full
		}
		signerId, err := IdFromBytes(statement.Statement.Push.GetSignerSidecarId())
		if err != nil {
			return fmt.Errorf("%w: the push at version %d names no signer", ErrEvsStatementRefused, statement.Version)
		}
		identityKey := anchor.IdentityKey(signerId)
		if len(identityKey) == 0 {
			return fmt.Errorf("%w: the push at version %d, by %s", errEvsConfigHeadUnadmitted, statement.Version, signerId)
		}
		if err := statement.Statement.Verify(identityKey); err != nil {
			client.alarm(self.repo.repoId, refId, SidecarEvsAlarmTamper, "", &signerId)
			return fmt.Errorf("%w: the push at version %d: its signature: %w", ErrEvsStatementRefused, statement.Version, err)
		}
	}
	if err := evsCheckWalkRules(statements, fromVersion, fromChain); err != nil {
		client.alarm(self.repo.repoId, refId, SidecarEvsAlarmVersionRule, "", nil)
		return err
	}
	return nil
}

// The checked payload of each push of batch that carries one, by its version: a one-part push's record read with the
// others in one round, a push in parts by its own rounds. A PATH_EPOCH or DELETE push changes no path by a payload,
// and has none here.
func (self *EvsConfigHeadReader) readPayloads(ctx context.Context, head *EvsVerifiedHead, batch []*EvsVerifiedStatement) (read map[uint64]*evsPushContent, err error) {
	repo := self.repo
	payloads := map[uint64]*evsPushContent{}
	defer func() {
		// a batch that fails takes the changes it read to disk with it
		if err != nil {
			for _, content := range payloads {
				content.Close()
			}
		}
	}()
	request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version}
	single := []*EvsVerifiedStatement{}
	for _, statement := range batch {
		push := statement.Statement.Push
		switch {
		case push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH|protocol.EvsPushFlag_EVS_PUSH_DELETE) != 0:
		case push.GetPartCount() != 0:
			// its changes walked from disk as the replay applies them (owner decision 815)
			content, err := repo.pushContentWalked(ctx, head, statement)
			if err != nil {
				return nil, err
			}
			payloads[statement.Version] = content
		default:
			request.Pushes = append(request.Pushes, &protocol.EvsReadPush{PushId: push.GetPushId(), Version: statement.Version})
			single = append(single, statement)
		}
	}
	if len(single) == 0 {
		return payloads, nil
	}
	_, objects, err := repo.client.postRead(ctx, repo.repoId, request)
	if err != nil {
		return nil, err
	}
	defer objects.close()
	for _, statement := range single {
		pushIdHex := hex.EncodeToString(statement.Statement.Push.GetPushId())
		var record []byte
		for key, blob := range objects.objects {
			if key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD && key.id == pushIdHex && key.number == 0 {
				record, err = io.ReadAll(blob.Reader())
				if err != nil {
					return nil, err
				}
			}
		}
		if record == nil {
			return nil, fmt.Errorf("%w: the push record at version %d, which evs did not serve", ErrEvsObjectMissing, statement.Version)
		}
		// the batch record as its place holds it: its header, then the push's statement and payload. A store the config
		// repo was re-seeded into, as a whole move does, keeps it under the reseed type (QD-725, §11.13.1)
		batchRecord, err := ParseEvsBatchRecord(record)
		if err != nil || batchRecord.Type != protocol.EvsBatchRecordType_EVS_BATCH_PUSH && batchRecord.Type != protocol.EvsBatchRecordType_EVS_BATCH_RESEED {
			return nil, fmt.Errorf("%w: a push record that is not one push's", ErrEvsEntryRefused)
		}
		statementBytes, payloadBytes, err := ParseEvsPushRecordBody(batchRecord.Body)
		if err != nil || !bytes.Equal(statementBytes, statement.Statement.Bytes) {
			return nil, fmt.Errorf("%w: a push record of another statement", ErrEvsEntryRefused)
		}
		// as evs keeps it, with no slot body (QD-806)
		payload, err := EvsCheckRecordPayload(statement.Statement, payloadBytes)
		if err != nil {
			return nil, err
		}
		payloads[statement.Version] = &evsPushContent{Payload: payload}
	}
	return payloads, nil
}

// Whether a file version the tree holds has a blob that did not read.
func (self *evsConfigHeadReplay) unreadable() bool {
	for _, path := range self.paths {
		if path.version != nil && path.version.unreadable() {
			return true
		}
	}
	return false
}

// Whether the version was kept on disk and did not read back.
func (self *evsConfigHeadVersion) unreadable() bool {
	return self.file != nil && self.file.failed.Load()
}

// Lists the version holding the compute block after push where push changed it: the policy document's, or the
// block-alone record's in a network with no document.
func (self *evsConfigHeadReplay) noteBlock(push *protocol.EvsPush) {
	var block *evsConfigHeadVersion
	for _, filePath := range []string{ConfigHeadPolicyPath, ConfigHeadComputePath} {
		if path := self.paths[evsExportKey([][]byte{[]byte(filePath)})]; block == nil && path != nil {
			block = path.version
		}
	}
	if block == self.block {
		return
	}
	self.block = block
	// a push that names no signer credits nobody
	signerId, _ := IdFromBytes(push.GetSignerSidecarId())
	self.unsettledBlocks = append(self.unsettledBlocks, &evsConfigHeadBlock{version: block, signerId: signerId})
}

// Takes the path at key and everything below it out of the tree; the root stays, emptied.
func (self *evsConfigHeadReplay) remove(key string) {
	removed := self.paths[key]
	if removed == nil {
		return
	}
	for heldKey, held := range self.paths {
		if heldKey != "" && evsNamesHavePrefix(held.names, removed.names) {
			delete(self.paths, heldKey)
		}
	}
	for tokenPathKey, heldKey := range self.tokenPathKeys {
		if _, standing := self.paths[heldKey]; !standing {
			delete(self.tokenPathKeys, tokenPathKey)
		}
	}
}

// Applies one push of the ref, the next after the tree's version, with its checked payload: see the file header's
// tree row. payload is nil for a PATH_EPOCH or DELETE push.
func (self *evsConfigHeadReplay) apply(ctx context.Context, keys *evsReadKeys, statement *EvsVerifiedStatement, payload *evsPushContent) error {
	push := statement.Statement.Push
	flags := push.GetFlags()
	switch {
	case flags == uint32(protocol.EvsPushFlag_EVS_PUSH_PATH_EPOCH):
		// the cut-over moves every token and no path; the next push's epoch tokenizes the tree again
		return nil
	case flags == uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE):
		self.remove("")
		return nil
	case flags != 0 && flags != uint32(protocol.EvsPushFlag_EVS_PUSH_EXACT_HEAD):
		return fmt.Errorf("%w: flags %d", errEvsConfigHeadPush, flags)
	case payload == nil:
		return fmt.Errorf("%w: no payload", ErrEvsObjectMissing)
	}

	epoch := max(1, push.GetPathEpoch())
	if self.epoch != epoch {
		tokenPathKeys := make(map[string]string, len(self.paths))
		for key, path := range self.paths {
			tokenPath, err := keys.tokenPathIn(ctx, path.names, epoch)
			if err != nil {
				return err
			}
			tokenPathKeys[string(tokenPath.Bytes())] = key
		}
		self.epoch, self.tokenPathKeys = epoch, tokenPathKeys
	}
	nameKey, err := keys.manifest(ctx, epoch)
	if err != nil {
		return err
	}
	pathKey, err := keys.path(ctx, epoch)
	if err != nil {
		return err
	}

	// the token paths this push took out, which a later change of it may name again
	removedTokenPaths := []EvsTokenPath{}
	return payload.EachChange(func(change *EvsCheckedChange) error {
		key, named := self.tokenPathKeys[string(change.TokenPath.Bytes())]
		if !change.WritesEntry() {
			if !named {
				if !slices.ContainsFunc(removedTokenPaths, change.TokenPath.HasPrefix) {
					return fmt.Errorf("%w: a removal of a path no directory's row names", ErrEvsEntryRefused)
				}
				return nil
			}
			self.remove(key)
			removedTokenPaths = append(removedTokenPaths, change.TokenPath)
			return nil
		}
		if !named {
			return fmt.Errorf("%w: a path whose name no directory's row gives", ErrEvsEntryRefused)
		}
		path := self.paths[key]
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return fmt.Errorf("%w: an entry that does not parse", ErrEvsEntryRefused)
		}
		switch protocol.EvsEntryKind(entry.GetKind()) {
		case protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
			if !path.directory {
				return fmt.Errorf("%w: a directory's delta at a file's name", ErrEvsEntryRefused)
			}
			for _, removedToken := range entry.GetNames().GetRemovedTokens() {
				child, err := EvsTokenFromBytes(removedToken)
				if err != nil {
					return err
				}
				childTokenPath := append(slices.Clone(change.TokenPath), child)
				if childKey, standing := self.tokenPathKeys[string(childTokenPath.Bytes())]; standing {
					self.remove(childKey)
				}
				removedTokenPaths = append(removedTokenPaths, childTokenPath)
			}
			for _, row := range entry.GetNames().GetNames() {
				child, err := EvsTokenFromBytes(row.GetToken())
				if err != nil {
					return err
				}
				name, err := EvsNameOpen(nameKey, pathKey, change.TokenPath.Last(), child, row.GetSealedName())
				if err != nil {
					return err
				}
				childNames := append(slices.Clone(path.names), name)
				childKey := evsExportKey(childNames)
				childDirectory := protocol.EvsEntryKind(row.GetKind()) == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY
				if held := self.paths[childKey]; held != nil {
					if held.directory == childDirectory {
						// a row replaced in place names the path it named
						continue
					}
					self.remove(childKey)
				}
				self.paths[childKey] = &evsConfigHeadPath{names: childNames, directory: childDirectory}
				self.tokenPathKeys[string(append(slices.Clone(change.TokenPath), child).Bytes())] = childKey
			}
		case protocol.EvsEntryKind_EVS_ENTRY_FILE:
			if path.directory {
				return fmt.Errorf("%w: a file's version at a directory's name", ErrEvsEntryRefused)
			}
			path.version = &evsConfigHeadVersion{
				entry: entry, entryBytes: change.EntryVersion, push: push, commitVersion: statement.Version,
				tokenPath: slices.Clone(change.TokenPath),
			}
		default:
			return fmt.Errorf("%w: entry kind %d", ErrEvsEntryRefused, entry.GetKind())
		}
		return nil
	})
}

// Settles the replay's unsettled block versions into its anonymousEu (QD-2143): the exception is its Owner's only where
// the Owner's own push turned it on. A push that leaves the value on, as a save of anything else in the document does,
// approves nothing and withdraws nothing, so the push that turned it on keeps the credit until one turns it off. The
// versions are read newest first and only back to where the value was last off, so a network that never turns it on
// pays for its newest. They share what they fetch: a version's chain holds those of the versions its diffs stand on, so
// a long policy kept on through many saves asks evs once a checkpoint rather than once a save. One that does not read
// as a policy says neither: nobody is credited until the value is seen off.
func (self *EvsConfigHeadReader) creditAnonymousEu(ctx context.Context, head *EvsVerifiedHead, keys *evsReadKeys, replay *evsConfigHeadReplay, atAnchor bool) error {
	blocks, anonymousEu := replay.unsettledBlocks, replay.anonymousEu
	objects := newEvsReadObjects(self.repo.client)
	defer objects.close()
	onFrom := len(blocks)
	for 0 < onFrom {
		on, known, err := self.readAnonymousEu(ctx, head, keys, objects, blocks[onFrom-1].version, atAnchor)
		if err != nil {
			return err
		}
		if !on {
			anonymousEu = evsConfigHeadAnonymousEu{on: !known}
			break
		}
		onFrom -= 1
	}
	if onFrom < len(blocks) && !anonymousEu.on {
		anonymousEu = evsConfigHeadAnonymousEu{on: true, signerId: blocks[onFrom].signerId}
	}
	replay.unsettledBlocks, replay.anonymousEu = nil, anonymousEu
	return nil
}

// Whether a version of the file holding the compute block turns anonymous_eu on, off for no version, and whether that
// is known: not of one that is no policy document, or is past what a policy or a head may hold. objects holds what it
// fetches, for the versions read after it.
func (self *EvsConfigHeadReader) readAnonymousEu(ctx context.Context, head *EvsVerifiedHead, keys *evsReadKeys, objects *evsReadObjects, version *evsConfigHeadVersion, atAnchor bool) (on bool, known bool, err error) {
	if version == nil {
		return false, true, nil
	}
	maxByteCount := min(self.settings.HeadMaxByteCount, int64(DefaultAclPolicySettings().SourceMaxByteCount))
	file, err := self.readVersion(ctx, head, keys, objects, version, maxByteCount, atAnchor)
	if errors.Is(err, ErrEvsReadTooLarge) || errors.Is(err, ErrConfigHeadMalformed) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	source, err := file.read()
	if err != nil {
		return false, false, err
	}
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return false, false, nil
	}
	return policy.Compute != nil && policy.Compute.AnonymousEu != nil && *policy.Compute.AnonymousEu, true, nil
}

// Every file standing in the tree, by its path, each version read once and kept on disk on the tree (readVersion). A
// file a directory's row names and no push wrote is not a head's.
func (self *EvsConfigHeadReader) readFiles(ctx context.Context, head *EvsVerifiedHead, keys *evsReadKeys, replay *evsConfigHeadReplay, atAnchor bool) (map[string]*configHeadFile, error) {
	files := map[string]*configHeadFile{}
	byteCount := int64(0)
	for _, path := range replay.paths {
		if path.directory {
			continue
		}
		parts := make([]string, len(path.names))
		for i, name := range path.names {
			parts[i] = string(name)
		}
		filePath := strings.Join(parts, "/")
		if path.version == nil {
			return nil, fmt.Errorf("%w: a path %q a directory names and no push wrote", ErrConfigHeadMalformed, filePath)
		}
		if self.settings.HeadMaxFileCount <= len(files) {
			return nil, fmt.Errorf("a head of more than %d files", self.settings.HeadMaxFileCount)
		}
		file, err := self.readVersion(ctx, head, keys, nil, path.version, self.settings.HeadMaxByteCount-byteCount, atAnchor)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", filePath, err)
		}
		byteCount += file.size
		if self.settings.HeadMaxByteCount < byteCount {
			return nil, fmt.Errorf("a head of more than %d bytes", self.settings.HeadMaxByteCount)
		}
		files[filePath] = file
	}
	return files, nil
}

// A file version as kept on disk (keep), read once, or again where a read of its blob failed. objects holds what
// earlier versions fetched and takes what this one does, nil for a set of its own. One past maxByteCount is
// ErrEvsReadTooLarge, and a gitlink ErrConfigHeadMalformed. atAnchor reads it past the receipt gate, which asks a state
// an anchor's reader does not hold yet: the repo is the config repo the anchor's genesis names, whose kind no read
// receipt covers (§16.8's owner-bound kinds).
func (self *EvsConfigHeadReader) readVersion(ctx context.Context, head *EvsVerifiedHead, keys *evsReadKeys, objects *evsReadObjects, version *evsConfigHeadVersion, maxByteCount int64, atAnchor bool) (*configHeadFile, error) {
	if version.file != nil && !version.unreadable() {
		return version.file, nil
	}
	if version.entry == nil {
		// its blob failed since this read began, its entry let go: the next read replays from the first push
		return nil, errors.New("a record kept on disk did not read")
	}
	if objects == nil {
		objects = newEvsReadObjects(self.repo.client)
		defer objects.close()
	}
	result := &evsReadResult{refId: head.RefId, head: head, keys: keys, objects: objects, maxByteCount: maxByteCount, receiptExempt: atAnchor}
	verified := &EvsVerifiedPath{
		TokenPath: version.tokenPath, EntryBytes: version.entryBytes, Entry: version.entry,
		Statement: &EvsStatement{Push: version.push}, CommitVersion: version.commitVersion,
	}
	blob, fields, _, err := self.repo.reconstructContent(ctx, result, verified, nil)
	if err != nil {
		return nil, err
	}
	defer blob.Close()
	if fields.GetMode() == EvsGitModeGitlink {
		return nil, fmt.Errorf("%w: a gitlink", ErrConfigHeadMalformed)
	}
	if maxByteCount < blob.Size() {
		// a bound that is not positive bounds nothing in the read
		return nil, fmt.Errorf("%w: %d bytes, past %d", ErrEvsReadTooLarge, blob.Size(), maxByteCount)
	}
	file, err := self.keep(blob)
	if err != nil {
		return nil, err
	}
	// the version is its blob's now: its entry, which carries a file of up to EvsInlineMaxByteCount sealed inline, and
	// its push's payload it slices are let go (owner decision 815)
	*version = evsConfigHeadVersion{file: file}
	return file, nil
}

// A file version moved out of its reconstruction's blob, which shares the read's budget, into a blob of its own on a
// budget of none, so every byte goes to the sealed store, hashed as it goes: what the replay and its heads hold of the
// version is that blob, its size and its SHA-256, never its bytes (owner decision 815), and no limit holds it but the
// head's own.
func (self *EvsConfigHeadReader) keep(content *Blob) (*configHeadFile, error) {
	reader := content.Reader()
	defer reader.Close()
	digest := sha256.New()
	blob, err := CopyToBlob(self.repo.client.args.Store, NewBlobBudget(0), io.TeeReader(reader, digest), -1)
	if err != nil {
		return nil, err
	}
	return newConfigHeadBlobFile(blob, [sha256.Size]byte(digest.Sum(nil))), nil
}
