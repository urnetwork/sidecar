//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Who calls a log route: the sidecar and identity key its stream proved, or
// the holder's own sidecar in process, which may carry no key.
type ConfigLogCaller struct {
	SidecarId         Id
	IdentityPublicKey []byte
	InProcess         bool
	// Set only by the network-store route after its client and holder checks.
	joinAt *bridge.AuthPin
}

// The routes' limits: a request body's most bytes, and how many re-seed
// uploads, of how many bytes together and for how long, a store holds while a
// restore gathers them. And the holder's own device, which a restore's
// in-process upload is judged by.
type ConfigLogRouteSettings struct {
	RequestMaxByteCount   int64
	ReseedUploadCount     int
	ReseedUploadByteCount int64
	ReseedUploadTtl       time.Duration
	// The device that holds the store. An upload from inside its process shows
	// no key, so it is taken in this device's name alone. Nil, or a zero id,
	// takes none without a key.
	HolderId func() Id
	// The whole move to a device that the person started here and that waits for
	// the log to go there, or ErrConfigHandoffNotStarted. It runs under the
	// log's gate, so it must not call the sequencer. Nil hands the log to nobody.
	HandoffTo func(ctx context.Context, holderId Id) (migrationId Id, err error)
	// The log is held for the device that HandoffTo names, which has a restart to prove, and hasn't gone there yet
	// (storage_log_held.go).
	HandoffHolds bool
}

// The defaults: 16 MiB a request, and 32 uploads of 16 MiB together, each
// kept 24 h.
func DefaultConfigLogRouteSettings() *ConfigLogRouteSettings {
	return &ConfigLogRouteSettings{
		RequestMaxByteCount:   16 * 1024 * 1024,
		ReseedUploadCount:     32,
		ReseedUploadByteCount: 16 * 1024 * 1024,
		ReseedUploadTtl:       24 * time.Hour,
	}
}

// One held re-seed upload: when it came, its size, its caller and its
// content.
type configLogRouteUpload struct {
	at     time.Time
	bytes  int64
	caller ConfigLogCaller
	value  *ConfigReseedUpload
}

// One store's log routes. The stream server supplies the authenticated
// StoragePeer, and the sequencer rechecks standing at the write it judges.
type ConfigLogRoutes struct {
	sequencer        *ConfigSequencer
	networkId        Id
	settings         ConfigLogRouteSettings
	verifyPairedJoin func(context.Context, *StoragePeer) bool
	// Hears a release this log took (PostConfigRelease); nil for none.
	released func()

	uploadLock sync.Mutex
	uploads    map[Id]configLogRouteUpload
}

// The routes of one network's log over sequencer. Nil settings are the
// defaults.
func NewConfigLogRoutes(sequencer *ConfigSequencer, networkId Id, settings *ConfigLogRouteSettings) *ConfigLogRoutes {
	if settings == nil {
		settings = DefaultConfigLogRouteSettings()
	}
	return &ConfigLogRoutes{sequencer: sequencer, networkId: networkId, settings: *settings, uploads: make(map[Id]configLogRouteUpload)}
}

// The 403 config_unadmitted refusal.
func configLogUnadmitted() error {
	return &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_unadmitted", Err: ErrStoragePeerRefused}
}

// Judges a caller against a state. True for a standing admitted sidecar whose
// identity key is its row's, or the holder's own in process with no key.
// False with no error for a caller the state does not know, which each route
// then judges by its own rule. An error for no sidecar id, a malformed key, a
// paired or suspended sidecar, one not standing now, and a key that differs
// from its row's.
func (self *ConfigLogRoutes) admitted(state *ConfigState, caller ConfigLogCaller) (bool, error) {
	if caller.SidecarId == (Id{}) || (!caller.InProcess && !configIdentityKeyValid(caller.IdentityPublicKey)) {
		return false, configLogUnadmitted()
	}
	if caller.joinAt != nil {
		if caller.InProcess || state == nil || !proto.Equal(state.Pin(), caller.joinAt) ||
			!storagePairedJoinStands(state, caller.SidecarId, caller.IdentityPublicKey, self.sequencer.settings.Clock.Now()) {
			return false, configLogUnadmitted()
		}
		return false, nil
	}
	if state == nil {
		return false, nil
	}
	row := state.SidecarRow(caller.SidecarId)
	if row == nil {
		return false, nil
	}
	if configSequencerPaired(row) || state.Suspended(caller.SidecarId) {
		return false, configLogUnadmitted()
	}
	if configLeftMemberDevice(row) {
		// a device the store left reads and asks to come back as one it does not know, under the key it had
		if caller.InProcess || !state.IdentityKeyMatches(caller.SidecarId, caller.IdentityPublicKey) {
			return false, configLogUnadmitted()
		}
		return false, nil
	}
	if _, standing := state.standingSidecar(caller.SidecarId, self.sequencer.settings.Clock.Now().UnixMilli()); !standing {
		return false, configLogUnadmitted()
	}
	if len(caller.IdentityPublicKey) == 0 && caller.InProcess {
		return true, nil
	}
	// the row holds the key's hash (D-TEAM-44): the caller's key is the row's when it hashes to it
	if !state.IdentityKeyMatches(caller.SidecarId, caller.IdentityPublicKey) {
		return false, configLogUnadmitted()
	}
	return true, nil
}

// §7.9's read row for a caller: one page after a position, held whole. A
// caller the state does not know may read, the Genesis included; one it
// refuses may not.
func (self *ConfigLogRoutes) ReadConfigProjection(ctx context.Context, caller ConfigLogCaller, after uint64) (*ConfigProjection, error) {
	return self.sequencer.read(ctx, self.networkId, after, true, func(state *ConfigState) error {
		_, err := self.admitted(state, caller)
		return err
	})
}

// A signing key the log admitted, by its hash, for a caller that may read the log (§6.9's keys row; D-TEAM-44): rows
// hold a key's hash, so a reader that starts at a base finds here the key of a device admitted before it. 404 for a hash
// the log names no key by.
func (self *ConfigLogRoutes) GetSigningKey(ctx context.Context, caller ConfigLogCaller, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	publicKey, err := self.sequencer.signingKey(ctx, self.networkId, keyHash, func(state *ConfigState) error {
		_, err := self.admitted(state, caller)
		return err
	})
	if errors.Is(err, ErrSigningKeyUnknown) {
		return nil, &ConfigSequencerError{Status: http.StatusNotFound, Code: "not_found", Err: err}
	}
	return publicKey, err
}

// Stops the log at tip, its newest entry, for the caller, which has read it that far and continues it (§7.9's handoff
// row). The caller is the device the log itself names the store indexer, an Owner's consented one, over its own
// stream; the same call again answers the same tip. 409 config_tip_moved for a log past tip, which goes on.
func (self *ConfigLogRoutes) PostConfigRelease(ctx context.Context, caller ConfigLogCaller, tip *bridge.AuthPin) (*bridge.AuthPin, error) {
	if !validConfigAdoptionPin(tip) {
		return nil, configLogBadRequest(errors.New("a release names the tip it read to"))
	}
	if caller.InProcess || caller.joinAt != nil {
		return nil, configLogUnadmitted()
	}
	stopped, err := self.sequencer.ReleaseMoved(ctx, self.networkId, caller.SidecarId, tip, func(state *ConfigState) error {
		admitted, err := self.admitted(state, caller)
		if err != nil {
			return err
		}
		indexer, designated := state.StoreIndexer()
		if !admitted || !designated || indexer.SidecarId != caller.SidecarId ||
			!storageMigrateDriverStanding(state, caller.SidecarId, caller.IdentityPublicKey, self.sequencer.settings.Clock.Now()) {
			return configLogUnadmitted()
		}
		return nil
	})
	if err == nil && self.released != nil {
		self.released()
	}
	return stopped, err
}

// §7.9's statement row for a caller. An admitted caller posts any statement;
// one the state does not know only a recovery-signed statement or a
// SidecarAdmit of its own sidecar and identity key.
func (self *ConfigLogRoutes) PostConfigDelta(ctx context.Context, caller ConfigLogCaller, signedBytes []byte) (*bridge.AuthPin, error) {
	if len(signedBytes) == 0 {
		return nil, configLogBadRequest(errors.New("a statement is required"))
	}
	return self.sequencer.appendStatement(ctx, self.networkId, signedBytes, func(state *ConfigState) error {
		admitted, err := self.admitted(state, caller)
		if admitted || err != nil {
			return err
		}
		signed := &bridge.Signed{}
		if proto.Unmarshal(signedBytes, signed) != nil {
			return configLogUnadmitted()
		}
		if caller.joinAt != nil {
			return storagePairedJoinDelta(state, caller, signed)
		}
		if len(signed.GetSignerId()) == len(Id{}) && len(signed.GetKeyId()) == sha256.Size {
			return nil
		}
		if bridge.SignedType(signed.GetType()) == bridge.SignedType_SIGNED_SIDECAR_ADMIT {
			admit := &protocol.SidecarAdmit{}
			if proto.Unmarshal(signed.GetBody(), admit) == nil && bytes.Equal(admit.GetSidecarId(), caller.SidecarId.Bytes()) &&
				len(caller.IdentityPublicKey) != 0 && bytes.Equal(admit.GetIdentityPublicKey(), caller.IdentityPublicKey) {
				return nil
			}
		}
		return configLogUnadmitted()
	})
}

// A same-key join grants no recovery path or other log write. The verifier checks the signature,
// signer's authority and every admission rule before the statement takes effect.
func storagePairedJoinDelta(state *ConfigState, caller ConfigLogCaller, signed *bridge.Signed) error {
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || len(signed.GetKeyId()) != 0 ||
		len(signed.GetSignerId()) != len(Id{}) || len(signed.GetSignature()) == 0 {
		return configLogUnadmitted()
	}
	admit := &protocol.SidecarAdmit{}
	if proto.Unmarshal(signed.GetBody(), admit) != nil || !bytes.Equal(admit.GetIdentityPublicKey(), caller.IdentityPublicKey) ||
		!bytes.Equal(admit.GetNetworkId(), state.networkId.Bytes()) || admit.GetCapabilities()&^configKnownCapabilities != 0 {
		return configLogUnadmitted()
	}
	admission, err := configSidecarAdmission(admit)
	if err != nil || admission.sidecarId != caller.SidecarId || !state.checkAdmissionPosition(admit, admission, state.timeMs) {
		return configLogUnadmitted()
	}
	return nil
}

// §7.9's base row for a caller. Only an admitted caller posts a base, but for
// base 1 with its Genesis, which the holder's own sidecar posts in process
// before any admission. A Genesis must name the caller as its owner, by
// sidecar and identity key.
func (self *ConfigLogRoutes) PostConfigProjection(ctx context.Context, caller ConfigLogCaller, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	if base == nil || len(base.SignedHeader) == 0 {
		return nil, configLogBadRequest(errors.New("a signed header is required"))
	}
	return self.sequencer.appendBase(ctx, self.networkId, &ConfigLogBase{
		SignedHeader: base.SignedHeader, Rows: base.Rows, Genesis: base.Genesis, ConfigPushes: base.ConfigPushes,
	}, func(state *ConfigState) error {
		admitted, err := self.admitted(state, caller)
		if err != nil {
			return err
		}
		if !admitted && (!caller.InProcess || base.Genesis == nil) {
			return configLogUnadmitted()
		}
		if base.Genesis == nil {
			return nil
		}
		genesis, err := configParseGenesis(base.Genesis)
		if err != nil {
			return err
		}
		if !bytes.Equal(genesis.GetOwnerSidecarId(), caller.SidecarId.Bytes()) || (!(caller.InProcess && len(caller.IdentityPublicKey) == 0) &&
			!bytes.Equal(genesis.GetOwnerIdentityPublicKey(), caller.IdentityPublicKey)) {
			return configLogUnadmitted()
		}
		return nil
	})
}

// The in-process client of a store's log routes, for the holder's own
// sidecar: a ConfigProjectionReader, ConfigBasePublisher and
// ConfigReseedPoster with no stream and no token.
type ConfigSequencerClient struct {
	routes *ConfigLogRoutes
	caller ConfigLogCaller
}

var (
	_ ConfigProjectionReader = (*ConfigSequencerClient)(nil)
	_ ConfigBasePublisher    = (*ConfigSequencerClient)(nil)
	_ ConfigReseedPoster     = (*ConfigSequencerClient)(nil)
	_ SigningKeyFetcher      = (*ConfigSequencerClient)(nil)
)

// A client that calls routes as caller, marked in process. The identity key
// is copied.
func NewConfigSequencerClient(routes *ConfigLogRoutes, caller ConfigLogCaller) *ConfigSequencerClient {
	caller.InProcess = true
	caller.IdentityPublicKey = bytes.Clone(caller.IdentityPublicKey)
	return &ConfigSequencerClient{routes: routes, caller: caller}
}

// Reads a page through the routes as this caller.
func (self *ConfigSequencerClient) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return self.routes.ReadConfigProjection(ctx, self.caller, after)
}

// SigningKeyFetcher through the routes as this caller.
func (self *ConfigSequencerClient) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	return self.routes.GetSigningKey(ctx, self.caller, keyHash)
}

// Posts a statement through the routes as this caller.
func (self *ConfigSequencerClient) PostConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	return self.routes.PostConfigDelta(ctx, self.caller, signed)
}

// Posts a base through the routes as this caller.
func (self *ConfigSequencerClient) PostConfigProjection(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	return self.routes.PostConfigProjection(ctx, self.caller, base)
}

// ConfigBasePublisher's name for PostConfigProjection.
func (self *ConfigSequencerClient) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	return self.PostConfigProjection(ctx, base)
}

// Posts a re-seed upload through the routes as this caller.
func (self *ConfigSequencerClient) PostConfigReseed(ctx context.Context, upload *ConfigReseedUpload) (*ConfigReseedAnswer, error) {
	return self.routes.PostConfigReseed(ctx, self.caller, upload)
}

// §7.9's site-loss row for a caller: holds a copy of the upload and adopts
// once enough members' uploads agree.
func (self *ConfigLogRoutes) PostConfigReseed(ctx context.Context, caller ConfigLogCaller, upload *ConfigReseedUpload) (*ConfigReseedAnswer, error) {
	return self.postConfigReseed(ctx, caller, upload, false)
}

// The re-seed route. Outside a restore it only confirms, to an eligible
// uploader, that the upload holds the committed tip, and otherwise answers
// restore_required. During one it judges the caller against the newest state
// proved on the floor's chain, holds the upload within the store's budget,
// and tries an adoption over the held uploads of the same Genesis: no run yet
// answers an empty reply, and a run is restored and answered with its tip.
// owned says the upload's buffers are the route's to keep.
func (self *ConfigLogRoutes) postConfigReseed(ctx context.Context, caller ConfigLogCaller, upload *ConfigReseedUpload, owned bool) (*ConfigReseedAnswer, error) {
	if upload == nil {
		return nil, configLogBadRequest(errors.New("a config reseed upload is required"))
	}
	self.uploadLock.Lock()
	defer self.uploadLock.Unlock()
	if err := self.sequencer.checkMoved(self.networkId); err != nil {
		return nil, err
	}
	if !self.uploadsAsItself(caller) {
		return nil, configLogUnadmitted()
	}
	checkpoint, state, err := self.reseedState(ctx)
	if err != nil {
		return nil, err
	}
	if err := checkpoint.movedRefusal(); err != nil {
		return nil, err
	}
	if !checkpoint.restoring() {
		if err := checkpoint.refusal(); err != nil {
			return nil, err
		}
	}
	if !checkpoint.restoring() && (state == nil || checkpoint.Committed == nil) {
		return nil, configSequencerRestoreRequired()
	}
	floor := checkpoint.Floor
	if checkpoint.Writing != nil {
		floor = checkpoint.Writing
	}
	var guard *ConfigAdoptedRun
	if checkpoint.restoring() {
		guard = self.restoreCallerState(floor, state, caller.SidecarId, upload)
		if guard == nil {
			return nil, configLogUnadmitted()
		}
		state = guard.state
	}
	admitted, err := self.admitted(state, caller)
	if err != nil || !admitted {
		return nil, configLogUnadmitted()
	}
	if _, ok := configAdoptUploader(state, caller.SidecarId); !ok {
		return nil, configLogUnadmitted()
	}
	if !checkpoint.restoring() {
		if configUploadHoldsPin(self.networkId, upload, checkpoint.Committed) {
			return &ConfigReseedAnswer{Tip: checkpoint.Committed, Written: true}, nil
		}
		return nil, configSequencerRestoreRequired()
	}
	if err := self.holdUpload(caller, upload, owned); err != nil {
		return nil, err
	}
	uploads := make([]ConfigAdoptUpload, 0, len(self.uploads))
	for id, record := range self.uploads {
		if !bytes.Equal(record.value.SignedGenesis, upload.SignedGenesis) {
			continue
		}
		admitted, err := self.admitted(state, record.caller)
		if err != nil || !admitted {
			continue
		}
		uploads = append(uploads, ConfigAdoptUpload{SidecarId: id, Upload: record.value})
	}
	run, err := adoptConfigUploads(self.sequencer.settings.Verifier, floor, uploads, guard)
	if errors.Is(err, ErrConfigAdoptNoRun) {
		return &ConfigReseedAnswer{}, nil
	}
	if err != nil {
		return nil, configSequencerRefused(nil, err)
	}
	if err := self.sequencer.Restore(ctx, self.networkId, run); err != nil {
		return nil, err
	}
	clear(self.uploads)
	return &ConfigReseedAnswer{Tip: run.Tip(), StoppedAt: run.StoppedAt(), Written: true}, nil
}

// Whether a caller may upload under the id it names: one that shows a key is
// judged by its row, and one inside the process, which shows none, must be the
// holder's own device. An export's holder could otherwise lift a restore's
// wait by naming any device of its log.
func (self *ConfigLogRoutes) uploadsAsItself(caller ConfigLogCaller) bool {
	if !caller.InProcess || len(caller.IdentityPublicKey) != 0 {
		return true
	}
	return self.settings.HolderId != nil && caller.SidecarId != (Id{}) && caller.SidecarId == self.settings.HolderId()
}

// Resolve caller standing from the newest proved state on the floor's chain.
func (self *ConfigLogRoutes) restoreCallerState(floor *bridge.AuthPin, local *ConfigState, callerId Id, upload *ConfigReseedUpload) *ConfigAdoptedRun {
	if !validConfigAdoptionPin(floor) || (local != nil && local.genesisChain != bridge.GenesisChain(upload.SignedGenesis)) {
		return nil
	}
	var latest *ConfigAdoptedRun
	if local != nil {
		latest = &ConfigAdoptedRun{state: local}
	}
	verify := func(proof *ConfigReseedUpload) error {
		if len(proof.Entries) == 0 || !bytes.Equal(upload.SignedGenesis, proof.SignedGenesis) {
			return nil
		}
		run, err := verifyConfigAdoptRun(self.sequencer.settings.Verifier, proof.SignedGenesis, proof.Entries, configAdoptRows(proof.Rows))
		if err != nil || run.state.NetworkId() != self.networkId || !run.onChain(floor) {
			return nil
		}
		latest, err = latestConfigAdoptRun(latest, run)
		return err
	}
	if err := verify(upload); err != nil {
		return nil
	}
	now := self.sequencer.settings.Clock.Now()
	for id, previous := range self.uploads {
		if id == callerId || self.settings.ReseedUploadTtl <= now.Sub(previous.at) {
			continue
		}
		if err := verify(previous.value); err != nil {
			return nil
		}
	}
	if latest == nil || !latest.onChain(floor) {
		return nil
	}
	return latest
}

// The checkpoint and the caught-up state, read under the network's gate. No
// state when a half-written adoption has left entries without their Genesis.
func (self *ConfigLogRoutes) reseedState(ctx context.Context) (ConfigSequencerCheckpoint, *ConfigState, error) {
	network, err := self.sequencer.acquire(ctx, self.networkId)
	if err != nil {
		return ConfigSequencerCheckpoint{}, nil, err
	}
	defer self.sequencer.release(network, true)
	if err := self.sequencer.checkpointRead(ctx, network); err != nil {
		return ConfigSequencerCheckpoint{}, nil, err
	}
	if err := self.sequencer.catchUp(ctx, network); err != nil {
		if network.checkpoint.Writing != nil && errors.Is(err, ErrConfigSequencerGenesisMissing) {
			return network.checkpoint, nil, nil
		}
		return ConfigSequencerCheckpoint{}, nil, err
	}
	var state *ConfigState
	if network.log != nil {
		state = network.log.State()
	}
	return network.checkpoint, state, nil
}

// Whether an upload names a pin, among its pins or as one of its entries.
func configUploadHoldsPin(id Id, upload *ConfigReseedUpload, pin *bridge.AuthPin) bool {
	for _, candidate := range upload.Pins {
		if equalConfigAdoptionPin(candidate, pin) {
			return true
		}
	}
	for _, body := range upload.Entries {
		entry, err := parseConfigSequencerEntry(id, body)
		if err == nil && equalConfigAdoptionPin(entry.pin, pin) {
			return true
		}
	}
	return false
}

// Keeps a caller's upload in place of its last, after dropping the expired
// ones, unless the held uploads would then pass the count or byte budget. An
// upload that is not owned is copied first.
func (self *ConfigLogRoutes) holdUpload(caller ConfigLogCaller, upload *ConfigReseedUpload, owned bool) error {
	now := self.sequencer.settings.Clock.Now()
	size := int64(len(upload.SignedGenesis))
	for _, bodies := range [][][]byte{upload.Entries, upload.Rows, upload.ConfigPushes} {
		for _, body := range bodies {
			size += int64(len(body))
		}
	}
	for _, pin := range upload.Pins {
		size += int64(proto.Size(pin))
	}
	total, count := size, 1
	for other, record := range self.uploads {
		if self.settings.ReseedUploadTtl <= now.Sub(record.at) {
			delete(self.uploads, other)
		} else if other != caller.SidecarId {
			total += record.bytes
			count++
		}
	}
	if self.settings.ReseedUploadCount < count || self.settings.ReseedUploadByteCount < total {
		return configSequencerUnavailable(nil, errors.New("config reseed uploads exceed the store's budget"))
	}
	// The wire decoder owns its buffers. A typed caller may reuse its
	// buffers when PostConfigReseed returns.
	if !owned {
		clone := func(bodies [][]byte) [][]byte {
			cloned := make([][]byte, 0, len(bodies))
			for _, body := range bodies {
				cloned = append(cloned, bytes.Clone(body))
			}
			return cloned
		}
		copied := &ConfigReseedUpload{
			SignedGenesis: bytes.Clone(upload.SignedGenesis), Entries: clone(upload.Entries),
			Rows: clone(upload.Rows), ConfigPushes: clone(upload.ConfigPushes),
		}
		for _, pin := range upload.Pins {
			if pin != nil {
				copied.Pins = append(copied.Pins, proto.Clone(pin).(*bridge.AuthPin))
			}
		}
		upload = copied
	}
	caller.IdentityPublicKey = bytes.Clone(caller.IdentityPublicKey)
	self.uploads[caller.SidecarId] = configLogRouteUpload{at: now, bytes: size, caller: caller, value: upload}
	return nil
}

// A pin as the routes' JSON carries it, nil for nil.
func configLogPinReply(pin *bridge.AuthPin) *sidecarConfigPinReply {
	if pin == nil {
		return nil
	}
	return &sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()}
}

// Serves the log routes to the stream's authenticated StoragePeer, which
// must be of this network and, unless in process, a classified client: GET
// /network/config/projection, streamed from Blobs, GET
// /sidecar/signing-key/<hex hash>, and POST /network/config/delta,
// /network/config/projection, /network/config/reseed,
// /network/config/handoff and /network/config/release, with api's bodies
// and codes.
func (self *ConfigLogRoutes) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	peer, ok := StoragePeerOf(req.Context())
	if !ok || peer.NetworkId != self.networkId ||
		(!peer.InProcess && (peer.ClientId == (Id{}) ||
			(peer.Class != StoragePeerAdmitted && peer.Class != StoragePeerUnadmitted && peer.Class != StoragePeerJoining &&
				peer.Class != StoragePeerLeft))) ||
		peer.Class == StoragePeerLeft && (req.Method != http.MethodGet || req.URL.Path != "/network/config/projection") {
		configLogWriteError(w, configLogUnadmitted())
		return
	}
	caller := ConfigLogCaller{SidecarId: peer.SidecarId, IdentityPublicKey: peer.IdentityPublicKey, InProcess: peer.InProcess}
	ctx := req.Context()
	if peer.Class == StoragePeerJoining {
		// the log and the keys its rows name by hash
		projection := req.Method == http.MethodGet &&
			(req.URL.Path == "/network/config/projection" || strings.HasPrefix(req.URL.Path, storageSigningKeyRoutePrefix))
		delta := req.Method == http.MethodPost && req.URL.Path == "/network/config/delta"
		if peer.InProcess || peer.Tagged || peer.joinAt == nil || (!projection && !delta) ||
			self.verifyPairedJoin == nil || !self.verifyPairedJoin(ctx, peer) {
			configLogWriteError(w, configLogUnadmitted())
			return
		}
		caller.joinAt = peer.joinAt
	}
	var result any
	var err error
	switch {
	case req.Method == http.MethodGet && req.URL.Path == "/network/config/projection":
		var after uint64
		if query := req.URL.Query().Get("after"); query != "" {
			after, err = strconv.ParseUint(query, 10, 64)
			if err != nil {
				configLogWriteError(w, configLogBadRequest(err))
				return
			}
		}
		plan, err := self.sequencer.planRead(ctx, self.networkId, after, true, func(state *ConfigState) (uint64, error) {
			if _, err := self.admitted(state, caller); err != nil {
				return 0, err
			}
			if peer.Class != StoragePeerLeft {
				return 0, nil
			}
			// what the store did since it left this caller is its holder's own
			until := state.SidecarRow(caller.SidecarId).GetRevokedAt()
			if until == 0 {
				return 0, configLogUnadmitted()
			}
			return until, nil
		})
		if err != nil {
			configLogWriteError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		counted := &configLogCountingWriter{w: w}
		if err := self.sequencer.writePlannedProjection(ctx, counted, plan); err != nil {
			if counted.count == 0 {
				configLogWriteError(w, configSequencerUnavailable(nil, err))
				return
			}
			// a partial body must not read as a whole projection
			panic(http.ErrAbortHandler)
		}
		return
	case req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, storageSigningKeyRoutePrefix):
		keyHash, decodeErr := hex.DecodeString(strings.TrimPrefix(req.URL.Path, storageSigningKeyRoutePrefix))
		if decodeErr != nil || len(keyHash) != bridge.SigningKeyHashSize {
			configLogWriteError(w, configLogBadRequest(errors.New("a signing key is named by its hash in hex")))
			return
		}
		var publicKey []byte
		publicKey, err = self.GetSigningKey(ctx, caller, [bridge.SigningKeyHashSize]byte(keyHash))
		result = &sidecarSigningKeyReply{SigningKey: publicKey}
	case req.Method == http.MethodPost && req.URL.Path == "/network/config/delta":
		var args sidecarConfigDeltaWire
		if err = self.decode(w, req, &args); err == nil {
			var pin *bridge.AuthPin
			pin, err = self.PostConfigDelta(ctx, caller, args.Signed)
			result = configLogPinReply(pin)
		}
	case req.Method == http.MethodPost && req.URL.Path == "/network/config/projection":
		var args sidecarConfigProjectionPublishWire
		if err = self.decode(w, req, &args); err == nil {
			var pin *bridge.AuthPin
			pin, err = self.PostConfigProjection(ctx, caller, &ConfigBasePublish{
				SignedHeader: args.SignedHeader, Rows: args.Rows, Genesis: args.Genesis, ConfigPushes: args.ConfigPushes,
			})
			result = configLogPinReply(pin)
		}
	case req.Method == http.MethodPost && req.URL.Path == "/network/config/release":
		var args sidecarConfigPinReply
		if err = self.decode(w, req, &args); err == nil {
			var pin *bridge.AuthPin
			pin, err = self.PostConfigRelease(ctx, caller, &bridge.AuthPin{Version: args.N, Chain: args.Chain})
			result = configLogPinReply(pin)
		}
	case req.Method == http.MethodPost && req.URL.Path == "/network/config/reseed":
		var args sidecarConfigReseedWire
		if err = self.decode(w, req, &args); err == nil {
			upload := &ConfigReseedUpload{SignedGenesis: args.Genesis, Entries: args.Entries, Rows: args.Rows, ConfigPushes: args.ConfigPushes}
			for _, pin := range args.Pins {
				if pin != nil {
					upload.Pins = append(upload.Pins, &bridge.AuthPin{Version: pin.N, Chain: pin.Chain})
				}
			}
			var answer *ConfigReseedAnswer
			answer, err = self.postConfigReseed(ctx, caller, upload, true)
			if err == nil {
				result = &sidecarConfigReseedReply{
					Tip: configLogPinReply(answer.Tip), StoppedAt: answer.StoppedAt, Written: answer.Written,
				}
			}
		}
	case req.Method == http.MethodPost && req.URL.Path == "/network/config/handoff":
		var args sidecarConfigHandoffWire
		if err = self.decode(w, req, &args); err == nil {
			tip := &bridge.AuthPin{}
			if args.Tip != nil {
				tip = &bridge.AuthPin{Version: args.Tip.N, Chain: args.Tip.Chain}
			}
			err = self.PostConfigHandoff(ctx, caller, tip)
			result = configLogPinReply(tip)
		}
	default:
		http.NotFound(w, req)
		return
	}
	if err != nil {
		configLogWriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// A 400 config_refused around err.
func configLogBadRequest(err error) error {
	return &ConfigSequencerError{Status: http.StatusBadRequest, Code: "config_refused", Err: err}
}

// Decodes one JSON body within RequestMaxByteCount, refusing anything after
// it.
func (self *ConfigLogRoutes) decode(w http.ResponseWriter, req *http.Request, result any) error {
	if self.settings.RequestMaxByteCount <= 0 {
		return configSequencerUnavailable(nil, errors.New("config request limit is unconfigured"))
	}
	body := http.MaxBytesReader(w, req.Body, self.settings.RequestMaxByteCount)
	defer body.Close()
	decoder := json.NewDecoder(body)
	if err := decoder.Decode(result); err != nil {
		return configLogBadRequest(err)
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return configLogBadRequest(errors.New("a config request carries one JSON body"))
	}
	return nil
}

// Writes an error as api does: a sequencer error's status and body, 429 with
// Retry-After for a rate limit, 429 with the quota refusal for a counted
// limit, and 503 unavailable for anything else.
func configLogWriteError(w http.ResponseWriter, err error) {
	var details *ConfigSequencerError
	var limit *ConfigSequencerLimitError
	var quota *ConfigSequencerQuotaError
	var result any
	status := http.StatusServiceUnavailable
	switch {
	case errors.As(err, &details):
		status, result = details.Status, details.HttpErrorResultBody()
	case errors.As(err, &limit):
		status, result = http.StatusTooManyRequests, limit.HttpErrorResultBody()
		w.Header().Set("Retry-After", strconv.Itoa(limit.RetryAfterSeconds()))
	case errors.As(err, &quota):
		status, result = http.StatusTooManyRequests, quota.Refusal
	default:
		result = (&ConfigSequencerError{Status: status, Code: "unavailable"}).HttpErrorResultBody()
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(result)
}

// The JSON error body: a fixed message for the code, the code, the tip when
// known, and the holder of a moved store.
func (self *ConfigSequencerError) HttpErrorResultBody() any {
	message := "The log is unavailable."
	switch self.Code {
	case "config_refused":
		message = "The statement fails at the tip."
	case "config_unadmitted", "config_no_log":
		message = "The caller is not admitted to the log."
	case "config_tip_moved":
		message = "The tip moved."
	case "feature_unsupported":
		message = "The base needs a feature this holder does not implement."
	case "local_store":
		message = "The log is held in a local store."
	case "local_store_moved":
		message = "The local store has moved."
	case "restore_required":
		message = "The local store must restore its log."
	case configHandoffNotStartedCode:
		message = "No move of this store to that device was started."
	}
	body := struct {
		Error  string                 `json:"error"`
		Code   string                 `json:"code"`
		Tip    *sidecarConfigPinReply `json:"tip,omitempty"`
		Holder string                 `json:"holder,omitempty"`
	}{Error: message, Code: self.Code, Tip: configLogPinReply(self.Tip)}
	if self.Holder != (Id{}) {
		body.Holder = self.Holder.String()
	}
	return body
}

// The JSON body of a rate limit: rate_limited with the wait.
func (self *ConfigSequencerLimitError) HttpErrorResultBody() any {
	return struct {
		Error        string `json:"error"`
		Code         string `json:"code"`
		RetryAfterMs uint32 `json:"retry_after_ms"`
	}{Error: "The network's log is at its append limit.", Code: "rate_limited", RetryAfterMs: self.RetryAfterMs}
}

// Writes one body: the raw bytes, which the page writer base64-encodes as
// they pass, so neither form is held whole.
type configLogBodyWriter func(io.Writer) error

// A body writer over bytes already in memory.
func configLogBytesBody(body []byte) configLogBodyWriter {
	return func(w io.Writer) error {
		_, err := w.Write(body)
		return err
	}
}

// Writes base64 directly to the socket without a second, encoded page.
func writeConfigLogProjection(w io.Writer, projection *ConfigProjection) error {
	bodies := func(values [][]byte) []configLogBodyWriter {
		writers := make([]configLogBodyWriter, len(values))
		for i, value := range values {
			writers[i] = configLogBytesBody(value)
		}
		return writers
	}
	var genesis configLogBodyWriter
	if len(projection.SignedGenesis) != 0 {
		genesis = configLogBytesBody(projection.SignedGenesis)
	}
	return writeConfigLogPage(w, genesis, bodies(projection.Entries), bodies(projection.Rows), projection.Tip, projection.More)
}

// The projection body, its fields in the order api writes them.
func writeConfigLogPage(w io.Writer, genesis configLogBodyWriter, entries []configLogBodyWriter, rows []configLogBodyWriter, tip *bridge.AuthPin, more bool) error {
	write := func(s string) error {
		_, err := io.WriteString(w, s)
		return err
	}
	writeBody := func(body configLogBodyWriter) error {
		if err := write("\""); err != nil {
			return err
		}
		encoder := base64.NewEncoder(base64.StdEncoding, w)
		if err := body(encoder); err != nil {
			return err
		}
		if err := encoder.Close(); err != nil {
			return err
		}
		return write("\"")
	}
	writeList := func(field string, values []configLogBodyWriter) error {
		if err := write("\"" + field + "\":["); err != nil {
			return err
		}
		for i, body := range values {
			if i != 0 {
				if err := write(","); err != nil {
					return err
				}
			}
			if err := writeBody(body); err != nil {
				return err
			}
		}
		return write("],")
	}
	if err := write("{"); err != nil {
		return err
	}
	if genesis != nil {
		if err := write("\"genesis\":"); err != nil {
			return err
		}
		if err := writeBody(genesis); err != nil {
			return err
		}
		if err := write(","); err != nil {
			return err
		}
	}
	if err := writeList("entries", entries); err != nil {
		return err
	}
	if err := writeList("rows", rows); err != nil {
		return err
	}
	if tip != nil {
		if err := write("\"tip\":"); err != nil {
			return err
		}
		if err := json.NewEncoder(w).Encode(configLogPinReply(tip)); err != nil {
			return err
		}
		if err := write(","); err != nil {
			return err
		}
	}
	return write(fmt.Sprintf("\"more\":%t}\n", more))
}

// Streams a planned page from Blobs, one object and one copy buffer at a
// time (§11.15's working set): the route's read, which holds no page whole.
func (self *ConfigSequencer) writePlannedProjection(ctx context.Context, w io.Writer, plan *configSequencerReadPlan) error {
	body := func(object configSequencerPlannedObject) configLogBodyWriter {
		return func(w io.Writer) error {
			return self.copyPlanned(ctx, w, object)
		}
	}
	bodies := func(objects []configSequencerPlannedObject) []configLogBodyWriter {
		writers := make([]configLogBodyWriter, len(objects))
		for i, object := range objects {
			writers[i] = body(object)
		}
		return writers
	}
	var genesis configLogBodyWriter
	if plan.genesis != nil {
		genesis = body(*plan.genesis)
	}
	return writeConfigLogPage(w, genesis, bodies(plan.entries), bodies(plan.rows), plan.tip, plan.more)
}

// Counts what a streamed answer has sent, since an error after its first
// byte can only end the connection.
type configLogCountingWriter struct {
	w     io.Writer
	count int64
}

// Writes through and counts the bytes sent.
func (self *configLogCountingWriter) Write(p []byte) (int, error) {
	n, err := self.w.Write(p)
	self.count += int64(n)
	return n, err
}
