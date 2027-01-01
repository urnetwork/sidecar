// Hosted authorization-log routes for a fake api. Ordinary reads and appends
// use the same sequencer as a store holder. The fake keeps only the hosted
// binding and forwarding checks and the fault fixtures.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Installs §16.6's spend check before the first append to this API.
func (self *FakeApi) SetConfigLogSpendCheck(check sidecar.AclSpendCheck) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.configLogSpendCheck = check
}

type fakeApiConfigSpendCheck struct {
	api *FakeApi
}

func (self fakeApiConfigSpendCheck) Spendable(state *sidecar.AclState, decision *sidecar.StoredApprovalDecision, action *sidecar.StoredCanonicalAction, spender sidecar.Id, pin *bridge.AuthPin, now time.Time) error {
	self.api.stateLock.Lock()
	check := self.api.configLogSpendCheck
	self.api.stateLock.Unlock()
	if check == nil {
		return sidecar.ErrAclSpendCheckUnbuilt
	}
	return check.Spendable(state, decision, action, spender, pin, now)
}

func (self *FakeApi) configCore() *sidecar.ConfigSequencer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.configSequencer == nil {
		settings := sidecar.DefaultConfigSequencerSettings()
		settings.Clock = self.clock
		settings.ReadPageCount = self.settings.ProjectionPageCount
		settings.ReadPageByteCount = self.settings.MaxRequestByteCount
		settings.AppendAttemptCount = self.settings.AppendAttemptCount
		settings.Verifier.Log = sidecar.NewNoopLogger()
		settings.Verifier.AclSpendCheck = fakeApiConfigSpendCheck{api: self}
		settings.Verifier.SigningKeys = self.configSigningKeysWithLock()
		self.configSequencer = sidecar.NewConfigSequencer(self.cluster, settings, &sidecar.ConfigSequencerHooks{
			Barrier: func(_ context.Context, step string, id sidecar.Id, _ uint64) error {
				if self.barriers != nil {
					switch step {
					case "verified":
						self.barriers.Hit("api.config.verified", id.String())
					case "put.after":
						self.barriers.Hit("api.config.appended", id.String())
					}
				}
				return nil
			},
			HideRead: func(id sidecar.Id, n uint64) bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return self.configDropped[id][n]
			},
		})
	}
	return self.configSequencer
}

// The keys every verifier of this api keeps, in memory and unbounded, as api's own look-up finds every key of the
// network (§6.9's keys row): one store for the sequencer's every log, so a log it restores from a base's rows finds
// the keys the entries before that base named. The caller holds stateLock.
func (self *FakeApi) configSigningKeysWithLock() *sidecar.SigningKeyStore {
	if self.configSigningKeys == nil {
		self.configSigningKeys = newFakeApiSigningKeys()
	}
	return self.configSigningKeys
}

func newFakeApiSigningKeys() *sidecar.SigningKeyStore {
	keySettings := sidecar.DefaultSidecarSigningKeySettings()
	keySettings.MemoryKeyCount = math.MaxInt
	store, err := sidecar.NewSigningKeyStore(&sidecar.SigningKeyStoreArgs{Settings: keySettings})
	if err != nil {
		panic(err)
	}
	return store
}

// The keys that the apis of this Net keep together, as all of api's servers look a key up in one database: a device asks
// the Net's own api for a key that an entry named which its network appended through the AdmissionTier's.
func (self *Net) apiSigningKeys() *sidecar.SigningKeyStore {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.configSigningKeys == nil {
		self.configSigningKeys = newFakeApiSigningKeys()
	}
	return self.configSigningKeys
}

// GET /sidecar/signing-key/<hex hash>: a key some verifier of this api applied, sidecar.ErrSigningKeyUnknown for none.
func (self *FakeApi) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	self.stateLock.Lock()
	store := self.configSigningKeysWithLock()
	self.stateLock.Unlock()
	return store.Lookup(ctx, keyHash)
}

// The shared store suite and existing fake callers receive the original error
// shape even though the verification and sequencing happen in the core.
type ConfigLogRefusal struct {
	Status int
	Tip    *bridge.AuthPin
	Err    error
}

func (self *ConfigLogRefusal) Error() string {
	return fmt.Sprintf("config log append %d: %v", self.Status, self.Err)
}

func (self *ConfigLogRefusal) Unwrap() error {
	return self.Err
}

func configLogSuiteAnswer(pin *bridge.AuthPin, err error) (*bridge.AuthPin, error) {
	if err == nil {
		return pin, nil
	}
	var refusal *sidecar.ConfigSequencerError
	if errors.As(err, &refusal) {
		return nil, &ConfigLogRefusal{Status: refusal.Status, Tip: refusal.Tip, Err: err}
	}
	return nil, err
}

// §7.9's statement row, through the shared core: the retry identity, then the verdict at the tip, then the append. A
// refusal comes back as a *ConfigLogRefusal.
func (self *FakeApi) AppendStatement(ctx context.Context, networkId sidecar.Id, signed []byte) (*bridge.AuthPin, error) {
	return configLogSuiteAnswer(self.configCore().AppendStatement(ctx, networkId, signed))
}

// §7.9's base row, through the shared core: a retry of the same base answers its entry; else the verdict at the tip
// and the config head's descent from configPushes, the rows, then the entry, and for base 1 the genesis after it
// (plan-TEAM-genesis-custody). genesis is nil but for base 1.
func (self *FakeApi) AppendBase(ctx context.Context, networkId sidecar.Id, signedHeader []byte, rows []byte, genesis []byte, configPushes [][]byte) (*bridge.AuthPin, error) {
	return configLogSuiteAnswer(self.configCore().AppendBase(ctx, networkId, &sidecar.ConfigLogBase{
		SignedHeader: signedHeader, Rows: rows, Genesis: genesis, ConfigPushes: configPushes,
	}))
}

// §7.9's tick row, through the shared core: api's own facts, checked by readers by content.
func (self *FakeApi) AppendTick(ctx context.Context, networkId sidecar.Id, tick *bridge.ApiTick) (*bridge.AuthPin, error) {
	return configLogSuiteAnswer(self.configCore().AppendTick(ctx, networkId, tick))
}

// Plants one forged entry in the test cluster. The production sequencer has
// no way to opt out of verifying a statement, base, or tick.
func (self *FakeApi) SequenceAnyway(ctx context.Context, networkId sidecar.Id, kind uint32, body []byte) (*bridge.AuthPin, error) {
	var pin *bridge.AuthPin
	for range self.settings.AppendAttemptCount {
		var err error
		pin, err = self.Tip(ctx, networkId)
		if err != nil {
			return nil, &ConfigLogRefusal{Status: http.StatusServiceUnavailable, Err: err}
		}
		if pin == nil {
			return nil, &ConfigLogRefusal{Status: http.StatusForbidden, Err: errors.New("a forged entry needs an existing test log")}
		}
		n := pin.GetVersion() + 1
		timeMs := self.clock.Now().UnixMilli()
		entry, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.AuthEntry{
			NetworkId: networkId.Bytes(), N: n, PrevChain: pin.GetChain(), Kind: kind, TimeMs: timeMs, Body: body,
		})
		if err != nil {
			return nil, &ConfigLogRefusal{Status: http.StatusInternalServerError, Err: err}
		}
		if self.barriers != nil {
			self.barriers.Hit("api.config.verified", networkId.String())
		}
		landed, err := self.putFixtureEntry(ctx, sidecar.ConfigEntryKey(networkId, n), entry)
		if self.barriers != nil {
			self.barriers.Hit("api.config.appended", networkId.String())
		}
		if err != nil {
			return nil, &ConfigLogRefusal{Status: http.StatusServiceUnavailable, Tip: pin, Err: err}
		}
		if !landed {
			continue
		}
		if err := self.configCore().Forget(ctx, networkId); err != nil {
			return nil, err
		}
		chain, err := bridge.AuthChainDigest(n, pin.GetChain(), kind, timeMs, body)
		if err != nil {
			return nil, err
		}
		return &bridge.AuthPin{Version: n, Chain: chain[:]}, nil
	}
	return nil, &ConfigLogRefusal{Status: http.StatusServiceUnavailable, Tip: pin, Err: errors.New("too many lost fixture log positions")}
}

// The test-only writer retries the same bytes while a position is absent.
// Different bytes mean that the outer loop must read the new tip.
func (self *FakeApi) putFixtureEntry(ctx context.Context, key string, entry []byte) (bool, error) {
	for range self.settings.AppendAttemptCount {
		_, err := self.cluster.PutIfNoneMatch(ctx, key, entry, nil)
		if err == nil {
			return true, nil
		}
		var unknown *sidecar.BlobUnknownError
		if !errors.Is(err, sidecar.ErrBlobPrecondition) && !errors.As(err, &unknown) {
			return false, err
		}
		object, err := self.cluster.Get(ctx, key)
		if errors.Is(err, sidecar.ErrBlobNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		held, err := io.ReadAll(io.LimitReader(object.Body, int64(len(entry))+1))
		object.Body.Close()
		return bytes.Equal(entry, held), err
	}
	return false, errors.New("the store never took the fixture entry")
}

// Withholds the entry at n from every later read, as a server hiding it would: a read stops before it, so a reader
// that holds proof of it treats itself as withheld (§7.9's retain row).
func (self *FakeApi) DropEntry(networkId sidecar.Id, n uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.configDropped[networkId] == nil {
		self.configDropped[networkId] = make(map[uint64]bool)
	}
	self.configDropped[networkId][n] = true
}

// The newest entry's pin as the store holds it, nil before base 1.
func (self *FakeApi) Tip(ctx context.Context, networkId sidecar.Id) (*bridge.AuthPin, error) {
	return self.configCore().Tip(ctx, networkId)
}

// What GET /network/config/projection answers.
type FakeApiProjection struct {
	// The Signed Genesis, verbatim, when the read starts at 0.
	SignedGenesis []byte
	// The entries after the position asked, verbatim and in order, from the retention point when that position is
	// before it; at most a page.
	Entries [][]byte
	// The rows of each base among Entries, by rows_sha256.
	Rows map[[sha256.Size]byte][]byte
	// The pin of the page's last entry, the store's newest unless More; nil when the page holds none.
	Tip *bridge.AuthPin
	// More entries follow the last one.
	More bool
}

// Reads the log through the shared core: the entries after after, a page at most, withholding what DropEntry
// dropped, with the rows of their bases when withRows and, from 0, the genesis. ErrFakeApiGenesisMissing while entry
// 1 exists without entry 0.
func (self *FakeApi) ReadProjection(ctx context.Context, networkId sidecar.Id, after uint64, withRows bool) (*FakeApiProjection, error) {
	read := self.configCore().ReadEntries
	if withRows {
		read = self.configCore().Read
	}
	projection, err := read(ctx, networkId, after)
	if err != nil {
		return nil, err
	}
	rows := make(map[[sha256.Size]byte][]byte, len(projection.Rows))
	for _, body := range projection.Rows {
		rows[sha256.Sum256(body)] = body
	}
	return &FakeApiProjection{
		SignedGenesis: projection.SignedGenesis, Entries: projection.Entries, Rows: rows, Tip: projection.Tip, More: projection.More,
	}, nil
}

func (self *FakeApi) rowsSource(ctx context.Context) sidecar.ConfigRowsOnlySource {
	return func(id sidecar.Id, hash []byte) ([]byte, error) {
		return self.configCore().ReadRows(ctx, id, hash)
	}
}

// Entry 1 exists and entry 0 does not yet: base 1's genesis step has not landed (plan-TEAM-genesis-custody #3, 503).
// The core's own error, so matching either matches both.
var ErrFakeApiGenesisMissing = sidecar.ErrConfigSequencerGenesisMissing

// The JSON shapes of §7.9's routes, which server's handlers answer alike (TEAM-M2-13, api/sidecar.yml).
type fakeApiConfigPin struct {
	N     uint64 `json:"n"`
	Chain []byte `json:"chain"`
}

func fakeApiPinJson(pin *bridge.AuthPin) *fakeApiConfigPin {
	if pin == nil {
		return nil
	}
	return &fakeApiConfigPin{N: pin.GetVersion(), Chain: pin.GetChain()}
}

type fakeApiConfigDeltaArgs struct {
	Signed []byte `json:"signed"`
}

type fakeApiConfigProjectionPublishArgs struct {
	SignedHeader []byte   `json:"signed_header"`
	Rows         []byte   `json:"rows"`
	Genesis      []byte   `json:"genesis,omitempty"`
	ConfigPushes [][]byte `json:"config_pushes,omitempty"`
}

type fakeApiConfigProjectionResult struct {
	Genesis []byte            `json:"genesis,omitempty"`
	Entries [][]byte          `json:"entries"`
	Rows    [][]byte          `json:"rows"`
	Tip     *fakeApiConfigPin `json:"tip,omitempty"`
	More    bool              `json:"more"`
}

// The routes, on the api's mux.
func (self *FakeApi) addConfigRoutes() {
	self.mux.HandleFunc("POST /network/config/delta", self.handleConfigDelta)
	self.mux.HandleFunc("POST /network/config/projection", self.handleConfigProjectionPublish)
	self.mux.HandleFunc("GET /network/config/projection", self.handleConfigProjection)
	self.mux.HandleFunc("POST /network/config/adopt", self.handleConfigAdopt)
	self.mux.HandleFunc("GET /sidecar/signing-key/{keyHash}", self.handleSigningKey)
	self.mux.HandleFunc("GET /network/storage/move", self.handleStorageMoves)
	self.mux.HandleFunc("POST /network/storage/move", self.handleStorageMoveReport)
}

// Whether the client's bound sidecar stands admitted at the network's tip, as api's admitted rule reads it.
func (self *FakeApi) admitted(ctx context.Context, client *fakeApiClient) bool {
	admitted, err := self.configCore().Admitted(ctx, client.networkId, client.sidecarId)
	return admitted && err == nil
}

// Writes an append's failure as api answers it: 403 or 409 with the tip, 503 otherwise.
func fakeApiAppendFailure(writer http.ResponseWriter, err error) {
	refusal := &ConfigLogRefusal{}
	if !errors.As(err, &refusal) {
		fakeApiRefuse(writer, http.StatusServiceUnavailable, "unavailable", "The log is unavailable.", nil)
		return
	}
	extra := map[string]any{}
	if refusal.Tip != nil {
		extra["tip"] = fakeApiPinJson(refusal.Tip)
	}
	switch refusal.Status {
	case http.StatusForbidden:
		fakeApiRefuse(writer, refusal.Status, "config_refused", "The statement fails at the tip.", extra)
	case http.StatusConflict:
		fakeApiRefuse(writer, refusal.Status, "config_tip_moved", "The tip moved.", extra)
	default:
		fakeApiRefuse(writer, http.StatusServiceUnavailable, "unavailable", "The log is unavailable.", extra)
	}
}

// Where a network's posted statements go in place of this api's own log.
type fakeApiConfigDeltaRoute func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error)

// Sends every statement a client of networkId posts to route in place of this api's own log, nil to end it: a world
// whose log lives on another api, an admission tier's (suite_admission.go) or server's sequencer on T3, and whose real
// Sidecars enrolled here post to it (fs98.go). route answers as ConfigLogSequencer.AppendStatement does, a
// *ConfigLogRefusal for a 403 or a 409.
func (self *FakeApi) RouteConfigDelta(networkId sidecar.Id, route func(ctx context.Context, signedBytes []byte) (*bridge.AuthPin, error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if route == nil {
		delete(self.configDeltaRoutes, networkId)
		return
	}
	if self.configDeltaRoutes == nil {
		self.configDeltaRoutes = map[sidecar.Id]fakeApiConfigDeltaRoute{}
	}
	self.configDeltaRoutes[networkId] = route
}

func (self *FakeApi) configDeltaRoute(networkId sidecar.Id) fakeApiConfigDeltaRoute {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.configDeltaRoutes[networkId]
}

// POST /network/config/delta {signed}: an admitted client's statement, or an unadmitted client's recovery-signed one or
// its own admission by its pre-approved key's Delegation (fake_api_admission.go).
func (self *FakeApi) handleConfigDelta(writer http.ResponseWriter, request *http.Request) {
	client := self.client(request)
	if client == nil {
		fakeApiRefuse(writer, http.StatusUnauthorized, "unauthorized", "Unauthorized.", nil)
		return
	}
	if self.refuseLocalStore(writer, client.networkId) {
		return
	}
	args := &fakeApiConfigDeltaArgs{}
	if !self.readJson(writer, request, args) {
		return
	}
	accepted := false
	if finish := self.leaveAttempt(request.Context(), args.Signed, sidecar.Id{}); finish != nil {
		defer func() { finish(accepted) }()
	}
	if route := self.configDeltaRoute(client.networkId); route != nil {
		// the network's log is another api's (RouteConfigDelta), which judges the statement and its signer itself
		pin, err := route(request.Context(), args.Signed)
		if err != nil {
			fakeApiAppendFailure(writer, err)
			return
		}
		accepted = true
		fakeApiWriteJson(writer, http.StatusOK, fakeApiPinJson(pin))
		return
	}
	if !self.admitted(request.Context(), client) {
		signed := &bridge.Signed{}
		recovery := proto.Unmarshal(args.Signed, signed) == nil && len(signed.GetSignerId()) == len(sidecar.Id{}) && len(signed.GetKeyId()) == sha256.Size
		if !recovery && !self.filesOwnAdmission(client, signed) {
			fakeApiRefuse(writer, http.StatusForbidden, "config_unadmitted", "An unadmitted client posts a recovery-signed statement or its own pre-approved admission only.", nil)
			return
		}
	}
	// what the log's rule cannot judge: a forwarding Delegation's host client (fake_api_forwarding.go)
	if err := self.checkForwardingHost(client.networkId, args.Signed); err != nil {
		fakeApiAppendFailure(writer, err)
		return
	}
	pin, err := self.AppendStatement(request.Context(), client.networkId, args.Signed)
	if err != nil {
		fakeApiAppendFailure(writer, err)
		return
	}
	accepted = true
	fakeApiWriteJson(writer, http.StatusOK, fakeApiPinJson(pin))
}

// POST /network/config/projection {signed_header, rows, genesis?, config_pushes}: a config writer's base, its config
// head reached by walking config_pushes (plan-TEAM-api-config-head-reach).
func (self *FakeApi) handleConfigProjectionPublish(writer http.ResponseWriter, request *http.Request) {
	client := self.client(request)
	if client == nil {
		fakeApiRefuse(writer, http.StatusUnauthorized, "unauthorized", "Unauthorized.", nil)
		return
	}
	if self.refuseLocalStore(writer, client.networkId) {
		return
	}
	args := &fakeApiConfigProjectionPublishArgs{}
	if !self.readJson(writer, request, args) {
		return
	}
	if args.Genesis == nil && !self.admitted(request.Context(), client) {
		fakeApiRefuse(writer, http.StatusForbidden, "config_unadmitted", "An unadmitted client publishes no base.", nil)
		return
	}
	pin, err := self.AppendBase(request.Context(), client.networkId, args.SignedHeader, args.Rows, args.Genesis, args.ConfigPushes)
	if err != nil {
		fakeApiAppendFailure(writer, err)
		return
	}
	fakeApiWriteJson(writer, http.StatusOK, fakeApiPinJson(pin))
}

// The signed entry that removed the sidecar a refused credential's client is bound to, nil where api names none (§7.10's
// refused row): a credential never minted or past its end, a client no sidecar binds, a log a local store holds, and a
// sidecar the log holds unrevoked or reaped by a tick.
func (self *FakeApi) refusedRemoval(request *http.Request) []byte {
	bearer, _ := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
	now := self.clock.Now()
	networkId, sidecarId, found := func() (sidecar.Id, sidecar.Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		client := self.bearerClients[bearer]
		if client == nil || !now.Before(client.expireTime) || !self.removedClientIds[client.clientId] {
			return sidecar.Id{}, sidecar.Id{}, false
		}
		binding := self.core.clientBindings[client.clientId]
		if binding == nil {
			return sidecar.Id{}, sidecar.Id{}, false
		}
		return client.networkId, binding.sidecarId, true
	}()
	if !found || self.LocalStore(networkId) {
		return nil
	}
	state, err := self.configCore().State(request.Context(), networkId)
	if err != nil || state == nil {
		return nil
	}
	revokedAt := state.SidecarRow(sidecarId).GetRevokedAt()
	if revokedAt == 0 {
		return nil
	}
	read, err := self.ReadProjection(request.Context(), networkId, revokedAt-1, false)
	if err != nil {
		return nil
	}
	for _, entryBytes := range read.Entries {
		entry := &bridge.AuthEntry{}
		if proto.Unmarshal(entryBytes, entry) == nil && entry.GetN() == revokedAt && entry.GetKind() == bridge.AuthEntryKindStatement {
			return entryBytes
		}
	}
	return nil
}

// GET /network/config/projection?after=n: the entries after n, verified by the caller against its own pin.
func (self *FakeApi) handleConfigProjection(writer http.ResponseWriter, request *http.Request) {
	client := self.client(request)
	if client == nil {
		if entryBytes := self.refusedRemoval(request); entryBytes != nil {
			fakeApiRefuse(writer, http.StatusUnauthorized, "sidecar_revoked", "Not authorized.", map[string]any{"revocation": entryBytes})
			return
		}
		fakeApiRefuse(writer, http.StatusUnauthorized, "unauthorized", "Unauthorized.", nil)
		return
	}
	if self.refuseLocalStore(writer, client.networkId) {
		return
	}
	after := uint64(0)
	if value := request.URL.Query().Get("after"); value != "" {
		parsed, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			fakeApiRefuse(writer, http.StatusBadRequest, "bad_request", "after is a position.", nil)
			return
		}
		after = parsed
	}
	read, err := self.ReadProjection(request.Context(), client.networkId, after, true)
	if errors.Is(err, ErrFakeApiGenesisMissing) {
		fakeApiRefuse(writer, http.StatusServiceUnavailable, "unavailable", "The log's genesis is not written yet.", nil)
		return
	}
	if err != nil {
		fakeApiRefuse(writer, http.StatusServiceUnavailable, "unavailable", "The log is unavailable.", nil)
		return
	}
	result := &fakeApiConfigProjectionResult{
		Genesis: read.SignedGenesis,
		Entries: read.Entries,
		Rows:    [][]byte{},
		Tip:     fakeApiPinJson(read.Tip),
		More:    read.More,
	}
	if result.Entries == nil {
		result.Entries = [][]byte{}
	}
	rowsShas := make([][sha256.Size]byte, 0, len(read.Rows))
	for rowsSha256 := range read.Rows {
		rowsShas = append(rowsShas, rowsSha256)
	}
	slices.SortFunc(rowsShas, func(a [sha256.Size]byte, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	for _, rowsSha256 := range rowsShas {
		result.Rows = append(result.Rows, read.Rows[rowsSha256])
	}
	fakeApiWriteJson(writer, http.StatusOK, result)
}

func (self *FakeApi) ReadConfigProjection(ctx context.Context, networkId sidecar.Id, after uint64) (*sidecar.ConfigProjection, error) {
	return (&FakeApiConfigReader{Api: self, NetworkId: networkId}).ReadConfigProjection(ctx, after)
}
