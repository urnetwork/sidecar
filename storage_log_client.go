//go:build !ios_extension

// The network's authorization log over a store handle's transport (STORAGE-814 T13; §7.9's routes row; I-7): GET and
// POST /network/config/projection, POST /network/config/delta, POST /network/config/reseed, POST /network/config/handoff
// and POST /network/config/release, and the keys its rows name by hash, GET /sidecar/signing-key/<hex hash>, with the
// bodies and answers SidecarApi's routes take and give, and no credential. The store judges the caller by the peer its stream
// carries; the api jwt and DPoP proof never reach a store a device holds. A refusal is a *SidecarApiError with the
// body's code, as SidecarApi's are, so the callers' handling of 403, 409 and restore_required is one path for both
// backends. Every answer is read under ReplyMaxByteCount.
//
// Two answers are a held store's alone (STORAGE-814 T43). A holder that handed its log on answers each later call 409
// local_store_moved with the destination's sidecar_id (§7.9's handoff row), which is a *StorageLogMovedError here: a
// claim, which a device follows only to the holder the store's designation, or for the hosted store its tier, names
// (Sidecar.FollowStoreMoved). And where the holder is another device that cannot be reached, the transport's dial
// answers *EvsHolderOfflineError (storage_current_remote.go), which every call hands on unchanged: a statement needs
// its log's sequencer (D-SDK-37).
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What NewStorageLogClient takes; nil takes the defaults.
type StorageLogClientSettings struct {
	// The largest answer read, including a projection page as the log writes it.
	ReplyMaxByteCount int64
	// The largest refusal body decoded. Zero uses the default.
	RefusalMaxByteCount int64
	// nil is real time.
	Clock Clock
}

// The defaults, on real time.
func DefaultStorageLogClientSettings() *StorageLogClientSettings {
	return &StorageLogClientSettings{
		ReplyMaxByteCount:   16 * 1024 * 1024,
		RefusalMaxByteCount: 64 * 1024,
	}
}

// The code of the log's 409 once its store's log is sequenced by another holder (§7.9's handoff row).
const storageLogMovedCode = "local_store_moved"

// The code of api's 409 for a network whose log a local store holds, which names no holder.
const storageLogLocalCode = "local_store"

// The code of the log's 409 where its holder runs no move of the store to the device that asks for the log.
const configHandoffNotStartedCode = "handoff_not_started"

// No whole move to that device runs on the log's holder.
var ErrConfigHandoffNotStarted = errors.New("no move of this store to that device was started")

const storageLogProjectionRoute = "GET /network/config/projection"

// api's GET /sidecar/signing-key/<hex hash>, which a holder answers from its log.
const storageSigningKeyRoutePrefix = "/sidecar/signing-key/"

// The log's 409 local_store_moved: the store handed its log on, and Holder sequences it now. A claim of the holder
// that answered, never followed on its word alone (Sidecar.FollowStoreMoved). It is the refusal's *SidecarApiError
// too, through Unwrap, so a caller that reads a status or a code reads it as before.
type StorageLogMovedError struct {
	// The destination's sidecar_id, or the zero Id for a handoff to the hosted store.
	Holder Id
	// The refusal itself: its route, status and code.
	Err *SidecarApiError
}

// The refusal's own text: the holder is an id, which no error text carries (I-13).
func (self *StorageLogMovedError) Error() string {
	return self.Err.Error()
}

// The refusal, for errors.As.
func (self *StorageLogMovedError) Unwrap() error {
	return self.Err
}

// A non-2xx answer as its error: the *SidecarApiError every backend's caller reads, inside a *StorageLogMovedError
// where the answer is 409 local_store_moved with a valid destination. The handoff guard omits the holder for hosted.
func storageLogRefusal(apiError *SidecarApiError, body []byte) error {
	if apiError.Status != http.StatusConflict || apiError.Code != storageLogMovedCode {
		return apiError
	}
	named := struct {
		Holder json.RawMessage `json:"holder"`
	}{}
	if err := json.Unmarshal(body, &named); err != nil {
		return apiError
	}
	moved := &StorageLogMovedError{Err: apiError}
	if len(named.Holder) != 0 {
		var holderText string
		if err := json.Unmarshal(named.Holder, &holderText); err != nil {
			return apiError
		}
		holder, err := ParseId(holderText)
		if err != nil {
			return apiError
		}
		moved.Holder = holder
	}
	return moved
}

// The log's client over a transport with no credential.
type StorageLogClient struct {
	baseUrl   string
	transport http.RoundTripper
	settings  StorageLogClientSettings
	clock     Clock
	// The current store selection's typed refusal observer.
	observeStoreMove func(error)
}

var _ ConfigLogClient = (*StorageLogClient)(nil)

// A client of the log at baseUrl (absolute, no trailing slash) over transport.
func NewStorageLogClient(baseUrl string, transport http.RoundTripper, settings *StorageLogClientSettings) *StorageLogClient {
	if settings == nil {
		settings = DefaultStorageLogClientSettings()
	}
	config := *settings
	if config.RefusalMaxByteCount <= 0 {
		config.RefusalMaxByteCount = DefaultStorageLogClientSettings().RefusalMaxByteCount
	}
	return &StorageLogClient{baseUrl: baseUrl, transport: transport, settings: config, clock: clockOrReal(config.Clock)}
}

// Reads a successful response body under the client's reply limit.
type storageLogSuccessDecoder func(io.Reader, int64) error

// Sends one request with no credential. A successful answer can stream into its caller's decoder.
func (self *StorageLogClient) send(ctx context.Context, route string, method string, path string, args any, result any) error {
	var body []byte
	if args != nil {
		var err error
		if body, err = json.Marshal(args); err != nil {
			return fmt.Errorf("storage log %s: %w", route, ErrSidecarApiArgs)
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, self.baseUrl+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("storage log %s: a request that does not build", route)
	}
	if args != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := self.transport.RoundTrip(request)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if self.observeStoreMove != nil {
			self.observeStoreMove(storeTransportFailure{error: err})
		}
		return fmt.Errorf("storage log %s: %w", route, err)
	}
	defer response.Body.Close()
	success := 200 <= response.StatusCode && response.StatusCode < 300
	if decode, ok := result.(storageLogSuccessDecoder); ok && success {
		err := decode(response.Body, self.settings.ReplyMaxByteCount)
		if errors.Is(err, ErrBlobTooLarge) {
			return fmt.Errorf("storage log %s: an answer past %d bytes: %w", route, self.settings.ReplyMaxByteCount, ErrSidecarApiReply)
		}
		if err != nil {
			return fmt.Errorf("storage log %s: %w: %w", route, ErrSidecarApiReply, err)
		}
		return nil
	}
	replyLimit := self.settings.ReplyMaxByteCount
	if !success {
		replyLimit = min(replyLimit, self.settings.RefusalMaxByteCount)
	}
	reply, more, err := readSidecarApiBody(response.Body, replyLimit)
	if err != nil {
		return fmt.Errorf("storage log %s: the answer was cut short: %w", route, ErrSidecarApiReply)
	}
	if !success {
		if more {
			return fmt.Errorf("%w: %w", ErrSidecarApiReply, newSidecarApiError(route, response, nil, self.clock.Now))
		}
		refusal := storageLogRefusal(newSidecarApiError(route, response, reply, self.clock.Now), reply)
		if ctx.Err() == nil && self.observeStoreMove != nil {
			if _, moved := refusal.(*StorageLogMovedError); moved {
				self.observeStoreMove(refusal)
			}
		}
		return refusal
	}
	if more {
		return fmt.Errorf("storage log %s: an answer past %d bytes: %w", route, self.settings.ReplyMaxByteCount, ErrSidecarApiReply)
	}
	if result != nil && json.Unmarshal(reply, result) != nil {
		return fmt.Errorf("storage log %s: %w", route, ErrSidecarApiReply)
	}
	return nil
}

// The pin an answer carries, refused where it is no version and chain value.
func storageLogPin(route string, reply *sidecarConfigPinReply) (*bridge.AuthPin, error) {
	if reply == nil || reply.N == 0 || len(reply.Chain) != sha256.Size {
		return nil, fmt.Errorf("storage log %s: %w", route, ErrSidecarApiReply)
	}
	return &bridge.AuthPin{Version: reply.N, Chain: reply.Chain}, nil
}

// Whether two pins are both set and name the same position and chain.
func equalConfigAdoptionPin(a *bridge.AuthPin, b *bridge.AuthPin) bool {
	return a != nil && b != nil && a.GetVersion() == b.GetVersion() && bytes.Equal(a.GetChain(), b.GetChain())
}

// GET /network/config/projection?after=.
func (self *StorageLogClient) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	reply := &sidecarConfigProjectionReply{}
	if err := self.readConfigProjection(ctx, after, reply); err != nil {
		return nil, err
	}
	projection := &ConfigProjection{SignedGenesis: reply.Genesis, Entries: reply.Entries, Rows: reply.Rows, More: reply.More}
	if reply.Tip != nil {
		tip, err := storageLogPin(storageLogProjectionRoute, reply.Tip)
		if err != nil {
			return nil, err
		}
		projection.Tip = tip
	}
	return projection, nil
}

// GET /sidecar/signing-key/<hex hash>, as SidecarApi's: a key the holder's log admitted, held to its hash here. A 404 is
// ErrSigningKeyUnknown beside the *SidecarApiError.
func (self *StorageLogClient) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	route := "GET " + storageSigningKeyRoutePrefix + "<hash>"
	reply := &sidecarSigningKeyReply{}
	err := self.send(ctx, route, http.MethodGet, storageSigningKeyRoutePrefix+hex.EncodeToString(keyHash[:]), nil, reply)
	if signingKeyApiUnknown(err) {
		return nil, errors.Join(err, ErrSigningKeyUnknown)
	}
	if err != nil {
		return nil, err
	}
	if !signingKeyHashes(reply.SigningKey, keyHash) {
		return nil, fmt.Errorf("storage log %s: %w", route, ErrSidecarApiReply)
	}
	return reply.SigningKey, nil
}

// Requests the projection after a position, using the caller's reply type or streaming decoder.
func (self *StorageLogClient) readConfigProjection(ctx context.Context, after uint64, result any) error {
	query := url.Values{"after": []string{strconv.FormatUint(after, 10)}}
	return self.send(ctx, storageLogProjectionRoute, http.MethodGet, "/network/config/projection?"+query.Encode(), nil, result)
}

// POST /network/config/delta.
func (self *StorageLogClient) PostConfigDelta(ctx context.Context, signed []byte) (*bridge.AuthPin, error) {
	route := "POST /network/config/delta"
	if len(signed) == 0 {
		return nil, fmt.Errorf("storage log %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	post := func() error {
		return self.send(ctx, route, http.MethodPost, "/network/config/delta", &sidecarConfigDeltaWire{Signed: signed}, reply)
	}
	err := post()
	if err != nil && ctx.Err() == nil && storageLogSessionMoved(err) {
		// Two devices that have just met move their session, as onto the direct path they find, and the stream that was on
		// the old one ends. The log answers a statement it holds with that entry (§7.9's retry identity), so the same bytes
		// go at once on a stream of the new session, and nobody is told that what they did waits.
		err = post()
	}
	if err != nil {
		return nil, err
	}
	return storageLogPin(route, reply)
}

// POST /network/config/projection: 409 is ErrConfigTipMoved and 403 ErrConfigRefused, as SidecarApi's, but for a
// 409 that says the log itself is elsewhere, local_store_moved or local_store, which planning the base again at a
// new tip would never pass: that answers as it came.
func (self *StorageLogClient) PostConfigProjection(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	route := "POST /network/config/projection"
	if base == nil || len(base.SignedHeader) == 0 || len(base.Rows) == 0 {
		return nil, fmt.Errorf("storage log %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	err := self.send(ctx, route, http.MethodPost, "/network/config/projection", &sidecarConfigProjectionPublishWire{
		SignedHeader: base.SignedHeader, Rows: base.Rows, Genesis: base.Genesis, ConfigPushes: base.ConfigPushes,
	}, reply)
	if err != nil {
		apiError := &SidecarApiError{}
		if errors.As(err, &apiError) {
			switch apiError.Status {
			case http.StatusConflict:
				if errors.Is(err, ErrSidecarApiReply) || apiError.Code == storageLogMovedCode || apiError.Code == storageLogLocalCode {
					return nil, err
				}
				return nil, fmt.Errorf("%w: %w", ErrConfigTipMoved, err)
			case http.StatusForbidden:
				return nil, fmt.Errorf("%w: %w", ErrConfigRefused, err)
			}
		}
		return nil, err
	}
	return storageLogPin(route, reply)
}

// ConfigBasePublisher.
func (self *StorageLogClient) PublishConfigBase(ctx context.Context, base *ConfigBasePublish) (*bridge.AuthPin, error) {
	return self.PostConfigProjection(ctx, base)
}

// POST /network/config/handoff's body, and its answer: the last entry the log is held at there.
type sidecarConfigHandoffWire struct {
	Tip *sidecarConfigPinReply `json:"tip"`
}

// POST /network/config/handoff (storage_log_handoff.go): asks the log's holder to stop at tip, which this device has
// written. ErrConfigTipMoved where the log went on meanwhile, ErrConfigHandoffNotStarted where no move to this device
// runs there, and a *StorageLogMovedError where the log went to another.
func (self *StorageLogClient) PostConfigHandoff(ctx context.Context, tip *bridge.AuthPin) error {
	route := "POST /network/config/handoff"
	if len(tip.GetChain()) != sha256.Size {
		return fmt.Errorf("storage log %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	err := self.send(ctx, route, http.MethodPost, "/network/config/handoff", &sidecarConfigHandoffWire{
		Tip: &sidecarConfigPinReply{N: tip.GetVersion(), Chain: tip.GetChain()},
	}, reply)
	if err != nil {
		apiError := &SidecarApiError{}
		if errors.As(err, &apiError) && apiError.Status == http.StatusConflict {
			switch apiError.Code {
			case "config_tip_moved":
				return fmt.Errorf("%w: %w", ErrConfigTipMoved, err)
			case configHandoffNotStartedCode:
				return fmt.Errorf("%w: %w", ErrConfigHandoffNotStarted, err)
			}
		}
		return err
	}
	stopped, err := storageLogPin(route, reply)
	if err != nil {
		return err
	}
	if !equalConfigAdoptionPin(stopped, tip) {
		return fmt.Errorf("storage log %s: %w", route, ErrSidecarApiReply)
	}
	return nil
}

// Whether a pin is set and carries a whole chain digest.
func validConfigAdoptionPin(pin *bridge.AuthPin) bool {
	return pin != nil && len(pin.GetChain()) == sha256.Size
}

// POST /network/config/release: the holder stops its log at tip, its newest entry, for this device, which its log names
// the store indexer. 409 is ErrConfigTipMoved for a log past tip, which goes on.
func (self *StorageLogClient) PostConfigRelease(ctx context.Context, tip *bridge.AuthPin) (*bridge.AuthPin, error) {
	route := "POST /network/config/release"
	if !validConfigAdoptionPin(tip) {
		return nil, fmt.Errorf("storage log %s: %w", route, ErrSidecarApiArgs)
	}
	reply := &sidecarConfigPinReply{}
	err := self.send(ctx, route, http.MethodPost, "/network/config/release", &sidecarConfigPinReply{N: tip.GetVersion(), Chain: tip.GetChain()}, reply)
	var refused *SidecarApiError
	if errors.As(err, &refused) && refused.Status == http.StatusConflict && refused.Code == "config_tip_moved" {
		return nil, errors.Join(ErrConfigTipMoved, err)
	}
	if err != nil {
		return nil, err
	}
	return storageLogPin(route, reply)
}

// POST /network/config/reseed.
func (self *StorageLogClient) PostConfigReseed(ctx context.Context, upload *ConfigReseedUpload) (*ConfigReseedAnswer, error) {
	route := "POST /network/config/reseed"
	if upload == nil {
		return nil, fmt.Errorf("storage log %s: %w", route, ErrSidecarApiArgs)
	}
	wire := &sidecarConfigReseedWire{
		Genesis: upload.SignedGenesis, Entries: upload.Entries, Rows: upload.Rows, ConfigPushes: upload.ConfigPushes,
	}
	for _, pin := range upload.Pins {
		wire.Pins = append(wire.Pins, &sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()})
	}
	reply := &sidecarConfigReseedReply{}
	if err := self.send(ctx, route, http.MethodPost, "/network/config/reseed", wire, reply); err != nil {
		return nil, err
	}
	answer := &ConfigReseedAnswer{StoppedAt: reply.StoppedAt, Written: reply.Written}
	if reply.Tip != nil {
		tip, err := storageLogPin(route, reply.Tip)
		if err != nil {
			return nil, err
		}
		answer.Tip = tip
	}
	return answer, nil
}
