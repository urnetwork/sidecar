//go:build !ios_extension && !sidecar_http

// The device's client of the broker's enclave routes (DESIGN-COMPUTE §14.3, §11.3, §11.7; ENC-M14-07), over the
// Sidecar's compute service client: its service token for the compute audience and the ClientKey's proof of each
// request (§14.2), every body deterministic protobuf and every refusal the broker's JSON code (QD-1246):
//
//	Get        GET compute/v1/enclaves/{id}: compute-4's view of one enclave, held to its own id, a known state and
//	           role, a whole bootstrap hash and a port
//	Evidence   GET …/{id}/evidence?nonce=<64 lowercase hex>: step 5's answer to the device's own nonce, as the broker
//	           relays it, read for its form alone (CheckEnclaveEvidenceAnswer); EnclaveVerifier is what verifies it. The
//	           nonce is written as Chutes' evidence route writes one, the plan's reading of a query §14.3 gives no
//	           encoding
//	Create     POST compute/v1/enclaves under Idempotency-Key (kind 19's effect key), sent only for a shape the
//	           catalog offers: with no shape offered at all the request never leaves the device and
//	           ErrEnclaveNoProvider names the gates (§11.3); its answer is read as the new enclave's view, the plan's
//	           reading of a create §14.3 gives no answer body
//
// The broker's handlers for these routes are ENC-M14-05's; until it lands each answers not_built (503), which comes
// back typed. The list, provision, stop, start and delete routes take or answer bodies no format defines yet, so this
// client does not speak them (ENC-M14-05 and ENC-M14-08 define them).
//
// The catalog's shapes. This client alone offers none, so its own create answers ErrEnclaveNoProvider: what §11.3 says a
// device answers until a provider passes its gate. The host's provisioning source (EnclaveClientSettings.Provision)
// reads ENC's section of GET compute/v1/catalog (enclave_catalog.go) and gives the provisioner's client its shapes.
//
// A refusal is taken only in the shape the broker writes it (computeservice/engine_refusal.go): one Content-Type,
// application/json; an object of code, reason and retry_after_ms alone; a code the route answers with, at the status
// the broker's table gives it; a reason, a code word, only for a code with a closed set of them; and a positive retry
// time only on unavailable. Anything else is ErrComputeServiceAnswer, so no upstream text reaches a caller, and only a
// typed unauthenticated renews the token, once. Transport and credential errors come back as stable errors alone.
//
// Safe for concurrent use: the client holds only what it was built with.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

// The routes' paths and names, as §14.3 and the broker's route table write them (computeservice/routes_design.go):
// identifiers of the wire.
const (
	enclavesPath         = "/v1/enclaves"
	enclaveViewPath      = enclavesPath + "/"
	enclaveEvidenceTail  = "/evidence"
	enclaveViewRoute     = http.MethodGet + " " + enclavesPath + "/{id}"
	enclaveEvidenceRoute = http.MethodGet + " " + enclavesPath + "/{id}" + enclaveEvidenceTail
	enclaveCreateRoute   = http.MethodPost + " " + enclavesPath
	enclaveNonceQuery    = "nonce"
)

// The broker's refusal codes the enclave routes answer with, each at the one status the broker's table gives it
// (computeservice's computeRefusalStatuses): identifiers of the wire.
var enclaveRefusalStatuses = map[string]int{
	"invalid":                  http.StatusBadRequest,
	"unauthenticated":          http.StatusUnauthorized,
	"scope":                    http.StatusForbidden,
	"not_found":                http.StatusNotFound,
	"unavailable":              http.StatusServiceUnavailable,
	"upgrade_required":         http.StatusServiceUnavailable,
	"not_built":                http.StatusServiceUnavailable,
	"idempotency_key_required": http.StatusBadRequest,
	"capacity":                 http.StatusServiceUnavailable,
	"held":                     http.StatusTooManyRequests,
	"insufficient_quota":       http.StatusPaymentRequired,
	"disclosure_required":      http.StatusForbidden,
	"rate_limited":             http.StatusTooManyRequests,
	"suspended":                http.StatusForbidden,
	"region_refused":           http.StatusUnavailableForLegalReasons,
	"approval_refused":         http.StatusForbidden,
	"spent":                    http.StatusConflict,
}

// The codes every enclave route answers with: the guard's, the broker's own and the hold of an unbuilt handler.
var enclaveRefusalCommonCodes = []string{"invalid", "unauthenticated", "scope", "not_found", "unavailable", "upgrade_required", "not_built"}

// The codes a route answers with beyond the common ones: the create's admission and approval gates (§16.3, §16.6,
// §9.9, §17.2).
var enclaveRefusalRouteCodes = map[string][]string{
	enclaveCreateRoute: {
		"idempotency_key_required", "capacity", "held", "insufficient_quota", "disclosure_required", "rate_limited",
		"suspended", "region_refused", "approval_refused", "spent", enclaveDeviceLimitCode,
	},
}

// The broker's refusal of a create or start that would connect one device more than the plan lets connect at once, since a
// cloud computer counts as one device (owner decision 1515). It comes before a room or a hold, so nothing was made or
// paid. Its body holds limit and used, both of
// devices, and its status is 402 where a bigger plan has more, else 409. A start takes its predecessor's place and isn't refused by it.
const enclaveDeviceLimitCode = "device_limit"

// The plan's devices are all in use (enclaveDeviceLimitCode).
type EnclaveDeviceLimitError struct {
	// 0 where nobody said how many
	Limit int64
	Used  int64
}

func (self *EnclaveDeviceLimitError) Error() string {
	if self.Limit <= 0 {
		return "a cloud computer counts as a device, and as many as your plan allows at once are in use: disconnect one, or change your plan"
	}
	return fmt.Sprintf("a cloud computer counts as a device, and your plan allows %d at once, all in use: disconnect one, or change your plan", self.Limit)
}

// The codes that carry a reason from a closed set (the broker's ComputeRefusal.Reason); the others carry none.
var enclaveRefusalReasonCodes = []string{"insufficient_quota", "suspended", "approval_refused", "rate_limited"}

// The codes that may carry when to ask again.
var enclaveRefusalRetryCodes = []string{"unavailable", "held", "rate_limited"}

// The gates an enclave provider passes before its shapes enter the catalog (§4.7, §11.3): Hippius', Cathedral's and
// Lium's, the three CO-28 chose. Identifiers.
var enclaveProviderGates = []string{"G-PROV-hippius", "G-PROV-cathedral", "G-PROV-lium"}

// What the daemon answers for ErrEnclaveOwnStorage. It stands with the error, since an app without a daemon of its own reads it too.
const DaemonReasonOwnStorage = "own_storage"

// What the daemon answers for ErrEnclaveCreditFirst.
const DaemonReasonCreditFirst = "credit_first"

// What the daemon answers for an *EnclaveDeviceLimitError, with DaemonRpcErrorData.Limit and Used.
const DaemonReasonDeviceLimit = enclaveDeviceLimitCode

var (
	// The catalog offers no enclave shape: no provider has passed its gate (§11.3), so a create has nowhere to go. An
	// *EnclaveNoProviderError names the gates; its word is no_enclave_provider.
	ErrEnclaveNoProvider = errors.New("no_enclave_provider")
	// The network keeps its log on its own devices, as a free one does, so no server of ours can check the approval that
	// a cloud computer of ours needs, and none is rented to it (owner decision 1213). The refusal names no other way to
	// one: one in the person's own cloud needs no such check, and the app's page lists it where this build can make it.
	ErrEnclaveOwnStorage = errors.New("own_storage: URnetwork rents no cloud computer to a free network, since the approvals stay on your own devices")
	// The catalog offers enclave shapes, but none of the shape and providers asked.
	ErrEnclaveShapeUnoffered = errors.New("enclave: the catalog offers no such shape")
	// A broker that did not answer: the transport's own error, which may name a url or upstream text, kept private.
	errEnclaveReadTransport = errors.New("enclave broker read failed")
)

// No provider has passed its gate (§11.3): every enclave but one in the person's own cloud waits for one.
type EnclaveNoProviderError struct {
	// The gates, any one of which would let a provider's shapes into the catalog.
	Gates []string
}

// no_enclave_provider and the gates.
func (self *EnclaveNoProviderError) Error() string {
	return fmt.Sprintf("%s: no enclave provider has passed its gate (%s)", ErrEnclaveNoProvider, strings.Join(self.Gates, ", "))
}

// ErrEnclaveNoProvider.
func (self *EnclaveNoProviderError) Is(target error) bool {
	return target == ErrEnclaveNoProvider
}

// One enclave shape the catalog offers, on one provider.
type EnclaveShape struct {
	Provider string `json:"provider"`
	ShapeId  string `json:"shape_id"`
	Cpu      string `json:"cpu,omitempty"`
	Label    string `json:"label,omitempty"`
	// Zero means an older catalog gave no rate. A claimed region is never placement evidence.
	HourNanoUsd int64  `json:"hour_nano_usd,omitempty"`
	RegionClaim string `json:"region_claim,omitempty"`
}

// What says which enclave shapes the newest catalog offers (the file header).
type EnclaveShapeSource interface {
	// Every shape offered now; none, with no error, where the catalog offers none.
	EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error)
}

// The shapes of a client with no provisioning source: none (the file header).
type enclaveCatalogShapes struct{}

// See EnclaveShapeSource.
func (self enclaveCatalogShapes) EnclaveShapes(ctx context.Context) ([]*EnclaveShape, error) {
	return nil, nil
}

// The client's settings (QD-702).
type EnclaveClientSettings struct {
	// A native host may bind verified provider, approval, overlay and
	// lifecycle services at first use: `ur daemon` and the sdk give
	// EnclaveBrokerProvision (enclave_broker_source.go). The factory must
	// not call the launcher. Nil, the default, offers no provider.
	Provision func(*Sidecar) (EnclaveProvisionSource, *EnclaveLifecycle, error) `json:"-"`
	// Without a Provision, the device brings its own side of the rooms URnetwork's broker starts
	// (enclave_provision_broker.go), where the build has it. It opens nothing by itself: a machine is offered only
	// while the server sells it and the device's compute policy pins it. On.
	Rooms bool
	// What has the signed-in Owner or Admin make the key of the network's indexer enclave, which
	// EnclaveBrokerProvision's source needs for one: an EnclaveKeyRelay to the process they signed in to. It is asked
	// for POST /network/auth-keys with that enclave's two tags alone. Nil, the default, launches agents' enclaves alone.
	IndexerKeys EnclaveAdminCommandRunner `json:"-"`
	// The largest evidence answer read, in bytes: 4 MiB, room for the evidence, its event log and certificate table at
	// the formats' 1 MiB each, and the keys. GPU shapes (M15) raise it.
	EvidenceAnswerMaxByteCount int
}

// The client's defaults, the only place one is set.
func DefaultEnclaveClientSettings() *EnclaveClientSettings {
	return &EnclaveClientSettings{
		Rooms:                      true,
		EvidenceAnswerMaxByteCount: 4 * 1024 * 1024,
	}
}

// What newEnclaveClient builds on.
type enclaveClientArgs struct {
	// The compute service client, resolved at each call. Required.
	Compute func() (*ComputeServiceClient, error)
	// Nil takes the catalog's, which offers none (the file header).
	Shapes EnclaveShapeSource
	// Nil takes DefaultEnclaveFormatSettings and DefaultEnclaveClientSettings.
	Formats  *EnclaveFormatSettings
	Settings *EnclaveClientSettings
}

// The device's client of the broker's enclave routes. See the file header.
type EnclaveClient struct {
	compute  func() (*ComputeServiceClient, error)
	shapes   EnclaveShapeSource
	formats  *EnclaveFormatSettings
	settings *EnclaveClientSettings
	release  atomic.Pointer[HarnessRelease]

	sourceLock sync.Mutex
	unregister func()
	closed     bool
	launchLock sync.Mutex
	launch     *EnclaveLauncher
}

// A client over args.
func newEnclaveClient(args *enclaveClientArgs) *EnclaveClient {
	shapes := args.Shapes
	if shapes == nil {
		shapes = enclaveCatalogShapes{}
	}
	formats := args.Formats
	if formats == nil {
		formats = DefaultEnclaveFormatSettings()
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveClientSettings()
	}
	return &EnclaveClient{compute: args.Compute, shapes: shapes, formats: formats, settings: settings}
}

// The name the client registers its component under.
const enclaveClientComponentName = "enclave-client"

// Registers the client, which every Sidecar on a compute leg then constructs.
func init() {
	registerComputeComponent(enclaveClientComponentName, newSidecarEnclaveClient, (*EnclaveClient).close)
}

// The client over sidecar's compute service client, looked up at each call, since a Sidecar constructs its components
// before any can be looked up.
func newSidecarEnclaveClient(sidecar *Sidecar) (*EnclaveClient, error) {
	settings := sidecar.settings.Enclave
	if settings == nil {
		settings = DefaultEnclaveSettings()
	}
	return newEnclaveClient(&enclaveClientArgs{
		Compute:  sidecar.ComputeServiceClient,
		Formats:  settings.Formats,
		Settings: settings.Client,
	}), nil
}

// This Sidecar's enclave client, or an error wrapping ErrComputeComponentUnavailable that says why there is none.
func (self *Sidecar) EnclaveClient() (*EnclaveClient, error) {
	return sidecarComputeComponent[EnclaveClient](self, enclaveClientComponentName)
}

// The broker's view of enclaveId. A typed unauthenticated refusal renews the service token once; other typed refusals
// come back with the broker's retry time where it gave one.
func (self *EnclaveClient) Get(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error) {
	if _, err := self.computeClient(); err != nil {
		return nil, err
	}
	if enclaveId == (Id{}) {
		return nil, ErrComputeServiceRequest
	}
	body, err := self.send(ctx, enclaveViewRoute, http.MethodGet, enclaveViewPath+EvsKeyId(enclaveId), nil, "", nil, 0)
	if err != nil {
		return nil, err
	}
	return parseEnclaveView(enclaveId, body)
}

// Step 5's answer of enclaveId's newest incarnation to nonce, the device's own (EnclaveVerifier.Nonce), as the broker
// relays it: read for its form alone, verified by nothing here. ErrEnclaveEvidencePending while the broker has none.
func (self *EnclaveClient) Evidence(ctx context.Context, enclaveId Id, nonce []byte) (*protocol.EnclaveEvidenceAnswer, error) {
	if _, err := self.computeClient(); err != nil {
		return nil, err
	}
	if enclaveId == (Id{}) || CheckEnclaveEvidenceRequest(&protocol.EnclaveEvidenceRequest{Nonce: nonce}, self.formats) != nil {
		return nil, ErrComputeServiceRequest
	}
	query := url.Values{enclaveNonceQuery: []string{hex.EncodeToString(nonce)}}
	body, err := self.send(ctx, enclaveEvidenceRoute, http.MethodGet, enclaveViewPath+EvsKeyId(enclaveId)+enclaveEvidenceTail, query, "", nil, self.settings.EvidenceAnswerMaxByteCount)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		return nil, ErrEnclaveEvidencePending
	}
	answer := &protocol.EnclaveEvidenceAnswer{}
	if err := proto.Unmarshal(body, answer); err != nil || !enclaveNoUnknownFields(answer) {
		return nil, ErrComputeServiceAnswer
	}
	if err := CheckEnclaveEvidenceAnswer(answer, self.formats); err != nil {
		return nil, ErrComputeServiceAnswer
	}
	return answer, nil
}

// Kind 19's create (§11.7's step 2) under idempotencyKey, its approved effect key: the new enclave's view. Refused on
// the device, nothing sent, where the catalog offers no shape at all (*EnclaveNoProviderError, naming the gates) or
// none of the shape and providers request asks (ErrEnclaveShapeUnoffered); and where request's B is not the one
// encoding of its fields, or its hash or role is not B's.
func (self *EnclaveClient) Create(ctx context.Context, request *protocol.EnclaveCreateRequest, idempotencyKey string) (*protocol.EnclaveView, error) {
	if _, err := self.computeClient(); err != nil {
		return nil, err
	}
	return self.launchRoom(ctx, request, idempotencyKey, false)
}

// Starts must invoke the distinct route for this id. Kind 19 and the
// independent personal/keeper forms cannot be mixed.
func (self *EnclaveClient) launchRoom(ctx context.Context, request *protocol.EnclaveCreateRequest, idempotencyKey string, start bool) (*protocol.EnclaveView, error) {
	launch, err := self.roomLaunch(ctx, request, idempotencyKey, start)
	if err != nil {
		return nil, err
	}
	return self.sendRoom(ctx, launch)
}

// A create or start whose request is checked and written, and which nobody was asked for yet.
type enclaveRoomLaunch struct {
	enclaveId      Id
	path           string
	idempotencyKey string
	body           []byte
}

// Asks the broker once for launch's room. A *ComputeServiceError is the broker's own no; after any other error it may still
// take the request.
func (self *EnclaveClient) sendRoom(ctx context.Context, launch *enclaveRoomLaunch) (*protocol.EnclaveView, error) {
	answer, err := self.send(ctx, enclaveCreateRoute, http.MethodPost, launch.path, nil, launch.idempotencyKey, launch.body, 0)
	if err != nil {
		return nil, err
	}
	return parseEnclaveView(launch.enclaveId, answer)
}

// The request of launchRoom, refused where this device can tell that it would be, with nothing sent.
func (self *EnclaveClient) roomLaunch(ctx context.Context, request *protocol.EnclaveCreateRequest, idempotencyKey string, start bool) (*enclaveRoomLaunch, error) {
	if request == nil || idempotencyKey == "" || !enclaveNoUnknownFields(request) {
		return nil, ErrComputeServiceRequest
	}
	shapes, err := self.shapes.EnclaveShapes(ctx)
	if err != nil {
		return nil, err
	}
	if len(shapes) == 0 {
		return nil, &EnclaveNoProviderError{Gates: slices.Clone(enclaveProviderGates)}
	}
	if !slices.ContainsFunc(shapes, func(shape *EnclaveShape) bool {
		return shape != nil && shape.ShapeId == request.GetShape() &&
			(len(request.GetProviderPreference()) == 0 || slices.Contains(request.GetProviderPreference(), shape.Provider))
	}) {
		return nil, fmt.Errorf("%w: %s", ErrEnclaveShapeUnoffered, request.GetShape())
	}
	bootstrap, err := ParseEnclaveBootstrap(request.GetBootstrap(), self.formats)
	if err != nil {
		return nil, err
	}
	bootstrapSha256 := EnclaveBootstrapSha256(request.GetBootstrap())
	if !bytes.Equal(request.GetBootstrapSha256(), bootstrapSha256[:]) || request.GetRole() != bootstrap.GetRole() {
		return nil, fmt.Errorf("%w: the create's hash or role is not its B's", ErrEnclaveBootstrapInvalid)
	}
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		return nil, fmt.Errorf("%w: enclave_id", ErrEnclaveBootstrapInvalid)
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return nil, ErrComputeServiceRequest
	}
	path := enclavesPath
	if start {
		if bootstrap.GetIncarnation() < 2 {
			return nil, ErrComputeServiceRequest
		}
		path = enclaveViewPath + EvsKeyId(enclaveId) + "/start"
	}
	if request.StartAuthority != EnclaveStartApproved {
		key, err := EnclaveStartEffectKey(request.StartAuthority, request.Bootstrap)
		if !start || err != nil || len(request.Decisions) != 0 || len(request.Action) != 0 || idempotencyKey != enclaveWireKey(key[:]) {
			return nil, ErrComputeServiceRequest
		}
	}
	return &enclaveRoomLaunch{enclaveId: enclaveId, path: path, idempotencyKey: idempotencyKey, body: body}, nil
}

// The compute service client, or why there is none.
func (self *EnclaveClient) computeClient() (*ComputeServiceClient, error) {
	if self == nil || self.compute == nil {
		return nil, ErrComputeServiceUnconfigured
	}
	compute, err := self.compute()
	if err != nil {
		return nil, err
	}
	if compute == nil || compute.base == nil {
		return nil, ErrComputeServiceUnconfigured
	}
	return compute, nil
}

// One call of route, method on path with query, under idempotencyKey where one is given, with body, its answer at most
// maxByteCount bytes (the compute client's ComputeServiceAnswerMaxByteCount where non-positive): the protobuf answer's
// bytes of a 200, or the typed refusal (the file header).
func (self *EnclaveClient) send(ctx context.Context, route string, method string, path string, query url.Values, idempotencyKey string, body []byte, maxByteCount int) ([]byte, error) {
	compute, err := self.computeClient()
	if err != nil {
		return nil, err
	}
	if maxByteCount <= 0 {
		maxByteCount = compute.settings.ComputeServiceAnswerMaxByteCount
	}
	if maxByteCount <= 0 {
		return nil, ErrComputeServiceUnconfigured
	}
	if compute.settings.ComputeServiceRequestMaxByteCount < len(body) {
		return nil, ErrComputeServiceRequest
	}
	target := *compute.base
	target.Path = path
	target.RawQuery = query.Encode()
	var header http.Header
	if idempotencyKey != "" {
		header = http.Header{"Idempotency-Key": []string{idempotencyKey}}
	}
	renewed := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		status, answer, answerHeader, err := compute.send(ctx, method, target.String(), header, body, maxByteCount)
		if err != nil {
			return nil, enclaveReadError(ctx, err)
		}
		contentTypes := answerHeader.Values("Content-Type")
		if len(contentTypes) != 1 {
			return nil, ErrComputeServiceAnswer
		}
		mediaType, _, err := mime.ParseMediaType(contentTypes[0])
		if err != nil {
			return nil, ErrComputeServiceAnswer
		}
		if status == http.StatusOK && mediaType == computeServiceProtobufContentType {
			return answer, nil
		}
		if mediaType != computeServiceJsonContentType {
			return nil, ErrComputeServiceAnswer
		}
		refusal := enclaveRefusal(route, status, answer, compute.settings.ComputeServiceRefusalWordMaxByteCount)
		if refusal == nil {
			return nil, ErrComputeServiceAnswer
		}
		if renewed || refusal.Code != "unauthenticated" {
			compute.noteBalanceRefused(refusal)
			return nil, refusal
		}
		compute.credentials.forget()
		renewed = true
	}
}

// A view of enclaveId in its form.
func parseEnclaveView(enclaveId Id, body []byte) (*protocol.EnclaveView, error) {
	view := &protocol.EnclaveView{}
	if err := proto.Unmarshal(body, view); err != nil || !enclaveNoUnknownFields(view) ||
		!bytes.Equal(view.GetEnclaveId(), enclaveId[:]) || view.GetIncarnation() == 0 {
		return nil, ErrComputeServiceAnswer
	}
	if state := view.GetState(); state < protocol.EnclaveState_ENCLAVE_STATE_REQUESTED ||
		protocol.EnclaveState_ENCLAVE_STATE_FAILED < state {
		return nil, ErrComputeServiceAnswer
	}
	if role := view.GetRole(); role != protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS &&
		role != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return nil, ErrComputeServiceAnswer
	}
	bootstrapHashByteCount := len(view.GetBootstrapSha256())
	if (bootstrapHashByteCount != 0 && bootstrapHashByteCount != sha256.Size) || math.MaxUint16 < view.GetSetupPort() {
		return nil, ErrComputeServiceAnswer
	}
	return view, nil
}

// Whether message and every message inside it carry no field this build does not know.
func enclaveNoUnknownFields(message proto.Message) bool {
	reflected := message.ProtoReflect()
	if 0 < len(reflected.GetUnknown()) {
		return false
	}
	known := true
	reflected.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		switch {
		case field.IsMap():
		case field.IsList() && field.Message() != nil:
			list := value.List()
			for i := 0; known && i < list.Len(); i += 1 {
				known = enclaveNoUnknownFields(list.Get(i).Message().Interface())
			}
		case field.Message() != nil:
			known = enclaveNoUnknownFields(value.Message().Interface())
		}
		return known
	})
	return known
}

// One route's refusal in the shape the broker writes it (the file header), or nil where the answer is not one.
func enclaveRefusal(route string, status int, body []byte, wordMaxByteCount int) *ComputeServiceError {
	// the reason and the retry time are kept as raw JSON until each is checked: a code word, a positive integer
	var refusal struct {
		Code         string         `json:"code"`
		Reason       jsontext.Value `json:"reason"`
		RetryAfterMs jsontext.Value `json:"retry_after_ms"`
		Limit        int64          `json:"limit"`
		Used         int64          `json:"used"`
	}
	if err := jsonv2.Unmarshal(body, &refusal, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil
	}
	if refusal.Limit < 0 || refusal.Used < 0 || refusal.Code != enclaveDeviceLimitCode && (refusal.Limit != 0 || refusal.Used != 0) {
		return nil
	}
	if !slices.Contains(enclaveRefusalCommonCodes, refusal.Code) && !slices.Contains(enclaveRefusalRouteCodes[route], refusal.Code) {
		return nil
	}
	if refusal.Code == enclaveDeviceLimitCode {
		if status != http.StatusPaymentRequired && status != http.StatusConflict {
			return nil
		}
	} else if expectedStatus, ok := enclaveRefusalStatuses[refusal.Code]; !ok || status != expectedStatus {
		return nil
	}
	reason := ""
	if refusal.Reason != nil {
		if !slices.Contains(enclaveRefusalReasonCodes, refusal.Code) || jsonv2.Unmarshal(refusal.Reason, &reason) != nil ||
			!computeServiceCodeWord(reason, wordMaxByteCount) {
			return nil
		}
	}
	var retryAfter time.Duration
	if refusal.RetryAfterMs != nil {
		milliseconds, err := strconv.ParseInt(string(bytes.TrimSpace(refusal.RetryAfterMs)), 10, 64)
		if !slices.Contains(enclaveRefusalRetryCodes, refusal.Code) || err != nil || milliseconds <= 0 || math.MaxInt64/int64(time.Millisecond) < milliseconds {
			return nil
		}
		retryAfter = time.Duration(milliseconds) * time.Millisecond
	}
	return &ComputeServiceError{
		Route:      route,
		Status:     status,
		Code:       refusal.Code,
		Reason:     reason,
		RetryAfter: retryAfter,

		DeviceLimit: refusal.Limit,
		DevicesUsed: refusal.Used,
	}
}

// The transport and credential errors can name the concrete url or upstream text: only stable errors go back to a
// caller.
func enclaveReadError(ctx context.Context, err error) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	for _, known := range []error{
		context.Canceled,
		context.DeadlineExceeded,
		ErrSidecarServiceTokenLocked,
		ErrSidecarServiceTokenNoClient,
		ErrSidecarServiceTokenNoApi,
		errComputeServiceCredentials,
		ErrComputeServiceAnswer,
	} {
		if errors.Is(err, known) {
			return known
		}
	}
	return errEnclaveReadTransport
}
