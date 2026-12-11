//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"math"
	"mime"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	enclaveViewPath  = "/v1/enclaves/"
	enclaveViewRoute = http.MethodGet + " " + enclaveViewPath + "{id}"
)

var errEnclaveReadTransport = errors.New("enclave broker read failed")

// EnclaveClient reads enclave metadata from the compute broker (§14.3). Its compute client uses the Sidecar's
// service token for that broker and the ClientKey's request proof (§14.2).
type EnclaveClient struct {
	compute *ComputeServiceClient
}

func newSidecarEnclaveClient(sidecar *Sidecar) (*EnclaveClient, error) {
	if sidecar == nil {
		return nil, ErrComputeServiceUnconfigured
	}
	compute, err := sidecar.ComputeServiceClient()
	if err != nil {
		return nil, err
	}
	return &EnclaveClient{compute: compute}, nil
}

// Get reads the broker's view for enclaveId. A typed unauthenticated refusal refreshes the service token once.
// Other typed refusals return to the caller with the broker's retry time when available.
func (self *EnclaveClient) Get(ctx context.Context, enclaveId Id) (*protocol.EnclaveView, error) {
	if self == nil || self.compute == nil || self.compute.base == nil {
		return nil, ErrComputeServiceUnconfigured
	}
	if enclaveId == (Id{}) {
		return nil, ErrComputeServiceRequest
	}
	compute := self.compute
	maxByteCount := compute.settings.ComputeServiceAnswerMaxByteCount
	if maxByteCount <= 0 {
		return nil, ErrComputeServiceUnconfigured
	}
	target := *compute.base
	target.Path = enclaveViewPath + EvsKeyId(enclaveId)
	renewed := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		status, body, header, err := compute.send(ctx, http.MethodGet, target.String(), nil, nil, maxByteCount)
		if err != nil {
			return nil, enclaveReadError(ctx, err)
		}
		mediaType, _, err := mime.ParseMediaType(header.Get("Content-Type"))
		if err != nil {
			return nil, ErrComputeServiceAnswer
		}
		if status == http.StatusOK && mediaType == computeServiceProtobufContentType {
			return parseEnclaveView(enclaveId, body)
		}
		if mediaType != computeServiceJsonContentType {
			return nil, ErrComputeServiceAnswer
		}
		refusal := enclaveViewRefusal(status, body)
		if refusal == nil {
			return nil, ErrComputeServiceAnswer
		}
		if renewed || refusal.Code != "unauthenticated" {
			return nil, refusal
		}
		compute.credentials.forget()
		renewed = true
	}
}

func parseEnclaveView(enclaveId Id, body []byte) (*protocol.EnclaveView, error) {
	view := &protocol.EnclaveView{}
	if err := proto.Unmarshal(body, view); err != nil || len(view.ProtoReflect().GetUnknown()) != 0 ||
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
	return view, nil
}

// Mirror the read route's common refusals in computeservice/engine_refusal.go. The compute broker defines no reason
// words for these codes. A closed gate or missing handler carries no information about available enclave shapes.
func enclaveViewRefusal(status int, body []byte) *ComputeServiceError {
	var refusal computeServiceRefusalBody
	if err := jsonv2.Unmarshal(body, &refusal, jsonv2.RejectUnknownMembers(true)); err != nil || refusal.Reason != "" {
		return nil
	}
	var expectedStatus int
	switch refusal.Code {
	case "invalid":
		expectedStatus = http.StatusBadRequest
	case "unauthenticated":
		expectedStatus = http.StatusUnauthorized
	case "scope":
		expectedStatus = http.StatusForbidden
	case "not_found":
		expectedStatus = http.StatusNotFound
	case "unavailable", "upgrade_required", "not_built":
		expectedStatus = http.StatusServiceUnavailable
	default:
		return nil
	}
	retryAfterMs := refusal.RetryAfterMs
	if status != expectedStatus || retryAfterMs < 0 || math.MaxInt64/int64(time.Millisecond) < retryAfterMs ||
		(retryAfterMs != 0 && refusal.Code != "unavailable") {
		return nil
	}
	return &ComputeServiceError{
		Route:      enclaveViewRoute,
		Status:     status,
		Code:       refusal.Code,
		RetryAfter: time.Duration(retryAfterMs) * time.Millisecond,
	}
}

// The transport and credential errors can include the concrete URL or upstream text. Only return stable errors to
// the caller of this route.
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
