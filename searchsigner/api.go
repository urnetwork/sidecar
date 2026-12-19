// SearchSigner.Handler, the signer's API (DESIGN-COMPUTE §21.5, §14.2; SRCH-M13-03, SRCH-M13-04), which only the
// broker reaches, over mTLS: CSRV-M13-01's engine serves it behind a listener that refuses at the handshake every
// client whose certificate does not chain to the broker's pinned CA, and reads no user token, so nothing here
// authenticates a caller or learns a network. The broker pulls the reports (compute-plan-signer-report-path,
// QD-1377), so the signer opens no connection to the broker:
//
//	POST /v1/sign             SearchSignRequest; SearchSignResponse, the sealed authorization or the refusal (sign.go)
//	POST /v1/reports          an empty body; SearchSignerReports, the final authorizations not yet answered (reports.go)
//	POST /v1/reports/answers  SearchSignerAnswers; an empty answer, once each answer is counted (reports.go)
//	POST /v1/day              SearchSignerDayRequest; SearchSignerDay, a UTC day's totals with no network (reports.go)
//
// Every body is deterministic protobuf, as computeservice's SearchSignerClient sends and reads them. A path no route
// takes answers 404, another method 405, a body past RequestMaxByteCount 413, one that does not parse or is not of its
// format 400, and a store that cannot say 503, each with no body: the broker reads every status but 200 as the signer
// unable, and answers its device capacity. No line is written per request.

package searchsigner

import (
	"bytes"
	"errors"
	"io"
	"net/http"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The API's routes and its body's media type: identifiers of the format, the broker's client's too.
const (
	SearchSignerSignPath         = "/v1/sign"
	SearchSignerReportsPath      = "/v1/reports"
	SearchSignerAnswersPath      = "/v1/reports/answers"
	SearchSignerDayPath          = "/v1/day"
	SearchSignerOperatorStopPath = "/v1/operator-stop"

	searchSignerContentType = "application/x-protobuf"
)

// The API. Safe for concurrent use.
func (self *SearchSigner) Handler() http.Handler {
	return http.HandlerFunc(self.serveHttp)
}

// Serves one request (see the file header).
func (self *SearchSigner) serveHttp(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case SearchSignerSignPath, SearchSignerReportsPath, SearchSignerAnswersPath, SearchSignerDayPath, SearchSignerOperatorStopPath:
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, self.settings.RequestMaxByteCount+1))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if self.settings.RequestMaxByteCount < int64(len(body)) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	ctx := r.Context()
	var reply proto.Message
	switch r.URL.Path {
	case SearchSignerSignPath:
		request := &protocol.SearchSignRequest{}
		if proto.Unmarshal(body, request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err = self.Sign(ctx, request)
	case SearchSignerReportsPath:
		if len(body) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err = self.Reports(ctx)
	case SearchSignerAnswersPath:
		answers := &protocol.SearchSignerAnswers{}
		if proto.Unmarshal(body, answers) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		err = self.Answer(ctx, answers)
	case SearchSignerOperatorStopPath:
		request := &protocol.SearchSignerOperatorStop{}
		if proto.Unmarshal(body, request) != nil || request.Revision == nil || request.GetRevision() < 0 || len(request.ProtoReflect().GetUnknown()) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// QD-2147. Protobuf alone takes the last occurrence of a scalar.
		// Reject ambiguous updates before touching the isolated primary.
		canonical, encodeErr := (proto.MarshalOptions{Deterministic: true}).Marshal(request)
		if encodeErr != nil || !bytes.Equal(canonical, body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err = self.OperatorStop(ctx, request.GetRevision())
	case SearchSignerDayPath:
		request := &protocol.SearchSignerDayRequest{}
		if proto.Unmarshal(body, request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reply, err = self.Day(ctx, request)
	}
	switch {
	case errors.Is(err, ErrSearchSignerRequest):
		w.WriteHeader(http.StatusBadRequest)
		return
	case err != nil:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	data := []byte{}
	if reply != nil {
		if data, err = (proto.MarshalOptions{Deterministic: true}).Marshal(reply); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	w.Header().Set("Content-Type", searchSignerContentType)
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}
