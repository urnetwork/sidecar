// A direct provider's overrun question (§44). The caller comes only from the
// verified mount. A member sees their own charges and the shared state, never
// another member's amounts or the sidecar that answered.
package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/controller"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The mount supplies a bound Community identity when no membership projection exists.
func (self *ComputeApiCaller) overrunDevice() bool {
	return self.Credential == ComputeApiCredentialSidecar && self.SidecarId != nil && *self.SidecarId != (operator.Id{}) && !self.Tagged && !self.Enclave && !self.Ephemeral && !self.DelegationAdmitted
}

// No network key or unattended process can make a provider decision.
func (self *ComputeApiCaller) answersOverruns() bool {
	return self.overrunDevice() && (self.Community || (self.MemberId != nil && self.hasRole(bridge.MemberRole_MEMBER_ROLE_OWNER, bridge.MemberRole_MEMBER_ROLE_ADMIN, bridge.MemberRole_MEMBER_ROLE_NETWORK_ADMIN)))
}

// A content-free compute wake goes only to this charge's member and to
// the network's policy writers. The handler still checks the actual read.
func (self *ComputeApiCaller) ReceivesOverrun(memberId *operator.Id) bool {
	return self.overrunDevice() && (self.answersOverruns() || memberId != nil && self.MemberId != nil && *memberId == *self.MemberId)
}

// Reject before the handler can read the network or the body.
func computeApiOverrunRead(caller *ComputeApiCaller) *ComputeApiRefusal {
	if !caller.overrunDevice() {
		return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalCredentialRefused)
	}
	if caller.Community {
		return nil
	}
	return computeApiMaySee(caller)
}

// The narrower set of policy writers.
func computeApiOverrunWrite(caller *ComputeApiCaller) *ComputeApiRefusal {
	if !caller.answersOverruns() {
		return computeApiRefusal(http.StatusForbidden, ComputeApiRefusalRoleRequired)
	}
	return nil
}

// Amounts and counts cover only the visible calls in the last thirty days.
type computeProviderStatus struct {
	Provider       string       `json:"provider"`
	State          string       `json:"state"`
	Open           bool         `json:"open"`
	Revision       int64        `json:"revision"`
	Count          int64        `json:"count"`
	OverrunNanoUsd int64        `json:"overrun_nano_usd"`
	SinceAnswer    int64        `json:"since_answer,omitempty"`
	AnswerTimeMs   int64        `json:"answer_time_ms,omitempty"`
	AnsweredBy     *operator.Id `json:"answered_by,omitempty"`
}

// The first page carries the same provider status as each later page.
type computeOverrunsReply struct {
	CanAnswer  bool                        `json:"can_answer"`
	Providers  []*computeProviderStatus    `json:"providers"`
	Overruns   []*model.ComputeOverrunItem `json:"overruns"`
	NextCursor string                      `json:"next_cursor,omitempty"`
}

// Order the open questions first, keeping stable provider code order within a group.
func computeOverrunStatuses(caller *ComputeApiCaller, questions []*model.ComputeOverrunQuestion, counts, sums map[int16]int64) []*computeProviderStatus {
	statuses := []*computeProviderStatus{}
	for _, code := range []int16{2, 3} {
		slug, _ := model.ComputeDirectProviderSlug(code)
		status := &computeProviderStatus{Provider: slug, State: "in_use", Count: counts[code], OverrunNanoUsd: sums[code]}
		for _, q := range questions {
			if q.Provider != code {
				continue
			}
			status.Open = q.Open()
			status.Revision = q.Revision
			switch {
			case q.Paused:
				status.State = "paused"
			case q.Answer == "keep":
				status.State = "kept"
			case q.Answer == "stop":
				status.State = "stopped"
			}
			if caller.SeesNetwork() {
				status.AnsweredBy = q.SidecarId
				if q.AnswerTime != nil {
					status.AnswerTimeMs = q.AnswerTime.UnixMilli()
					status.SinceAnswer = q.SinceAnswer
				}
			}
		}
		statuses = append(statuses, status)
	}
	slices.SortStableFunc(statuses, func(a, b *computeProviderStatus) int {
		if a.Open == b.Open {
			return 0
		}
		if a.Open {
			return -1
		}
		return 1
	})
	return statuses
}

// Read and write the same question. The natural key of a decision is the
// network, provider and revision the user saw, bound to the sidecar and choice.
func init() {
	RegisterComputeApiHandler(http.MethodGet, "/compute/overruns", computeReadOverruns)
	RegisterComputeApiHandler(http.MethodPost, "/compute/overruns", computeWriteOverrun)
}

// Read the provider and charge pages at one consistent point across booking.
func computeReadOverruns(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	if refusal := computeApiOverrunRead(caller); refusal != nil {
		return nil, refusal
	}
	settings := model.DefaultComputeLedgerSettings()
	filter := &model.ComputeOverrunFilter{NetworkId: caller.NetworkId, Limit: settings.ChargesPageRowCount}
	if caller.Community {
		filter.SidecarId = caller.SidecarId
	} else {
		filter.MemberId = computeApiViewMember(caller)
	}
	if text := request.Query.Get("cursor"); text != "" {
		cursor, err := ParseComputeChargesCursor(text)
		if err != nil {
			return nil, computeApiBadRequest()
		}
		filter.Before = cursor
	}
	clock, err := env.Clock()
	if err != nil {
		return nil, err
	}
	now := clock.Now()
	filter.Since = now.Add(-settings.ChargeRetention)
	filter.WindowStart = now.Add(-settings.DirectMismatchWindow)
	db, err := env.Db()
	if err != nil {
		return nil, err
	}
	reply := &computeOverrunsReply{CanAnswer: caller.answersOverruns()}
	err = db.Tx(ctx, func(tx operator.DbTx) error {
		questions, err := model.ComputeOverrunsInTx(ctx, tx, caller.NetworkId)
		if err != nil {
			return err
		}
		items, counts, sums, err := model.ComputeOverrunItemsInTx(ctx, tx, filter)
		if err != nil {
			return err
		}
		reply.Providers = computeOverrunStatuses(caller, questions, counts, sums)
		reply.Overruns, reply.NextCursor = computeOverrunsPage(items, filter.Limit)
		return nil
	}, operator.DbIsolationRepeatableRead, operator.DbReadOnly)
	return reply, err
}

// The page of the items read, one past limit where there are more, and the next page's cursor, empty at the end. The
// cursor keeps the last call's time as its row does: one cut to the milliseconds the answer shows would leave out the
// calls settled in that same millisecond.
func computeOverrunsPage(items []*model.ComputeOverrunItem, limit int) ([]*model.ComputeOverrunItem, string) {
	if len(items) <= limit {
		return items, ""
	}
	items = items[:limit]
	last := items[len(items)-1]
	return items, ComputeChargesCursorText(&model.ComputeChargesCursor{StartTime: last.SettleTime, ChargeId: last.ChargeId})
}

// Same-sidecar replays return the original result. Another answer requires
// seeing the new revision and confirming a new action.
func computeWriteOverrun(env operator.Env, ctx context.Context, caller *ComputeApiCaller, request *ComputeApiRequest) (any, error) {
	if refusal := computeApiOverrunWrite(caller); refusal != nil {
		return nil, refusal
	}
	var body struct {
		Provider string `json:"provider"`
		Answer   string `json:"answer"`
		Revision *int64 `json:"revision"`
	}
	dec := json.NewDecoder(bytes.NewReader(request.Body))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || body.Revision == nil || *body.Revision < 0 {
		return nil, computeApiBadRequest()
	}
	code, ok := model.ComputeDirectProviderCode(body.Provider)
	if !ok || (body.Answer != "keep" && body.Answer != "stop" && body.Answer != "resume") {
		return nil, computeApiBadRequest()
	}
	err := controller.ComputeAnswerOverrun(env, ctx, &model.ComputeOverrunDecision{NetworkId: caller.NetworkId, SidecarId: *caller.SidecarId, Provider: code, Answer: body.Answer, Revision: *body.Revision})
	if errors.Is(err, model.ErrComputeOverrunConflict) {
		return nil, computeApiRefusal(http.StatusConflict, "provider_changed")
	}
	if err != nil {
		return nil, err
	}
	return struct {
		Revision int64 `json:"revision"`
	}{Revision: *body.Revision + 1}, nil
}
