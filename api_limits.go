// GET /sidecar/limits (§20.7, §20.14): the network's effective limits, for local pre-checks, on every leg,
// since the page Worker decodes it too. It names no connect type: QuotaLimits and QuotaRefusal are
// api_quota.go's. A refusal by one of these limits anywhere in api is a *SidecarApiError whose QuotaRefusal
// is set (api_client.go).
//
// A local pre-check, a daemon's or a reader's own refusal on a limit it read here, reads the limit through
// quotaLocalLimit, which follows the answer's enforced (§20.5's switch; owner decision 520): while
// enforce_sidecar_limits is off every such limit reads none, so the daemon's refusals ship dark as api's do,
// while the answer keeps reporting the plan's tier and limits for a person to see.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
)

// The route as errors name it.
const sidecarLimitsRoute = "GET /sidecar/limits"

// QuotaLimits' none (§20.4's `none`): a count no limit bounds.
const quotaLimitNone = int64(-1)

// The limit a local pre-check holds a count to under limitKey: limits' value while Enforced, and none while
// enforce_sidecar_limits is off, an answer that leaves enforced out reading off. A key an enforced answer lacks
// reads 0, not included, which refuses, as no answer at all does, so a limit this build does not know fails
// closed. The closure floor and pacing are no local pre-check's: they hold whatever Enforced says
// (host_quota_keys.go).
func quotaLocalLimit(limits *QuotaLimits, limitKey string) int64 {
	switch {
	case limits == nil:
		return 0
	case !limits.Enforced:
		return quotaLimitNone
	}
	return limits.Limits[limitKey]
}

// GET /sidecar/limits: the token's network's tier and every limit after its network_sidecar_limit rows,
// sidecar_abuse:'s directory_* keys among them (D-QUOTA-11), and whether enforce_sidecar_limits is on, which
// reads off where the answer leaves it out. An answer with a tier this build does not know, or no limits, is
// not the route's. A key the answer lacks reads 0, not included, so a limit this build does not know fails
// closed. Never the packet path.
func (self *SidecarApi) Limits(ctx context.Context) (*QuotaLimits, error) {
	limits, _, err := self.limitsWithGraceReason(ctx)
	return limits, err
}

// The body whole: QuotaLimits, and beside it the reason for a grace, which api gives only a device whose person may see
// the network's billing (§20.7), so it is no field of the limits every device and host reads.
type sidecarLimitsAnswer struct {
	QuotaLimits
	GraceReason string `json:"grace_reason"`
	// Only where team_seats asks for them (teamSeats).
	TeamSeats *sidecarTeamSeats `json:"team_seats"`
}

// A Team's paid seats as its Owners' and Admins' devices read them: those that renew, and the members that hold one.
type sidecarTeamSeats struct {
	Limit int64 `json:"limit"`
	Used  int64 `json:"used"`
}

// Limits, and the grace's reason where api gave one: StorageGraceReasonPaymentFailed in a lapse, else "". A reason this
// build does not know, or one beside another kind, reads as none, so no app claims a failed payment on a word it cannot
// read.
func (self *SidecarApi) limitsWithGraceReason(ctx context.Context) (*QuotaLimits, string, error) {
	body, err := self.limitsBody(ctx, "")
	if err != nil {
		return nil, "", err
	}
	answer := &body.QuotaLimits
	switch answer.Tier {
	case "free", "pro", "team":
	default:
		return nil, "", fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
	}
	if answer.Limits == nil {
		return nil, "", fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
	}
	// An end names its kind, including Pro’s change window (§20.7, QD-1933).
	switch answer.GraceKind {
	case "", StorageGraceKindLapse, StorageGraceKindChosen, StorageGraceKindChange:
	default:
		return nil, "", fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
	}
	if answer.GraceEndTime != nil && answer.GraceKind == "" {
		return nil, "", fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
	}
	if answer.StoredByteCount < 0 {
		return nil, "", fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
	}
	for limitKey, limit := range answer.Limits {
		if !isSidecarApiCode(limitKey) || limit < -1 {
			return nil, "", fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
		}
	}
	reason := ""
	if answer.GraceKind == StorageGraceKindLapse && body.GraceReason == StorageGraceReasonPaymentFailed {
		reason = body.GraceReason
	}
	return answer, reason, nil
}

// GET /sidecar/limits with team_seats, which api counts for a role change's check alone: the Team's paid seats now
// (§20.9). Nil where the Team is held to no number, for a device whose person changes no roles, and from an api that
// does not count them.
func (self *SidecarApi) teamSeats(ctx context.Context) (*sidecarTeamSeats, error) {
	body, err := self.limitsBody(ctx, "?team_seats=true")
	if err != nil {
		return nil, err
	}
	if body.TeamSeats != nil && (body.TeamSeats.Limit < 0 || body.TeamSeats.Used < 0) {
		return nil, fmt.Errorf("sidecar api %s: %w", sidecarLimitsRoute, ErrSidecarApiReply)
	}
	return body.TeamSeats, nil
}

// The route's body as it came, asked with query.
func (self *SidecarApi) limitsBody(ctx context.Context, query string) (*sidecarLimitsAnswer, error) {
	body := &sidecarLimitsAnswer{}
	if err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarLimitsRoute,
		operation: "limits",
		method:    "GET",
		url:       self.settings.ApiUrl + "/sidecar/limits" + query,
		bearer:    true,
	}, nil, body); err != nil {
		return nil, err
	}
	return body, nil
}

// The QuotaRefusal a refusal's body holds, or nil: a body whose limit_key is no well formed key, or whose
// fields do not each hold their type, holds none. The shapes it reads are the plain body and x402's terms with
// the refusal's fields beside them (server/controller/x402_quota_controller.go).
func decodeSidecarApiQuotaRefusal(body []byte) *QuotaRefusal {
	fields := struct {
		LimitKey     *string `json:"limit_key"`
		Limit        *int64  `json:"limit"`
		Used         *int64  `json:"used"`
		RetryAfterMs *uint32 `json:"retry_after_ms"`
		Upgrade      *bool   `json:"upgrade"`
	}{}
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	if fields.LimitKey == nil || !isSidecarApiCode(*fields.LimitKey) || fields.Limit == nil || fields.Used == nil {
		return nil
	}
	refusal := &QuotaRefusal{
		LimitKey: *fields.LimitKey,
		Limit:    *fields.Limit,
		Used:     *fields.Used,
	}
	if fields.RetryAfterMs != nil {
		refusal.RetryAfterMs = *fields.RetryAfterMs
	}
	if fields.Upgrade != nil {
		refusal.Upgrade = *fields.Upgrade
	}
	return refusal
}
