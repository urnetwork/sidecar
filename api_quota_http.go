//go:build sidecar_http

// The quota types the page Worker decodes (§20.7), on the sidecar_http leg: the twin of api_quota.go,
// whose types are operator-core's. This leg links no operator-core (QD-856), so it declares the same
// structs, field for field and with the same JSON names, which TestQuotaTwinEncodesAsOperatorCoresDoes
// holds on both legs.

package sidecar

import (
	"time"
)

// A refusal maps to 402 with x402 terms when a purchase lifts the limit, 429 with Retry-After when a
// window resets, else Error{RESOURCE_EXHAUSTED} (§6.5) or stream quota.
type QuotaRefusal struct {
	LimitKey     string `json:"limit_key"`
	Limit        int64  `json:"limit"`
	Used         int64  `json:"used"`
	RetryAfterMs uint32 `json:"retry_after_ms"`
	// A purchase or a higher tier lifts it.
	Upgrade bool `json:"upgrade"`
	// For limit_key screen_review alone: the review case, in its canonical uuid form, that the refusal opened or
	// joined, so the network can name it (QD-235, QD-1014). Empty, and left out, for every other limit.
	CaseId string `json:"case_id,omitempty"`
}

// A network's effective limits after its network_sidecar_limit rows (NetworkSidecarLimits, §20.5):
// GET /sidecar/limits's body.
type QuotaLimits struct {
	// "free" (Community), "pro" or "team" (§20.5).
	Tier string `json:"tier"`
	// By §20.4's keys, the same limit_key QuotaRefusal and network_sidecar_limit carry: its sidecar:
	// block's and its sidecar_abuse: block's, the directory_* keys among them, which §16.11's daemons
	// and readers apply (D-QUOTA-11). Bytes count as bytes, a true is 1 and a false 0, and -1 means
	// none, as `none` does in §20.4. A key absent here reads 0, which §20.5 defines as not included,
	// so a limit this build does not know fails closed.
	Limits map[string]int64 `json:"limits"`
	// enforce_sidecar_limits's state, which api sets from pro.yml's switch while Tier and Limits keep
	// reporting the plan as configured (§20.5's switch; owner decision 520). A local pre-check, a daemon's
	// or a reader's, refuses on a limit only while it is true, so its refusals ship dark as api's do; the
	// closure floor and pacing apply whatever it says, since they hold while a network is spent, which is
	// never dark. Absent reads false, so an older api's answer refuses nothing locally.
	Enforced bool `json:"enforced"`
	// A lapse, chosen downgrade or Pro plan change (§20.7, QD-1933) keeps the hosted store read-only
	// meanwhile. "" and left out outside a grace.
	GraceKind string `json:"grace_kind,omitempty"`
	// When the hosted copies are deleted; nil outside a grace.
	GraceEndTime *time.Time `json:"grace_end_time,omitempty"`
	// The network's hosted stored-byte count, the wizard's hosted room (QD-1581).
	StoredByteCount int64 `json:"stored_byte_count,omitempty"`
	// How many of them the plan includes without credit (owner decision 1341): Pro's and a compute plan's amount, a
	// Team's for all its paid seats together. The balance pays for the part above it alone. Zero is none, or an api
	// that does not say. What lies on the network's own devices never counts.
	StorageIncludedByteCount int64 `json:"storage_included,omitempty"`
	// Whether the network's current store and its log are hosted, a compute plan's or a Team's, or kept by the network
	// itself (§20.7; DESIGN-SECOND-PASS.md §48.11). nil and left out where api does not say: unknown, never the
	// network's own.
	StorageHosted *bool `json:"storage_hosted,omitempty"`
	// By which rule, where the plan keeps no hosted storage: QuotaStorageRuleLocalStore or QuotaStorageRuleStays, for
	// what a screen says. "" and left out on a compute plan and a Team, and where api does not say.
	StorageRule string `json:"storage_rule,omitempty"`
}

// QuotaLimits.StorageRule's values, as api_quota.go declares them on every other leg.
const (
	QuotaStorageRuleLocalStore = "local_store"
	QuotaStorageRuleStays      = "stays"
)

// A local store's refusals' limit_key, as api_quota.go declares them on every other leg: the holder's cap and its
// disk's reserve (§11.13.1's refusal row; QD-1534).
const (
	QuotaLimitKeyStoreCap  = "store_cap"
	QuotaLimitKeyStoreDisk = "store_disk"
)
