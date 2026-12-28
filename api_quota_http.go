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
	// When the limit ends by itself, in Unix milliseconds: the end of a network's first seven days, whose lower limits
	// no plan lifts (owner decision 1509). 0, and left out, for every limit with no such end.
	UntilMs int64 `json:"until_ms,omitempty"`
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
	// What the network stores there without credit, in bytes: 10 GB on Pro and on a compute plan, a Team's for each paid
	// seat together, and room for the settings alone where credit pays without a plan (owner decision 1341). What lies
	// above it is paid from the credit. -1 is no end. Absent where nothing of the network lies there, and where neither a
	// plan nor credit pays, so that no new file or mail is taken.
	StorageIncluded int64 `json:"storage_included,omitempty"`
	// Whether the network's current store and its log are hosted, a compute plan's or a Team's, or kept by the network
	// itself (§20.7; DESIGN-SECOND-PASS.md §48.11). nil and left out where api does not say: unknown, never the
	// network's own.
	StorageHosted *bool `json:"storage_hosted,omitempty"`
	// By which rule, where the plan keeps no hosted storage: QuotaStorageRuleLocalStore or QuotaStorageRuleStays, for
	// what a screen says; and QuotaStorageRuleReleased where it does, and the log that went home is not back. "" and left
	// out on every other compute plan and Team, and where api does not say.
	StorageRule string `json:"storage_rule,omitempty"`
	// Set while the network's storage may still be on its way here from its own devices: its log came that way.
	Move *QuotaStorageMove `json:"move,omitempty"`
	// Whether every payment of the network's last 400 days whose country is known came from outside the EEA and the UK,
	// and at least one is known (DESIGN-COMPUTE.md §59.6). Never which country. False and left out where one came from
	// inside, where none says, and where api does not know the field.
	BilledOutsideEeaUk bool `json:"billed_outside_eea_uk,omitempty"`
	// Whether the network can move the storage of its own devices to our servers now. False and left out while the move is
	// closed, and where api does not know the field.
	StorageMoveOpen bool `json:"storage_move_open,omitempty"`
	// Whether the network can bring what our servers hold of it, its log among it, back to a device of its own now: its
	// plan keeps no storage with us any more. False and left out where api does not know the field.
	StorageHomeOpen bool `json:"storage_home_open,omitempty"`
	// Set while our servers hold files of a network whose plan ended and nothing pays for them (api_quota_plan_end.go).
	PlanEnd *QuotaPlanEnd `json:"plan_end,omitempty"`
	// GET /sidecar/limits alone says it: how many devices of the network count now against Limits' concurrent_clients,
	// the most it may have connected at once (owner decision 1515). nil and left out where the count didn't read, where
	// nothing counts, and where the answerer does not know the field: a program then refuses nothing by it.
	DevicesConnected *int64 `json:"devices_connected,omitempty"`
	// GET /sidecar/limits alone says it: when the network's first seven days end, whose lower limits (publishes, DNS
	// entries) no plan lifts. nil and left out once they are over, and where the answerer does not know the field.
	FirstDaysEndTime *time.Time `json:"first_days_end_time,omitempty"`
}

// How the storage of a network whose log came to us from its own devices goes on moving here (DESIGN.md §11.13.1's
// moves row): what a device reads before it sends the next repo, and what a page says while none goes.
type QuotaStorageMove struct {
	// Whether files are taken now: the plan that holds them here is paid, and the credit covers more than what is stored.
	Files bool `json:"files"`
	// Why not: QuotaStorageMoveWaitPayment or QuotaStorageMoveWaitCredit. "" while files are taken.
	Wait string `json:"wait"`
	// What the credit lacks for what is stored here already, in nano-USD. 0 where it lacks nothing.
	MissingNanoUsd int64 `json:"missing_nano_usd,omitempty"`
	// How many more bytes the credit covers. A repo that does not fit is not sent.
	RoomByteCount int64 `json:"room_byte_count,omitempty"`
}

// QuotaStorageMove.Wait's values: no plan that holds files here is paid, or the credit covers no more bytes.
const (
	QuotaStorageMoveWaitPayment = "payment"
	QuotaStorageMoveWaitCredit  = "credit"
)

// QuotaLimits.StorageRule's values, as api_quota.go declares them on every other leg.
const (
	QuotaStorageRuleLocalStore = "local_store"
	QuotaStorageRuleStays      = "stays"
	QuotaStorageRuleReleased   = "released"
)

// A local store's refusals' limit_key, as api_quota.go declares them on every other leg: the holder's cap and its
// disk's reserve (§11.13.1's refusal row; QD-1534).
const (
	QuotaLimitKeyStoreCap  = "store_cap"
	QuotaLimitKeyStoreDisk = "store_disk"
)
