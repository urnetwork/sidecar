//go:build !sidecar_http

// The quota types every leg decodes (§20.7). They are operator-core's (owner decision 251), aliased
// here on every leg but sidecar_http: SidecarApi reads them in the page Worker too, which links no
// operator-core (QD-856), so api_quota_http.go declares the same structs there, and
// TestQuotaTwinEncodesAsOperatorCoresDoes holds their JSON equal on both legs. They name no connect
// type. host_quota.go holds what only hosted engines use.

package sidecar

import (
	operator "github.com/urnetwork/operator-core"
)

// A refusal maps to 402 with x402 terms when a purchase lifts the limit, 429 with Retry-After when a
// window resets, else Error{RESOURCE_EXHAUSTED} (§6.5) or stream quota.
type QuotaRefusal = operator.QuotaRefusal

// A network's effective limits after its network_sidecar_limit rows (NetworkSidecarLimits, §20.5):
// Quota.Limits's result and GET /sidecar/limits's body. A key absent from Limits reads 0, so a limit
// this build does not know fails closed. Enforced is enforce_sidecar_limits's state, which a local
// pre-check follows through quotaLocalLimit (api_limits.go).
type QuotaLimits = operator.QuotaLimits

// See operator.QuotaStorageMove.
type QuotaStorageMove = operator.QuotaStorageMove

// QuotaLimits.StorageRule's values (§20.7), for what a screen says of a network whose plan keeps no hosted storage:
// local_store, on its own devices, or stays, still held by our servers until the person brings it home. And released, by
// which a device acts, of one whose plan keeps it with our servers again: its log went home and has not come back, so the
// store is the network's own until then, and our servers take the log at once.
const (
	QuotaStorageRuleLocalStore = operator.QuotaStorageRuleLocalStore
	QuotaStorageRuleStays      = operator.QuotaStorageRuleStays
	QuotaStorageRuleReleased   = "released"
)

// QuotaStorageMove.Wait's values.
const (
	QuotaStorageMoveWaitPayment = operator.QuotaStorageMoveWaitPayment
	QuotaStorageMoveWaitCredit  = operator.QuotaStorageMoveWaitCredit
)

// The limit_key of a local store's refusals (§11.13.1's refusal row, D-EVS-75, §20.7's local stores row), a 403
// QUOTA_LIMIT with upgrade false, since no purchase or window lifts either (QD-1534, storage-plan-cap-status-code):
// the holder's cap, `ur storage cap`, and its disk's free space under Storage.ReserveByteCount. A device whose store
// another holds reads them in the holder's refusal, so they are on every leg, api_quota_http.go holding the same.
const (
	QuotaLimitKeyStoreCap  = "store_cap"
	QuotaLimitKeyStoreDisk = "store_disk"
)
