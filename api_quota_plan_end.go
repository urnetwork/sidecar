//go:build !sidecar_http

package sidecar

import (
	operator "github.com/urnetwork/operator-core"
)

// What our servers do with the files of a network whose plan ended (owner decision 1504), operator-core's as the limits
// are; api_quota_plan_end_http.go holds the twin.
type QuotaPlanEnd = operator.QuotaPlanEnd

// QuotaPlanEnd.State's values.
const (
	QuotaPlanEndStateKept    = operator.QuotaPlanEndStateKept
	QuotaPlanEndStateMoving  = operator.QuotaPlanEndStateMoving
	QuotaPlanEndStateHeld    = operator.QuotaPlanEndStateHeld
	QuotaPlanEndStateDeleted = operator.QuotaPlanEndStateDeleted
)
