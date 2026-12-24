//go:build !js

package dns

import (
	"github.com/mjl-/adns"
)

// The types a Resolver answers with, under names that every platform has: adns's own here, and types_js.go's on js,
// where adns does not compile.
type (
	Result        = adns.Result
	DNSError      = adns.DNSError
	TLSA          = adns.TLSA
	TLSAUsage     = adns.TLSAUsage
	TLSASelector  = adns.TLSASelector
	TLSAMatchType = adns.TLSAMatchType
)
