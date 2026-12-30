//go:build !js && !sidecar_http && !ios_extension

// What a lookup answers with (mail_auth_resolver.go), by the names mox's own dns package gives these types to: adns's.
// The fork in third_party/mox names them in its dns package too, but upstream's doesn't, and a project that requires
// this module's tag links upstream's, since Go ignores a dependency's replaces (third_party/mox/URNETWORK.md). So the
// root names them here, and check/hygiene_forks_test.go keeps names that only a fork has out of its other files.

package sidecar

import (
	"github.com/mjl-/adns"
)

type (
	mailDnsResult        = adns.Result
	mailDnsError         = adns.DNSError
	mailDnsTlsa          = adns.TLSA
	mailDnsTlsaUsage     = adns.TLSAUsage
	mailDnsTlsaSelector  = adns.TLSASelector
	mailDnsTlsaMatchType = adns.TLSAMatchType
)
