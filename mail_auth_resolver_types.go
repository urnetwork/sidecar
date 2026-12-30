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
	// What a lookup says beside its records: whether DNSSEC proves them.
	mailDnsResult = adns.Result
	// A lookup that failed: whether the name isn't there, or the answer may come on another try.
	mailDnsError = adns.DNSError
	// One TLSA record: the certificate or key that a mail host's TLS has to show (DANE).
	mailDnsTlsa = adns.TLSA
	// Which certificate of the chain a TLSA record is about.
	mailDnsTlsaUsage = adns.TLSAUsage
	// Whether a TLSA record is about the whole certificate or its key alone.
	mailDnsTlsaSelector = adns.TLSASelector
	// How a TLSA record writes what it holds to: as it is, or by its hash.
	mailDnsTlsaMatchType = adns.TLSAMatchType
)
