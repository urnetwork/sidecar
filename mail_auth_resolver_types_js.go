//go:build js && !sidecar_http && !ios_extension

// mail_auth_resolver_types.go's names on js, where adns does not compile: the fork's dns package has the same types of
// its own there (third_party/mox/dns/types_js.go). Upstream's mox does not build on js at all.

package sidecar

import (
	moxdns "github.com/mjl-/mox/dns"
)

type (
	// What a lookup says beside its records: whether DNSSEC proves them.
	mailDnsResult = moxdns.Result
	// A lookup that failed: whether the name isn't there, or the answer may come on another try.
	mailDnsError = moxdns.DNSError
	// One TLSA record: the certificate or key that a mail host's TLS has to show (DANE).
	mailDnsTlsa = moxdns.TLSA
	// Which certificate of the chain a TLSA record is about.
	mailDnsTlsaUsage = moxdns.TLSAUsage
	// Whether a TLSA record is about the whole certificate or its key alone.
	mailDnsTlsaSelector = moxdns.TLSASelector
	// How a TLSA record writes what it holds to: as it is, or by its hash.
	mailDnsTlsaMatchType = moxdns.TLSAMatchType
)
