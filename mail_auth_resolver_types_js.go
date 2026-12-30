//go:build js && !sidecar_http && !ios_extension

// mail_auth_resolver_types.go's names on js, where adns does not compile: the fork's dns package has the same types of
// its own there (third_party/mox/dns/types_js.go). Upstream's mox does not build on js at all.

package sidecar

import (
	moxdns "github.com/mjl-/mox/dns"
)

type (
	mailDnsResult        = moxdns.Result
	mailDnsError         = moxdns.DNSError
	mailDnsTlsa          = moxdns.TLSA
	mailDnsTlsaUsage     = moxdns.TLSAUsage
	mailDnsTlsaSelector  = moxdns.TLSASelector
	mailDnsTlsaMatchType = moxdns.TLSAMatchType
)
