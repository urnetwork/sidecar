//go:build js

package dns

// adns's types that a Resolver answers with, for js, where adns does not compile: its resolver opens sockets, which a
// browser does not have. The fields, their types and DNSError's text are adns's. There is no StrictResolver on js, so a
// verifier there takes the Resolver its caller gives.

// Result has additional information about a DNS lookup.
type Result struct {
	// Authentic indicates whether the response was DNSSEC-signed and verified.
	Authentic bool
}

// DNSError represents a DNS lookup error.
type DNSError struct {
	UnwrapErr   error  // error returned by the [DNSError.Unwrap] method, might be nil
	Err         string // description of the error
	Name        string // name looked for
	Server      string // server used
	IsTimeout   bool   // if true, timed out; not all timeouts set this
	IsTemporary bool   // if true, error is temporary; not all errors set this
	IsNotFound  bool   // if true, the name, or a record of the requested type, does not exist
}

// Unwrap returns e.UnwrapErr.
func (e *DNSError) Unwrap() error { return e.UnwrapErr }

func (e *DNSError) Error() string {
	if e == nil {
		return "<nil>"
	}
	s := "lookup " + e.Name
	if e.Server != "" {
		s += " on " + e.Server
	}
	s += ": " + e.Err
	return s
}

// Timeout reports whether the DNS lookup is known to have timed out.
func (e *DNSError) Timeout() bool { return e.IsTimeout }

// Temporary reports whether the DNS error is known to be temporary.
func (e *DNSError) Temporary() bool { return e.IsTimeout || e.IsTemporary }

// TLSAUsage indicates which certificate/public key verification must be done.
type TLSAUsage uint8

// TLSASelector indicates the data the "certificate association" field is based on.
type TLSASelector uint8

// TLSAMatchType indicates in which form the data as indicated by the selector is stored in the record.
type TLSAMatchType uint8

// TLSA represents a TLSA DNS record.
type TLSA struct {
	Usage     TLSAUsage     // Which validations must be performed.
	Selector  TLSASelector  // What needs to be validated (full certificate or only public key).
	MatchType TLSAMatchType // In which form the certificate/public key is stored in CertAssoc.
	CertAssoc []byte        // Certificate association data.
}

// WithPackage names the subsystem that asks, which only a StrictResolver keeps.
func WithPackage(resolver Resolver, name string) Resolver {
	return resolver
}
