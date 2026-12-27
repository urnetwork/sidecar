//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// How a device gets certificates for hosts on a domain that its network has proved, for the public names a person gives
// (tls_names_own.go). The host gives it, since it links the certificate authority's client (the package tlsacme); a
// device without it gives no page an address on an own domain. Safe for concurrent use.
type TlsOwnCertificates interface {
	// The address of the certificate authority's terms, empty where it names none.
	Terms(ctx context.Context) (string, error)
	// The domain's account as far as this device knows it. The server tells of one only once this device serves an active
	// host of the domain.
	Account(ctx context.Context, domain string) (*TlsOwnAccount, error)
	// Makes the domain's account at the certificate authority and keeps its key in the person's secret repo, or finds the
	// one this device made before, and answers its URI. The server isn't told. The person has agreed to the terms.
	// ErrTlsOwnAdmin where the device isn't an Owner's or Admin's.
	Prepare(ctx context.Context, domain string) (accountUri string, err error)
	// Tells the server of the account, made first where there is none. ErrTlsOwnAdmin as before.
	Create(ctx context.Context, domain string) error
	// Looks for certificates to order now, not at the next time.
	Wake()
	// One public resolver's answer for name, canonical, and qType, a DnsWatchType value.
	Lookup(ctx context.Context, name string, qType uint16) (*DnsWatchAnswer, error)
}

// See TlsOwnCertificates.Account.
type TlsOwnAccount struct {
	// Its URI, empty for none that this device knows.
	Uri string
	// The server has it.
	Told bool
	// This device can read its key.
	Usable bool
}

// Only an Owner's or Admin's device makes a domain's account.
var ErrTlsOwnAdmin = errors.New("only an Owner's or Admin's device makes a domain's certificate account")

// The certificate authority of own hosts, as a CAA record names it.
const tlsOwnCaaIssuer = "letsencrypt.org"

// Asks a public resolver.
type tlsOwnLookup func(ctx context.Context, name string, qType uint16) (*DnsWatchAnswer, error)

// The addresses that lead to host, none where it has none.
func (self tlsOwnLookup) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	addresses := []netip.Addr{}
	for _, qType := range []uint16{DnsWatchTypeA, DnsWatchTypeAaaa} {
		answer, err := self(ctx, CanonicalDnsRecordName(host), qType)
		if err != nil {
			return nil, err
		}
		for _, value := range answer.Values {
			address, err := netip.ParseAddr(value)
			if err != nil {
				return nil, err
			}
			addresses = append(addresses, address)
		}
	}
	return addresses, nil
}

// Whether host leads to ours now, false where either cannot be read.
func (self tlsOwnLookup) leads(ctx context.Context, host string, ours string) bool {
	addresses, err := self.addresses(ctx, ours)
	if err != nil {
		return false
	}
	theirs, err := self.addresses(ctx, host)
	return err == nil && tlsOwnLeads(theirs, addresses)
}

// Whether host leads to addresses and nowhere else: a visitor, or the certificate authority, may take any of them.
func tlsOwnLeads(host []netip.Addr, addresses []netip.Addr) bool {
	return len(host) != 0 && !slices.ContainsFunc(host, func(address netip.Addr) bool { return !slices.Contains(addresses, address) })
}

// The CAA records that hold for host as the certificate authority finds them (RFC 8659, 3), and the name they stand at,
// empty for none.
func (self tlsOwnLookup) caa(ctx context.Context, host string) (string, []*TlsCaaRecord, error) {
	for name := host; strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
		answer, err := self(ctx, CanonicalDnsRecordName(name), DnsWatchTypeCaa)
		if err != nil {
			return "", nil, err
		}
		if len(answer.Values) == 0 {
			continue
		}
		records := []*TlsCaaRecord{}
		for _, value := range answer.Values {
			// "<flags> <tag> <value>", the value as its bytes
			_, rest, _ := strings.Cut(value, " ")
			tag, text, _ := strings.Cut(rest, " ")
			records = append(records, &TlsCaaRecord{Tag: tag, Value: text})
		}
		return name, records, nil
	}
	return "", nil, nil
}

// The record that lets only accountUri get certificates.
func tlsOwnCaaRecord(accountUri string) *TlsCaaRecord {
	return &TlsCaaRecord{Tag: "issue", Value: tlsOwnCaaIssuer + "; accounturi=" + accountUri}
}

// What records say of the certificate authority: whether accountUri may order at all, and whether a record is there that
// names it. No record that names an issuer keeps nobody out.
func tlsOwnCaaAllows(records []*TlsCaaRecord, accountUri string) (allowed bool, named bool) {
	restricted := false
	for _, record := range records {
		if !strings.EqualFold(record.Tag, "issue") {
			continue
		}
		restricted = true
		issuer, parameters, ok := record.IssueValue()
		if !ok || issuer != tlsOwnCaaIssuer {
			continue
		}
		account, pinned := parameters["accounturi"]
		named = named || pinned && accountUri != "" && account == accountUri
		allowed = allowed || !pinned
	}
	return allowed || named || !restricted, named
}
