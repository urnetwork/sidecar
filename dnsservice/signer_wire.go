// What a host's signer and an edge's client say over the signer's socket (owner decision 809; QD-1458's
// second answer): HTTP/1.1 on a unix socket, versioned JSON carrying DNS wire-format RRsets.
//
//   - GET /key answers the ZSK's public key as a DNSKEY's field, 503 while the signer has no key.
//   - POST /sign takes the RRsets of one answer, each its records in uncompressed wire form, with the
//     purpose, the root, the DNSKEY the caller's window publishes for the ZSK and the window's end, and
//     answers one RRSIG for each, in order, in wire form. 429 at the purpose's cap, 403 for what the
//     signer never signs, 409 when it holds another key than the one named, 503 with no key, and 400
//     for a body this release cannot read.
//
// A reader ignores fields a newer release adds, and refuses a format newer than its own, so a signer
// and the connect blocks on its host, which deploy apart, read each other across one release. Each
// decoder holds what it reads to the message bound and to whole records, and leaves every judgment of
// what may be signed to the signer (zsk_local.go).

package dnsservice

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/miekg/dns"
)

// The format this release writes and reads.
const dnsSignerFormat = 1

// The signer's routes.
const (
	dnsSignerKeyPath  = "/key"
	dnsSignerSignPath = "/sign"
)

// What a client names the signer as in each request; the socket decides where it goes.
const dnsSignerBaseUrl = "http://dnssigner"

// A message that does not read: not JSON of a known format, or RRsets or signatures that are not whole
// records. The wrapping error says what, never the bytes.
var ErrDnsSignerMalformed = errors.New("dns signer message malformed")

// GET /key's answer.
type dnsSignerKeyAnswer struct {
	Format    int   `json:"format"`
	Algorithm uint8 `json:"algorithm"`
	// The ZSK's public key as a DNSKEY's field: X then Y, in base64 (RFC 6605 §4).
	PublicKey string `json:"public_key"`
}

// POST /sign's request.
type dnsSignerSignRequest struct {
	Format  int    `json:"format"`
	Purpose string `json:"purpose"`
	Root    string `json:"root"`
	// The DNSKEY the caller's window publishes for the ZSK, which the signer holds to its own key and
	// reads the key tag from.
	KeyFlags     uint16 `json:"key_flags"`
	KeyProtocol  uint8  `json:"key_protocol"`
	KeyAlgorithm uint8  `json:"key_algorithm"`
	PublicKey    string `json:"public_key"`
	// The window's end, in unix seconds.
	NotAfter int64 `json:"not_after"`
	// Each RRset's records in uncompressed wire form, in base64 as JSON writes bytes.
	Rrsets [][]byte `json:"rrsets"`
}

// POST /sign's answer.
type dnsSignerSignAnswer struct {
	Format int `json:"format"`
	// One RRSIG for each RRset, in the request's order, each in uncompressed wire form.
	Rrsigs [][]byte `json:"rrsigs"`
}

// One sign request as the signer acts on it.
type dnsSignerRequest struct {
	purpose  DnsSignPurpose
	root     string
	zsk      *dns.DNSKEY
	notAfter time.Time
	rrsets   [][]dns.RR
}

// Refuses with ErrDnsSignerMalformed and what failed.
func dnsSignerMalformed(format string, arguments ...any) error {
	return fmt.Errorf("%w: %s", ErrDnsSignerMalformed, fmt.Sprintf(format, arguments...))
}

// Records in uncompressed wire form, one after another. ErrDnsSignerMalformed for a record that does not
// pack.
func packDnsSignerRecords(records []dns.RR) ([]byte, error) {
	data := []byte{}
	for _, record := range records {
		if record == nil {
			return nil, dnsSignerMalformed("no record")
		}
		buffer := make([]byte, dns.Len(record))
		length, err := dns.PackRR(record, buffer, 0, nil, false)
		if err != nil {
			return nil, dnsSignerMalformed("a record that does not pack")
		}
		data = append(data, buffer[:length]...)
	}
	return data, nil
}

// The records data holds, read whole: at least one, each complete, and nothing left over.
func unpackDnsSignerRecords(data []byte) ([]dns.RR, error) {
	if len(data) == 0 {
		return nil, dnsSignerMalformed("no records")
	}
	records := []dns.RR{}
	for offset := 0; offset < len(data); {
		record, next, err := dns.UnpackRR(data, offset)
		if err != nil || record == nil || next <= offset {
			return nil, dnsSignerMalformed("records that do not read whole")
		}
		records = append(records, record)
		offset = next
	}
	return records, nil
}

// request's body.
func encodeDnsSignerSignRequest(request *dnsSignerRequest) ([]byte, error) {
	if request.zsk == nil {
		return nil, dnsSignerMalformed("no key")
	}
	body := &dnsSignerSignRequest{
		Format:       dnsSignerFormat,
		Purpose:      string(request.purpose),
		Root:         request.root,
		KeyFlags:     request.zsk.Flags,
		KeyProtocol:  request.zsk.Protocol,
		KeyAlgorithm: request.zsk.Algorithm,
		PublicKey:    request.zsk.PublicKey,
		NotAfter:     request.notAfter.Unix(),
		Rrsets:       make([][]byte, 0, len(request.rrsets)),
	}
	for _, rrset := range request.rrsets {
		data, err := packDnsSignerRecords(rrset)
		if err != nil {
			return nil, err
		}
		body.Rrsets = append(body.Rrsets, data)
	}
	return json.Marshal(body)
}

// Reads a sign request, at most settings' signer.message_max_bytes and one answer's RRsets, its records
// whole. Whether they may be signed is the signer's to judge.
func decodeDnsSignerSignRequest(data []byte, settings *DnsSettings) (*dnsSignerRequest, error) {
	if settings.Signer.MessageMaxByteCount < len(data) {
		return nil, dnsSignerMalformed("a request past signer.message_max_bytes")
	}
	var body dnsSignerSignRequest
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, dnsSignerMalformed("a request that does not read")
	}
	if body.Format <= 0 || dnsSignerFormat < body.Format {
		return nil, dnsSignerMalformed("format %d, where this reads %d", body.Format, dnsSignerFormat)
	}
	if len(body.Rrsets) == 0 || dnsAnswerRrsetMaxCount(settings) < len(body.Rrsets) {
		return nil, dnsSignerMalformed("%d RRsets, where one answer holds 1 to %d", len(body.Rrsets), dnsAnswerRrsetMaxCount(settings))
	}
	if _, ok := dns.IsDomainName(body.Root); !ok || !dns.IsFqdn(body.Root) {
		return nil, dnsSignerMalformed("a root that is no name")
	}
	request := &dnsSignerRequest{
		purpose: DnsSignPurpose(body.Purpose),
		root:    dns.CanonicalName(body.Root),
		zsk: &dns.DNSKEY{
			Hdr:       dns.RR_Header{Name: dns.CanonicalName(body.Root), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET},
			Flags:     body.KeyFlags,
			Protocol:  body.KeyProtocol,
			Algorithm: body.KeyAlgorithm,
			PublicKey: body.PublicKey,
		},
		notAfter: time.Unix(body.NotAfter, 0),
		rrsets:   make([][]dns.RR, 0, len(body.Rrsets)),
	}
	for _, data := range body.Rrsets {
		records, err := unpackDnsSignerRecords(data)
		if err != nil {
			return nil, err
		}
		request.rrsets = append(request.rrsets, records)
	}
	return request, nil
}

// The answer to a request: rrsigs in wire form.
func encodeDnsSignerSignAnswer(rrsigs []*dns.RRSIG) ([]byte, error) {
	body := &dnsSignerSignAnswer{Format: dnsSignerFormat, Rrsigs: make([][]byte, 0, len(rrsigs))}
	for _, rrsig := range rrsigs {
		data, err := packDnsSignerRecords([]dns.RR{rrsig})
		if err != nil {
			return nil, err
		}
		body.Rrsigs = append(body.Rrsigs, data)
	}
	return json.Marshal(body)
}

// Reads the answer to request: one RRSIG for each of its RRsets, in order, each covering that RRset's
// owner and type under its root with the key tag of its key, so a signer that answers out of order or
// for something else is never served.
func decodeDnsSignerSignAnswer(data []byte, request *dnsSignerRequest, settings *DnsSettings) ([]*dns.RRSIG, error) {
	if settings.Signer.MessageMaxByteCount < len(data) {
		return nil, dnsSignerMalformed("an answer past signer.message_max_bytes")
	}
	var body dnsSignerSignAnswer
	if err := json.Unmarshal(data, &body); err != nil {
		return nil, dnsSignerMalformed("an answer that does not read")
	}
	if body.Format <= 0 || dnsSignerFormat < body.Format {
		return nil, dnsSignerMalformed("format %d, where this reads %d", body.Format, dnsSignerFormat)
	}
	if len(body.Rrsigs) != len(request.rrsets) {
		return nil, dnsSignerMalformed("%d signatures for %d RRsets", len(body.Rrsigs), len(request.rrsets))
	}
	keyTag := request.zsk.KeyTag()
	rrsigs := make([]*dns.RRSIG, 0, len(body.Rrsigs))
	for index, data := range body.Rrsigs {
		records, err := unpackDnsSignerRecords(data)
		if err != nil {
			return nil, err
		}
		rrsig, ok := records[0].(*dns.RRSIG)
		if len(records) != 1 || !ok {
			return nil, dnsSignerMalformed("a signature that is no one RRSIG")
		}
		header := request.rrsets[index][0].Header()
		if rrsig.TypeCovered != header.Rrtype || dns.CanonicalName(rrsig.Hdr.Name) != dns.CanonicalName(header.Name) ||
			dns.CanonicalName(rrsig.SignerName) != request.root || rrsig.KeyTag != keyTag || rrsig.Algorithm != dnsSigningAlgorithm {
			return nil, dnsSignerMalformed("a signature over another RRset or by another key")
		}
		rrsigs = append(rrsigs, rrsig)
	}
	return rrsigs, nil
}

// GET /key's answer for the key whose DNSKEY field is publicText.
func encodeDnsSignerKeyAnswer(publicText string) ([]byte, error) {
	return json.Marshal(&dnsSignerKeyAnswer{Format: dnsSignerFormat, Algorithm: dnsSigningAlgorithm, PublicKey: publicText})
}

// Reads GET /key's answer: a P-256 point of the one algorithm, returned as the DNSKEY field in
// canonical base64, so two readings of one key compare equal.
func decodeDnsSignerKeyAnswer(data []byte, settings *DnsSettings) (string, error) {
	if settings.Signer.MessageMaxByteCount < len(data) {
		return "", dnsSignerMalformed("an answer past signer.message_max_bytes")
	}
	var body dnsSignerKeyAnswer
	if err := json.Unmarshal(data, &body); err != nil {
		return "", dnsSignerMalformed("an answer that does not read")
	}
	if body.Format <= 0 || dnsSignerFormat < body.Format {
		return "", dnsSignerMalformed("format %d, where this reads %d", body.Format, dnsSignerFormat)
	}
	if body.Algorithm != dnsSigningAlgorithm || !dnsP256PublicKeyValid(body.PublicKey) {
		return "", dnsSignerMalformed("a key that is no P-256 point of algorithm %d", dnsSigningAlgorithm)
	}
	public, err := dnsP256PublicKeyFromText(body.PublicKey)
	if err != nil {
		return "", dnsSignerMalformed("a key that is no P-256 point")
	}
	publicText, ok := dnsP256PublicKeyText(public)
	if !ok {
		return "", dnsSignerMalformed("a key that is no P-256 point")
	}
	return publicText, nil
}
