//go:build !sidecar_http && !ios_extension

// The resolver a receiver in ur.io's page asks (§15.5's checks, D-SOCK-18). A browser opens no socket and no address of
// its own, so connect's DohCache can't run there: this one asks public resolvers by name over HTTPS, as RFC 8484's GET
// with an Accept header alone, which every browser sends across origins with no preflight, and whose answers its own
// cache keeps for as long as the resolver says.
//
//	order     Urls' first; the next once one failed, or after Stagger with no answer. The first usable answer is taken
//	usable    200 with a DNS message that answers the question asked, not truncated, NOERROR or NXDOMAIN; for
//	          ForwardDnssec also the DO bit echoed (RFC 3225), its signatures the caller's to validate
//	no answer from any: not usable, so the checks read temperror and the mail says its checks are incomplete (§15.6)
//
// MailDnsStub keeps the answers, so nothing is kept here, and no name is logged (I-13). Safe for concurrent use. It
// builds on every leg, for its tests.

package sidecar

import (
	"context"
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const mailPageDohMediaType = "application/dns-message"

// A page resolver's settings. Every number must be positive.
type MailPageDohSettings struct {
	// https URLs by name, asked in this order.
	Urls []string
	// How long a resolver has before the next is asked beside it.
	Stagger time.Duration
	// The longest answer read.
	ResponseMaxByteCount int
	Client               *http.Client
	// What a leg adds to each request, nil for nothing.
	Prepare func(request *http.Request)
}

// Three operators that filter nothing and answer a page of any origin: Cloudflare, Quad9 and DNS.SB. The page's
// Content-Security-Policy names the same three.
func DefaultMailPageDohSettings() *MailPageDohSettings {
	return &MailPageDohSettings{
		Urls: []string{
			"https://cloudflare-dns.com/dns-query",
			"https://dns10.quad9.net/dns-query",
			"https://doh.dns.sb/dns-query",
		},
		Stagger:              1500 * time.Millisecond,
		ResponseMaxByteCount: 64 * 1024,
		Client:               &http.Client{Transport: defaultPageTransport()},
	}
}

// Resolves names over HTTPS, asking several resolvers.
type MailPageDoh struct {
	settings *MailPageDohSettings
	clock    Clock
}

var _ MailReceiverDoh = (*MailPageDoh)(nil)

// A resolver on settings, its stagger on clock, real time when nil.
func NewMailPageDoh(settings *MailPageDohSettings, clock Clock) *MailPageDoh {
	return &MailPageDoh{settings: settings, clock: clockOrReal(clock)}
}

// The first usable answer for a domain from the resolvers.
func (self *MailPageDoh) Forward(ctx context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	return self.forward(ctx, qType, domain, false)
}

// As Forward, with the query asking for DNSSEC records.
func (self *MailPageDoh) ForwardDnssec(ctx context.Context, qType dnsmessage.Type, domain string) ([]byte, bool) {
	return self.forward(ctx, qType, domain, true)
}

// Asks the resolvers one after another, staggered, and takes the first usable answer.
func (self *MailPageDoh) forward(ctx context.Context, qType dnsmessage.Type, domain string, dnssecOk bool) ([]byte, bool) {
	name, err := dnsmessage.NewName(strings.TrimSuffix(domain, ".") + ".")
	if err != nil {
		return nil, false
	}
	query, err := mailPageDohQuery(qType, name, dnssecOk, self.settings.ResponseMaxByteCount)
	if err != nil {
		return nil, false
	}
	// the others end with the first usable answer
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answers := make(chan []byte, len(self.settings.Urls))
	next, waiting := 0, 0
	for {
		var stagger <-chan time.Time
		if next < len(self.settings.Urls) {
			resolverUrl := self.settings.Urls[next]
			next += 1
			waiting += 1
			go func() {
				answers <- self.ask(ctx, resolverUrl, query, qType, name, dnssecOk)
			}()
			if next < len(self.settings.Urls) {
				stagger = self.clock.After(self.settings.Stagger)
			}
		}
		if waiting == 0 {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-stagger:
		case answer := <-answers:
			if answer != nil {
				return answer, true
			}
			waiting -= 1
		}
	}
}

// resolverUrl's usable answer, else nil.
func (self *MailPageDoh) ask(ctx context.Context, resolverUrl string, query []byte, qType dnsmessage.Type, name dnsmessage.Name, dnssecOk bool) []byte {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, resolverUrl+"?dns="+base64.RawURLEncoding.EncodeToString(query), nil)
	if err != nil {
		return nil
	}
	request.Header.Set("Accept", mailPageDohMediaType)
	if self.settings.Prepare != nil {
		self.settings.Prepare(request)
	}
	response, err := self.settings.Client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != mailPageDohMediaType || response.StatusCode != http.StatusOK {
		return nil
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(self.settings.ResponseMaxByteCount)+1))
	if err != nil || self.settings.ResponseMaxByteCount < len(answer) || !mailPageDohUsable(answer, qType, name, dnssecOk) {
		return nil
	}
	return answer
}

// The question on the wire, its id 0 so that a cache holds one answer for it (RFC 8484 §4.1).
func mailPageDohQuery(qType dnsmessage.Type, name dnsmessage.Name, dnssecOk bool, payloadByteCount int) ([]byte, error) {
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: qType, Class: dnsmessage.ClassINET}},
	}
	if dnssecOk {
		opt := dnsmessage.ResourceHeader{}
		if err := opt.SetEDNS0(min(payloadByteCount, 0xffff), dnsmessage.RCodeSuccess, true); err != nil {
			return nil, err
		}
		message.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	return message.Pack()
}

// The file header's usable.
func mailPageDohUsable(answer []byte, qType dnsmessage.Type, name dnsmessage.Name, dnssecOk bool) bool {
	message := dnsmessage.Message{}
	if err := message.Unpack(answer); err != nil || !message.Response || message.Truncated || len(message.Questions) != 1 {
		return false
	}
	question := message.Questions[0]
	if question.Type != qType || question.Class != dnsmessage.ClassINET || mailDnsName(question.Name.String()) != mailDnsName(name.String()) {
		return false
	}
	rcode, signed := message.RCode, false
	for _, additional := range message.Additionals {
		if additional.Header.Type == dnsmessage.TypeOPT {
			rcode, signed = additional.Header.ExtendedRCode(message.RCode), additional.Header.DNSSECAllowed()
		}
	}
	return (rcode == dnsmessage.RCodeSuccess || rcode == dnsmessage.RCodeNameError) && (signed || !dnssecOk)
}
