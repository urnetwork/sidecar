//go:build !ios_extension && !sidecar_http && !js

// Only the names of the operator's authorities go to the public resolver.
// Both authorities must agree before a held key can be treated as absent.
package sidecar

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// One desktop's bounded DNS reads. Tests provide the authoritative replies directly.
type mailAuthority struct {
	root     string
	doh      SmtpDohForwarder
	clock    Clock
	timeout  time.Duration
	exchange func(context.Context, string, *dns.Msg) (*dns.Msg, error)
}

// Return no network transport to a test. A truncated UDP answer needs the same question over TCP.
func newMailAuthority(root string, doh SmtpDohForwarder, clock Clock, timeout time.Duration) *mailAuthority {
	reader := &mailAuthority{root: strings.TrimSuffix(root, "."), doh: doh, clock: clockOrReal(clock), timeout: timeout}
	if !testing.Testing() {
		reader.exchange = func(ctx context.Context, endpoint string, message *dns.Msg) (*dns.Msg, error) {
			client := &dns.Client{Net: "udp", Timeout: timeout}
			reply, _, err := client.ExchangeContext(ctx, message, endpoint)
			if err == nil && reply != nil && (reply.Truncated || reply.Len() > dns.MinMsgSize) {
				client.Net = "tcp"
				reply, _, err = client.ExchangeContext(ctx, message, endpoint)
			}
			return reply, err
		}
	}
	return reader
}

// Ask for one private owner by name, without recursion or a public fallback.
// An empty answer is meaningful only when the reply is an authoritative denial.
func (self *mailAuthority) lookup(ctx context.Context, name string, rrtype uint16) ([]string, error) {
	if self == nil || self.exchange == nil || self.doh == nil || self.root == "" || !strings.HasSuffix(strings.TrimSuffix(name, "."), "."+self.root) {
		return nil, ErrMailUnbound
	}
	ctx, cancel := context.WithTimeout(ctx, self.timeout)
	defer cancel()
	var values []string
	for index, ns := range []string{"ns1.", "ns2."} {
		var result []string
		found := false
		for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			answer, ok := smtpDohLookup(ctx, self.doh, self.clock, self.timeout, kind, ns+self.root)
			if !ok {
				continue
			}
			for _, resource := range answer.resources {
				var address netip.Addr
				switch value := resource.Body.(type) {
				case *dnsmessage.AResource:
					address = netip.AddrFrom4(value.A)
				case *dnsmessage.AAAAResource:
					address = netip.AddrFrom16(value.AAAA).Unmap()
				}
				if !address.IsGlobalUnicast() || address.IsPrivate() {
					continue
				}
				request := new(dns.Msg)
				request.SetQuestion(dns.Fqdn(name), rrtype)
				request.RecursionDesired = false
				reply, err := self.exchange(ctx, net.JoinHostPort(address.String(), "53"), request)
				if err != nil || reply == nil || reply.Id != request.Id || !reply.Response || !reply.Authoritative || reply.Truncated ||
					len(reply.Question) != 1 || reply.Question[0] != request.Question[0] || (reply.Rcode != dns.RcodeSuccess && reply.Rcode != dns.RcodeNameError) {
					continue
				}
				for _, record := range reply.Answer {
					if !strings.EqualFold(record.Header().Name, request.Question[0].Name) || record.Header().Class != dns.ClassINET || record.Header().Rrtype != rrtype {
						return nil, ErrSidecarApiReply
					}
					switch row := record.(type) {
					case *dns.TXT:
						result = append(result, strings.Join(row.Txt, ""))
					case *dns.TLSA:
						result = append(result, fmt.Sprintf("%d %d %d %s", row.Usage, row.Selector, row.MatchingType, strings.ToUpper(row.Certificate)))
					default:
						return nil, ErrSidecarApiReply
					}
				}
				if len(result) > 0 && reply.Rcode != dns.RcodeSuccess {
					return nil, ErrSidecarApiReply
				}
				found = true
				break
			}
			if found {
				break
			}
		}
		if !found {
			return nil, ErrMailUnbound
		}
		slices.Sort(result)
		if index > 0 && !slices.Equal(values, result) {
			return nil, ErrMailRecordsApproval
		}
		values = result
	}
	return values, nil
}
