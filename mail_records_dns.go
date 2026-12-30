//go:build !ios_extension && !sidecar_http && !js

// Only the names of the operator's authorities go to the public resolver.
// Both authorities must agree before a held key can be treated as absent.
package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// One desktop's bounded DNS reads. Tests provide the authoritative replies directly.
type mailAuthority struct {
	root     string
	doh      SmtpDohForwarder
	clock    Clock
	timeout  time.Duration
	exchange func(context.Context, string, string, []byte) ([]byte, error)
	// what a validated DoH answer is held to; nil takes the DNS root's keys
	anchors *SmtpDnssecAnchors
}

// Return no network transport to a test. A truncated UDP answer needs the same question over TCP.
func newMailAuthority(root string, doh SmtpDohForwarder, clock Clock, timeout time.Duration) *mailAuthority {
	reader := &mailAuthority{root: strings.TrimSuffix(root, "."), doh: doh, clock: clockOrReal(clock), timeout: timeout}
	if !testing.Testing() {
		reader.exchange = mailAuthorityExchange((&net.Dialer{}).DialContext)
	}
	return reader
}

// A standard DNS datagram without EDNS is 512 octets. Read one extra byte to
// detect a larger reply. DNS over TCP carries a two-octet length prefix.
const mailAuthorityUdpBytes = 512

// One query over dial. Use the numeric address of the operator's authority. No OS resolver or
// recursive resolver gets the private name. The caller owns the whole budget.
func mailAuthorityExchange(dial MailAuthorityDial) func(context.Context, string, string, []byte) ([]byte, error) {
	return func(ctx context.Context, network, endpoint string, query []byte) ([]byte, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			return nil, ErrMailUnbound
		}
		conn, err := dial(ctx, network, endpoint)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		return mailAuthorityFrame(conn, network, query)
	}
}

// Only standard requests without extensions are sent. A short TCP frame is a
// failure, never an authoritative denial.
func mailAuthorityFrame(conn io.ReadWriter, network string, query []byte) ([]byte, error) {
	if len(query) == 0 || len(query) > mailAuthorityUdpBytes || (network != "udp" && network != "tcp") {
		return nil, ErrSidecarApiReply
	}
	frame := query
	if network == "tcp" {
		frame = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
	}
	if n, err := conn.Write(frame); err != nil {
		return nil, err
	} else if n != len(frame) {
		return nil, io.ErrShortWrite
	}
	if network == "udp" {
		packet := make([]byte, mailAuthorityUdpBytes+1)
		n, err := conn.Read(packet)
		return packet[:n], err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	packet := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(conn, packet)
	return packet, err
}

// Require a direct response to this question. A truncated datagram may have
// no complete resource records, so inspect the header before decoding them.
// heard is set once anything came back from the server.
func (self *mailAuthority) ask(ctx context.Context, endpoint string, question dnsmessage.Question, heard *bool) (*dnsmessage.Message, error) {
	var nonce [2]byte
	rand.Read(nonce[:])
	id := binary.BigEndian.Uint16(nonce[:])
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: id}, Questions: []dnsmessage.Question{question}}
	query, err := message.Pack()
	if err != nil {
		return nil, err
	}
	for _, network := range []string{"udp", "tcp"} {
		wire, err := self.exchange(ctx, network, endpoint, query)
		if err != nil {
			return nil, err
		}
		*heard = true
		var parser dnsmessage.Parser
		header, err := parser.Start(wire)
		if err != nil || !header.Response || header.ID != id || header.OpCode != 0 {
			return nil, ErrSidecarApiReply
		}
		if network == "udp" && (header.Truncated || len(wire) > mailAuthorityUdpBytes) {
			continue
		}
		reply := &dnsmessage.Message{}
		if header.Truncated || !header.Authoritative ||
			(header.RCode != dnsmessage.RCodeSuccess && header.RCode != dnsmessage.RCodeNameError) ||
			reply.Unpack(wire) != nil || len(reply.Questions) != 1 || reply.Questions[0] != question {
			return nil, ErrSidecarApiReply
		}
		return reply, nil
	}
	return nil, ErrSidecarApiReply
}

// Ask for one private owner by name, without recursion or a public fallback.
// An empty answer is meaningful only when the reply is an authoritative denial.
func (self *mailAuthority) lookup(ctx context.Context, name string, rrtype uint16) ([]string, error) {
	if self == nil || self.exchange == nil || self.doh == nil || self.root == "" || !strings.HasSuffix(strings.TrimSuffix(name, "."), "."+self.root) {
		return nil, ErrMailUnbound
	}
	owner, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil || (rrtype != DnsWatchTypeTxt && rrtype != DnsWatchTypeTlsa) {
		return nil, ErrSidecarApiReply
	}
	question := dnsmessage.Question{Name: owner, Type: dnsmessage.Type(rrtype), Class: dnsmessage.ClassINET}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, self.timeout)
	defer cancel()
	var values []string
	dialed, heard, missing := false, false, false
	for index, ns := range []string{"ns1.", "ns2."} {
		// each name server has half the time, so a silent first one leaves the second its turn
		nsCtx, nsCancel := context.WithTimeout(ctx, self.timeout/2)
		defer nsCancel()
		var result []string
		found := false
		for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			answer, ok := smtpDohLookup(nsCtx, self.doh, self.clock, self.timeout, kind, ns+self.root)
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
				dialed = true
				reply, err := self.ask(nsCtx, net.JoinHostPort(address.String(), "53"), question, &heard)
				if err != nil {
					continue
				}
				for _, record := range reply.Answers {
					if !strings.EqualFold(record.Header.Name.String(), owner.String()) ||
						record.Header.Class != dnsmessage.ClassINET || record.Header.Type != question.Type {
						return nil, ErrSidecarApiReply
					}
					switch row := record.Body.(type) {
					case *dnsmessage.TXTResource:
						result = append(result, strings.Join(row.TXT, ""))
					case *dnsmessage.UnknownResource:
						if rrtype != DnsWatchTypeTlsa || len(row.Data) <= 3 {
							return nil, ErrSidecarApiReply
						}
						result = append(result, fmt.Sprintf("%d %d %d %X", row.Data[0], row.Data[1], row.Data[2], row.Data[3:]))
					default:
						return nil, ErrSidecarApiReply
					}
				}
				if len(result) > 0 && reply.RCode != dnsmessage.RCodeSuccess {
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
			if heard {
				return nil, ErrMailUnbound
			}
			missing = true
			continue
		}
		slices.Sort(result)
		if index > 0 && !slices.Equal(values, result) {
			return nil, ErrMailRecordsApproval
		}
		values = result
	}
	if missing {
		if dialed && !heard && rrtype == DnsWatchTypeTxt {
			return nil, &mailAuthoritySilentError{checked: self.checked(parent, owner.String())}
		}
		return nil, ErrMailUnbound
	}
	return values, nil
}

// The TXT records at name as the sender's DoH answers them, only where the answer validates to the root's keys. Asked
// once no name server could be reached, as on a network that blocks port 53. nil for a denial, an unsigned answer,
// an alias or a resolver with no DNSSEC transport.
func (self *mailAuthority) checked(ctx context.Context, name string) []string {
	forwarder, ok := self.doh.(DnsWatchDnssecForwarder)
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.timeout)
	defer cancel()
	text := strings.TrimSuffix(name, ".")
	asked, _ := smtpDnsNameFromText(text)
	lookup, err := NewSmtpMxDnsResolver(forwarder, self.anchors, nil, self.clock).lookup(ctx, text, DnsWatchTypeTxt)
	if err != nil || !lookup.secure || lookup.nameError || lookup.owner != asked {
		return nil
	}
	var values []string
	for _, record := range lookup.records {
		// the parser kept each string behind its length
		var value []byte
		for rest := record.rdata; 0 < len(rest); {
			end := 1 + int(rest[0])
			if len(rest) < end {
				return nil
			}
			value = append(value, rest[1:end]...)
			rest = rest[end:]
		}
		values = append(values, string(value))
	}
	return values
}
