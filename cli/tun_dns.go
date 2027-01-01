// Ordinary names follow ur tun's default traffic. The bridge resolves
// private names first. Its other questions go to connect's encrypted
// resolver on a separate userspace ip stack. That stack has exactly the
// same route, exit and refusal decisions as packets read from the device.

package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar/device"
)

// Where the private resolver sends an ordinary question.
type urTunResolverBridge interface {
	SetTunnelResolver(device.BridgeResolverUpstream)
}

var _ urTunResolverBridge = (*device.Bridge)(nil)

// One direction of travel, until default traffic changes. There is
// deliberately no stack or cache to consult while traffic is refused.
type urTunDns struct {
	stack *connect.Tun
	done  chan struct{}
}

var errUrTunDns = errors.New("no tunnel resolver is available")

// All questions and the bootstrap of the encrypted connection must
// stay in the tunnel. The default servers are addressed by ip.
func urTunResolverSettings() *connect.DnsResolverSettings {
	settings := connect.DefaultDnsResolverSettings()
	settings.EnableRemoteDoh = true
	settings.EnableRemoteDns = false
	settings.EnableLocalDns = false
	settings.EnableLocalDoh = false
	return settings
}

// The sync owner switches upstream before the helper starts taking
// ordinary names and restores split dns after the helper releases them.
func (self *urTun) routeDns(plan urTunDefaultPlan) error {
	bridge, ok := self.bridge.(urTunResolverBridge)
	if !ok {
		return nil
	}
	old := self.dns.Load()
	if !plan.Take {
		if old != nil {
			bridge.SetTunnelResolver(nil)
			self.dns.Store(nil)
			old.close()
		}
		return nil
	}
	if old != nil && (old.stack != nil) == plan.Destination {
		return nil
	}
	next := &urTunDns{}
	var err error
	if plan.Destination {
		next.stack, err = connect.CreateTunWithResolver(self.ctx, connect.DefaultTunSettings(), urTunResolverSettings())
		if err == nil {
			next.done = make(chan struct{})
			go func() {
				defer close(next.done)
				packets := make([][]byte, max(1, self.settings.ReadBatchCount))
				for {
					n, readErr := next.stack.ReadBatch(packets)
					if readErr != nil {
						return
					}
					self.bridge.RouteBurst(packets[:n], self.send)
					clear(packets[:n])
				}
			}()
		}
	}
	self.dns.Store(next)
	bridge.SetTunnelResolver(next.query)
	if old != nil {
		old.close()
	}
	return err
}

// Return the dns message with the incoming transaction number. The
// resolver may share its answer, so change only a private copy.
func (self *urTunDns) query(ctx context.Context, wire []byte) ([]byte, error) {
	if self.stack == nil {
		return nil, errUrTunDns
	}
	message := &dnsmessage.Message{}
	if message.Unpack(wire) != nil || message.Response || message.OpCode != 0 || len(message.Questions) != 1 || message.Questions[0].Class != dnsmessage.ClassINET {
		return nil, errUrTunDns
	}
	question := message.Questions[0]
	domain := question.Name.String()
	if domain != "." {
		domain = strings.TrimSuffix(domain, ".")
	}
	signed := slices.ContainsFunc(message.Additionals, func(record dnsmessage.Resource) bool {
		return record.Header.Type == dnsmessage.TypeOPT && record.Header.DNSSECAllowed()
	})
	cache := self.stack.DohCache()
	if cache == nil {
		return nil, errUrTunDns
	}
	resolve := cache.Forward
	if signed {
		resolve = cache.ForwardDnssec
	}
	response, ok := resolve(ctx, question.Type, domain)
	if !ok || len(response) < 12 || ctx.Err() != nil {
		return nil, errUrTunDns
	}
	answer := bytes.Clone(response)
	binary.BigEndian.PutUint16(answer, message.ID)
	return answer, nil
}

// Responses for the resolver's addresses belong to its own ip stack.
// A bridge reply is borrowed and must be copied before handing it off.
func (self *urTunDns) receive(packet []byte) bool {
	if self.stack == nil || len(packet) < 20 {
		return false
	}
	var destination netip.Addr
	switch packet[0] >> 4 {
	case 4:
		destination = netip.AddrFrom4([4]byte(packet[16:20]))
	case 6:
		if len(packet) < 40 {
			return false
		}
		destination = netip.AddrFrom16([16]byte(packet[24:40]))
	default:
		return false
	}
	if !slices.Contains(self.stack.LocalAddresses(), destination) {
		return false
	}
	self.stack.Write(bytes.Clone(packet))
	return true
}

// End every lookup on the old route before the next session starts.
func (self *urTunDns) close() {
	if self.stack != nil {
		self.stack.Close()
		<-self.done
	}
}
