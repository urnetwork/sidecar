//go:build js && sidecar_page && !ios_extension && !sidecar_http

package sidecar_test

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
)

// The exit's side of a test link in the page's program, whose connect carries no LocalUserNat (connect's
// hostOpensSockets): a page has no exit of its own, and its peers' run elsewhere. A netstack that answers for every
// address, whose TCP dials go where route sends them. It has no UDP.
type testEgressExit struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	cancel context.CancelFunc
	reader sync.WaitGroup
}

func newTestEgressExit(ctx context.Context, source connect.TransferPath, route func(ctx context.Context, network string, address string) (net.Conn, error), receive connect.ReceivePacketFunction) *testEgressExit {
	ctx, cancel := context.WithCancel(ctx)
	const nicId = tcpip.NICID(1)
	exit := &testEgressExit{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		}),
		link:   channel.New(1024, uint32(connect.DefaultTunnelMtu), ""),
		cancel: cancel,
	}
	must := func(err tcpip.Error) {
		if err != nil {
			panic("the test exit's stack: " + err.String())
		}
	}
	must(exit.stack.CreateNIC(nicId, exit.link))
	must(exit.stack.SetPromiscuousMode(nicId, true))
	must(exit.stack.SetSpoofing(nicId, true))
	exit.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicId}, {Destination: header.IPv6EmptySubnet, NIC: nicId}})
	// each connection asked for is dialed first, and refused where the dial fails
	forwarder := tcp.NewForwarder(exit.stack, 0, 64, func(request *tcp.ForwarderRequest) {
		id := request.ID()
		out, err := route(ctx, "tcp", net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort))))
		if err != nil {
			request.Complete(true)
			return
		}
		queue := &waiter.Queue{}
		endpoint, tcpipErr := request.CreateEndpoint(queue)
		request.Complete(tcpipErr != nil)
		if tcpipErr != nil {
			out.Close()
			return
		}
		in := gonet.NewTCPConn(queue, endpoint)
		stop := context.AfterFunc(ctx, func() {
			in.Close()
			out.Close()
		})
		defer stop()
		answered := make(chan struct{})
		go func() {
			defer close(answered)
			io.Copy(in, out)
			in.Close()
		}()
		io.Copy(out, in)
		out.Close()
		<-answered
	})
	exit.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
	exit.reader.Add(1)
	go func() {
		defer exit.reader.Done()
		for {
			packet := exit.link.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			data := view.ToSlice()
			view.Release()
			packet.DecRef()
			if ipPath, err := connect.ParseIpPath(data); err == nil {
				receive(source, connectprotocol.ProvideMode_Public, ipPath, data)
			}
		}
	}()
	return exit
}

func (self *testEgressExit) send(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	protocol := ipv4.ProtocolNumber
	if header.IPVersion(packet) == 6 {
		protocol = ipv6.ProtocolNumber
	}
	// a true return takes the packet, so its bytes are copied and the buffer goes back
	buffered := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	defer buffered.DecRef()
	connect.MessagePoolReturn(packet)
	self.link.InjectInbound(protocol, buffered)
	return true
}

func (self *testEgressExit) close() {
	self.cancel()
	self.reader.Wait()
	self.stack.Close()
}
