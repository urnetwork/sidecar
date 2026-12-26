//go:build !ios_extension && !sidecar_http && !(js && sidecar_page)

package sidecar_test

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/urnetwork/connect"
	connectprotocol "github.com/urnetwork/connect/protocol"
)

// The exit's side of a test link: connect's LocalUserNat, whose TCP dials go where route sends them and whose UDP dials
// all fail.
type testEgressExit struct {
	nat    *connect.LocalUserNat
	remove func()
}

func newTestEgressExit(ctx context.Context, source connect.TransferPath, route func(ctx context.Context, network string, address string) (net.Conn, error), receive connect.ReceivePacketFunction) *testEgressExit {
	settings := connect.DefaultLocalUserNatSettings()
	tcpSettings := *settings.TcpBufferSettings
	tcpSettings.DialContextSettings = &connect.DialContextSettings{DialContext: route}
	settings.TcpBufferSettings = &tcpSettings
	udpSettings := *settings.UdpBufferSettings
	udpSettings.DialContextSettings = &connect.DialContextSettings{DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
		return nil, errors.New("the test exit dials no udp")
	}}
	settings.UdpBufferSettings = &udpSettings
	settings.Log = connect.NewNoopLogger()
	nat := connect.NewLocalUserNat(ctx, "test exit", settings)
	return &testEgressExit{nat: nat, remove: nat.AddReceivePacketCallback(receive)}
}

func (self *testEgressExit) send(source connect.TransferPath, provideMode connectprotocol.ProvideMode, packet []byte, timeout time.Duration) bool {
	return self.nat.SendPacket(source, provideMode, packet, timeout)
}

func (self *testEgressExit) close() {
	self.remove()
	self.nat.Close()
}
