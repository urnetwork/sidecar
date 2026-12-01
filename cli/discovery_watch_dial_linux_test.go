//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/urnetwork/quic-go"
	"github.com/urnetwork/sidecar/sidecartest"
	"golang.org/x/sync/errgroup"
)

const (
	s8FixtureTunnelName = "s8-fixture-phone.test"
	s8FixtureTunnelALPN = "s8-fixture-tunnel"
	// QUIC's standard minimum Initial payload leaves room for UDP and IP on the 1280-byte TUN.
	s8FixtureInitialPacketSize = 1200
)

type s8DiscoveryServiceFixture struct {
	lan     netip.Addr
	control *net.TCPListener
	server  *tls.Config
	client  *tls.Config
}

func newS8DiscoveryServiceFixture(t *testing.T, lan netip.Addr) *s8DiscoveryServiceFixture {
	t.Helper()
	control, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(lan, s8DiscoveryPort)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = control.Close() })
	certificate, err := sidecartest.NewMxCertificate(s8FixtureTunnelName, false)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate.Leaf)
	return &s8DiscoveryServiceFixture{
		lan: lan, control: control,
		server: &tls.Config{Certificates: []tls.Certificate{certificate}, NextProtos: []string{s8FixtureTunnelALPN}, MinVersion: tls.VersionTLS13},
		client: &tls.Config{RootCAs: roots, ServerName: s8FixtureTunnelName, NextProtos: []string{s8FixtureTunnelALPN}, MinVersion: tls.VersionTLS13},
	}
}

type s8FixtureTunnelPorts struct {
	TCP  uint16
	QUIC uint16
}

// An already established native TCP flow can buffer writes after the cut. The listener's read is the delivery oracle.
func (fixture *s8DiscoveryServiceFixture) checkTCPPartition(t *testing.T, parent context.Context, endpoint netip.AddrPort, cut func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, urTestTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	viewer, err := (&net.Dialer{}).DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		t.Fatalf("dial the fixture before partition: %v", err)
	}
	defer viewer.Close()
	if err := fixture.control.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	advertiser, err := fixture.control.AcceptTCP()
	if err != nil {
		t.Fatalf("accept the fixture connection before partition: %v", err)
	}
	defer advertiser.Close()
	if err := errors.Join(viewer.SetDeadline(deadline), advertiser.SetDeadline(deadline)); err != nil {
		t.Fatal(err)
	}
	for _, exchange := range []struct {
		sender, receiver net.Conn
		payload          string
	}{
		{viewer, advertiser, "S8 request before partition"},
		{advertiser, viewer, "S8 response before partition"},
	} {
		if _, err := io.WriteString(exchange.sender, exchange.payload); err != nil {
			t.Fatal(err)
		}
		if err := s8DiscoveryRead(exchange.receiver, []byte(exchange.payload)); err != nil {
			t.Fatal(err)
		}
	}
	cut()
	if err := advertiser.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(viewer, "S8 request during partition"); err != nil {
		t.Fatalf("write to the established viewer socket: %v", err)
	}
	buffer := make([]byte, 64)
	count, err := advertiser.Read(buffer)
	if count != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the still-listening advertiser read %d bytes during partition: %v", count, err)
	}
}

// One request to the advertised endpoint supplies freshly chosen TCP and QUIC ports on the same device.
// Each run uses one tunnel so any failure leaves the other test untouched.
func (fixture *s8DiscoveryServiceFixture) roundTrip(t *testing.T, parent context.Context, endpoint netip.AddrPort, useQUIC bool) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(parent, urTestTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	tcpListener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(fixture.lan, 0)))
	if err != nil {
		return err
	}
	defer tcpListener.Close()
	udp, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(fixture.lan, 0)))
	if err != nil {
		return err
	}
	defer udp.Close()
	packets := &s8DiscoveryPackets{PacketConn: udp}
	quicListener, err := quic.Listen(packets, fixture.server, &quic.Config{
		InitialPacketSize: s8FixtureInitialPacketSize, DisablePathMTUDiscovery: true,
	})
	if err != nil {
		return err
	}
	defer quicListener.Close()
	if useQUIC {
		defer func() {
			t.Logf("QUIC listener at %s received %d and sent %d datagrams", udp.LocalAddr(), packets.received.Load(), packets.sent.Load())
		}()
	}
	ports := s8FixtureTunnelPorts{
		TCP:  tcpListener.Addr().(*net.TCPAddr).AddrPort().Port(),
		QUIC: quicListener.Addr().(*net.UDPAddr).AddrPort().Port(),
	}
	if err := fixture.control.SetDeadline(deadline); err != nil {
		return err
	}
	if err := tcpListener.SetDeadline(deadline); err != nil {
		return err
	}

	tcpRequest := "s8 TCP request to " + endpoint.Addr().String()
	quicRequest := "s8 QUIC request to " + endpoint.Addr().String()
	group, operationCtx := errgroup.WithContext(ctx)
	deadlinesSet := make(chan struct{})
	finish := context.AfterFunc(operationCtx, func() {
		defer close(deadlinesSet)
		_ = fixture.control.SetDeadline(time.Now())
		_ = tcpListener.Close()
		_ = quicListener.Close()
	})
	defer func() {
		if !finish() {
			<-deadlinesSet
		}
	}()

	group.Go(func() error {
		conn, err := fixture.control.AcceptTCP()
		if err != nil {
			return fmt.Errorf("accept fixture control connection: %w", err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
		if err := s8DiscoveryRead(conn, []byte("open fixture tunnels")); err != nil {
			return err
		}
		return json.NewEncoder(conn).Encode(ports)
	})
	if !useQUIC {
		group.Go(func() error {
			conn, err := tcpListener.AcceptTCP()
			if err != nil {
				return fmt.Errorf("accept chosen TCP port: %w", err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(deadline); err != nil {
				return err
			}
			if err := s8DiscoveryRead(conn, []byte(tcpRequest)); err != nil {
				return err
			}
			_, err = io.WriteString(conn, "TCP response from S8 fixture")
			return err
		})
	} else {
		group.Go(func() error {
			conn, err := quicListener.Accept(operationCtx)
			if err != nil {
				return fmt.Errorf("accept chosen QUIC port: %w", err)
			}
			stream, err := conn.AcceptStream(operationCtx)
			if err != nil {
				return err
			}
			defer stream.Close()
			if err := stream.SetDeadline(deadline); err != nil {
				return err
			}
			if err := s8DiscoveryRead(stream, []byte(quicRequest)); err != nil {
				return err
			}
			if _, err := io.WriteString(stream, "QUIC response from S8 fixture"); err != nil {
				return err
			}
			return s8DiscoveryRead(stream, []byte("received"))
		})
	}

	dialErr := fixture.dial(operationCtx, endpoint, tcpRequest, quicRequest, useQUIC)
	if dialErr != nil {
		cancel()
	}
	return errors.Join(dialErr, group.Wait())
}

func (fixture *s8DiscoveryServiceFixture) dial(ctx context.Context, endpoint netip.AddrPort, tcpRequest, quicRequest string, useQUIC bool) error {
	deadline, _ := ctx.Deadline()
	dialer := &net.Dialer{}
	control, err := dialer.DialContext(ctx, "tcp", endpoint.String())
	if err != nil {
		return fmt.Errorf("connect to the resolved service at %s: %w", endpoint, err)
	}
	defer control.Close()
	if err := control.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := io.WriteString(control, "open fixture tunnels"); err != nil {
		return err
	}
	var ports s8FixtureTunnelPorts
	if err := json.NewDecoder(io.LimitReader(control, 256)).Decode(&ports); err != nil {
		return fmt.Errorf("read the fixture's selected tunnel ports: %w", err)
	}
	if ports.TCP == 0 || ports.QUIC == 0 || ports.TCP == endpoint.Port() {
		return fmt.Errorf("unexpected selected ports: %+v", ports)
	}
	if useQUIC {
		return fixture.dialQUIC(ctx, netip.AddrPortFrom(endpoint.Addr(), ports.QUIC), quicRequest)
	}
	tcp, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(endpoint.Addr(), ports.TCP).String())
	if err != nil {
		return fmt.Errorf("connect to the fixture's chosen TCP port: %w", err)
	}
	defer tcp.Close()
	if err := tcp.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := io.WriteString(tcp, tcpRequest); err != nil {
		return err
	}
	return s8DiscoveryRead(tcp, []byte("TCP response from S8 fixture"))
}

func (fixture *s8DiscoveryServiceFixture) dialQUIC(ctx context.Context, address netip.AddrPort, request string) error {
	deadline, _ := ctx.Deadline()
	quicConn, err := quic.DialAddr(ctx, address.String(), fixture.client, &quic.Config{
		InitialPacketSize: s8FixtureInitialPacketSize, DisablePathMTUDiscovery: true,
	})
	if err != nil {
		return fmt.Errorf("connect to the fixture's chosen QUIC port: %w", err)
	}
	defer quicConn.CloseWithError(0, "")
	stream, err := quicConn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := io.WriteString(stream, request); err != nil {
		return err
	}
	if err := s8DiscoveryRead(stream, []byte("QUIC response from S8 fixture")); err != nil {
		return err
	}
	if _, err := io.WriteString(stream, "received"); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	// Wait for the peer's FIN before closing the connection so it can verify the reply receipt.
	end := make([]byte, 1)
	if _, err := stream.Read(end); !errors.Is(err, io.EOF) {
		return fmt.Errorf("wait for the fixture's QUIC receipt: %v", err)
	}
	return nil
}

type s8DiscoveryPackets struct {
	net.PacketConn
	received atomic.Uint64
	sent     atomic.Uint64
}

func (packets *s8DiscoveryPackets) ReadFrom(bytes []byte) (int, net.Addr, error) {
	count, source, err := packets.PacketConn.ReadFrom(bytes)
	if err == nil && count != 0 {
		packets.received.Add(1)
	}
	return count, source, err
}

func (packets *s8DiscoveryPackets) WriteTo(bytes []byte, target net.Addr) (int, error) {
	count, err := packets.PacketConn.WriteTo(bytes, target)
	if err == nil && count != 0 {
		packets.sent.Add(1)
	}
	return count, err
}

func (fixture *s8DiscoveryServiceFixture) udpRoundTrip(parent context.Context, address netip.Addr, size int) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(fixture.lan, 0)))
	if err != nil {
		return err
	}
	defer server.Close()
	if err := server.SetDeadline(deadline); err != nil {
		return err
	}
	port := server.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	client, err := (&net.Dialer{}).DialContext(ctx, "udp", netip.AddrPortFrom(address, port).String())
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.SetDeadline(deadline); err != nil {
		return err
	}
	request := bytes.Repeat([]byte("S8"), size/2)
	if _, err := client.Write(request); err != nil {
		return err
	}
	incoming := make([]byte, size+1)
	count, source, err := server.ReadFromUDPAddrPort(incoming)
	if err != nil {
		return fmt.Errorf("the private UDP listener read no datagram: %w", err)
	}
	if !bytes.Equal(incoming[:count], request) {
		return fmt.Errorf("the private UDP listener received %d unexpected bytes", count)
	}
	if _, err := server.WriteToUDPAddrPort(request, source); err != nil {
		return err
	}
	count, err = client.Read(incoming)
	if err != nil {
		return fmt.Errorf("reading the reply to the routed UDP datagram: %w", err)
	}
	if !bytes.Equal(incoming[:count], request) {
		return fmt.Errorf("the routed UDP reply held %d unexpected bytes", count)
	}
	return nil
}

func s8DiscoveryRead(reader io.Reader, want []byte) error {
	got := make([]byte, len(want))
	if _, err := io.ReadFull(reader, got); err != nil {
		return fmt.Errorf("read fixture response %q: %w", want, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("fixture response %q, expected %q", got, want)
	}
	return nil
}
