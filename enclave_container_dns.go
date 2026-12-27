//go:build !ios_extension && !sidecar_http

// The one port of the daemon's that a container reaches over its veth (DESIGN-COMPUTE §11.10; enclave_firewall.go's
// input chain): the nameserver of its resolv.conf, over UDP and TCP. The daemon answers through its overlay's resolver,
// so a container learns the network's names, and other names only while its egress mode has an internet. A question is
// opaque here: its bounds are, and what it names goes to no log.

package sidecar

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"strconv"
	"sync"
	"time"
)

// A container's nameserver.
type EnclaveContainerDnsSettings struct {
	// How long one question may take, its answer read included.
	QueryTimeout time.Duration
	// How many questions wait at once, and how many TCP connections stand. More are dropped, and the resolver in the
	// container asks again.
	QueryCount int
	ConnCount  int
	// How long a TCP connection may stay without a question.
	IdleTimeout time.Duration
}

func DefaultEnclaveContainerDnsSettings() *EnclaveContainerDnsSettings {
	return &EnclaveContainerDnsSettings{QueryTimeout: 10 * time.Second, QueryCount: 256, ConnCount: 32, IdleTimeout: 10 * time.Second}
}

// Answers one question in DNS's wire form (RFC 1035 4), with its id.
type EnclaveContainerDnsAnswer func(ctx context.Context, query []byte) ([]byte, error)

const (
	enclaveDnsHeaderByteCount = 12
	// What a UDP answer may hold where the question's own size option isn't read (RFC 1035 4.2.1). A longer one is cut
	// to its header and question with the TC bit, and is asked for again over TCP.
	enclaveDnsUdpByteCount = 512
)

// Serves the container's nameserver on the veth's host end once the container runs, until ctx ends. The answer closes
// once nothing of it runs.
func (self *EnclaveContainer) ServeDns(ctx context.Context, settings *EnclaveContainerDnsSettings, answer EnclaveContainerDnsAnswer) (<-chan struct{}, error) {
	if settings == nil {
		settings = DefaultEnclaveContainerDnsSettings()
	}
	if answer == nil || settings.QueryTimeout <= 0 || settings.QueryCount <= 0 || settings.ConnCount <= 0 || settings.IdleTimeout <= 0 {
		return nil, fmt.Errorf("%w: its nameserver", ErrEnclaveContainerSettings)
	}
	if _, err := self.runningLeader(); err != nil {
		return nil, err
	}
	address := net.JoinHostPort(self.plan.Network.HostPrefix.Addr().String(), strconv.Itoa(self.plan.Network.DnsPort))
	config := &net.ListenConfig{}
	packets, err := config.ListenPacket(ctx, "udp4", address)
	if err != nil {
		return nil, fmt.Errorf("the container's nameserver: %w", err)
	}
	listener, err := config.Listen(ctx, "tcp4", address)
	if err != nil {
		packets.Close()
		return nil, fmt.Errorf("the container's nameserver: %w", err)
	}
	server := &enclaveContainerDns{settings: settings, answer: answer, queries: make(chan struct{}, settings.QueryCount), conns: make(chan struct{}, settings.ConnCount)}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		packets.Close()
		listener.Close()
	})
	server.running.Go(func() { server.serveUdp(ctx, packets) })
	server.running.Go(func() { server.serveTcp(ctx, listener) })
	go func() {
		defer close(done)
		server.running.Wait()
		stop()
		packets.Close()
		listener.Close()
	}()
	return done, nil
}

type enclaveContainerDns struct {
	settings *EnclaveContainerDnsSettings
	answer   EnclaveContainerDnsAnswer
	queries  chan struct{}
	conns    chan struct{}
	running  sync.WaitGroup
}

func (self *enclaveContainerDns) serveUdp(ctx context.Context, packets net.PacketConn) {
	buffer := make([]byte, math.MaxUint16)
	for {
		n, from, err := packets.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// a port unreachable of an answer before
			if !enclaveDnsAgain(ctx) {
				return
			}
			continue
		}
		query := append([]byte(nil), buffer[:n]...)
		select {
		case self.queries <- struct{}{}:
		default:
			continue
		}
		self.running.Go(func() {
			defer func() { <-self.queries }()
			reply := self.reply(ctx, query)
			if enclaveDnsUdpByteCount < len(reply) {
				reply = enclaveDnsCut(reply)
			}
			if 0 < len(reply) {
				packets.WriteTo(reply, from)
			}
		})
	}
}

func (self *enclaveContainerDns) serveTcp(ctx context.Context, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || !enclaveDnsAgain(ctx) {
				return
			}
			continue
		}
		select {
		case self.conns <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		self.running.Go(func() {
			defer func() { <-self.conns }()
			defer conn.Close()
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			for {
				conn.SetDeadline(time.Now().Add(self.settings.IdleTimeout))
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				reply := self.reply(ctx, query)
				if len(reply) == 0 || math.MaxUint16 < len(reply) {
					return
				}
				conn.SetDeadline(time.Now().Add(self.settings.IdleTimeout))
				if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)); err != nil {
					return
				}
			}
		})
	}
}

// Waits a moment after a failed read or accept, so that one that goes on failing takes no processor. False once ctx ended.
func enclaveDnsAgain(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(10 * time.Millisecond):
		return true
	}
}

// The answer to query, SERVFAIL where there is none, and nothing for what is no question.
func (self *enclaveContainerDns) reply(ctx context.Context, query []byte) []byte {
	if len(query) < enclaveDnsHeaderByteCount || query[2]&0x80 != 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.QueryTimeout)
	defer cancel()
	reply, err := self.answer(ctx, query)
	if err == nil && enclaveDnsHeaderByteCount <= len(reply) && reply[0] == query[0] && reply[1] == query[1] && reply[2]&0x80 != 0 {
		return reply
	}
	const servFail = 2
	failed := enclaveDnsHeader(query)
	failed[2], failed[3] = 0x80|query[2]&0x79, 0x80|servFail
	return failed
}

// A long answer's header alone, with the TC bit: the resolver in the container asks again over TCP.
func enclaveDnsCut(reply []byte) []byte {
	cut := enclaveDnsHeader(reply)
	cut[2] |= 0x02
	return cut
}

// The message's id, flags and first question, no records.
func enclaveDnsHeader(message []byte) []byte {
	header := append([]byte(nil), message[:enclaveDnsHeaderByteCount]...)
	clear(header[4:])
	end := enclaveDnsHeaderByteCount
	for binary.BigEndian.Uint16(message[4:6]) != 0 && end < len(message) {
		label := int(message[end])
		if label == 0 {
			if end+5 <= len(message) {
				header[5] = 1
				header = append(header, message[enclaveDnsHeaderByteCount:end+5]...)
			}
			break
		}
		if 63 < label {
			break
		}
		end += 1 + label
	}
	return header
}
