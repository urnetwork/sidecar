package sidecartest

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// A server that echoes, and the address each connection came from.
func newCaseLinkServer(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return listener
}

func requireCaseLinkEcho(t *testing.T, conn net.Conn, text string) {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, text); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, len(text))
	if _, err := io.ReadFull(conn, answer); err != nil || string(answer) != text {
		t.Fatalf("the server answered %q, %v", answer, err)
	}
}

// Moving ends the connections of the link it left and none after, and sleep refuses every dial until the device wakes.
func TestCaseLinkEndsWhatStoodOnTheLinkItLeft(t *testing.T) {
	address := newCaseLinkServer(t).Addr().String()
	link, err := NewCaseLink(nil, "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	dial := func() net.Conn {
		conn, err := link.DialContext(t.Context(), "tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	onWifi, closedBefore := dial(), dial()
	requireCaseLinkEcho(t, onWifi, "on wifi")
	closedBefore.Close()

	if ended, err := link.Move("cellular"); err != nil || ended != 1 || link.Link() != "cellular" {
		t.Fatalf("the move ended %d connections, %v", ended, err)
	}
	if _, err := onWifi.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a connection of the link it left answered %v", err)
	}
	onCellular := dial()
	requireCaseLinkEcho(t, onCellular, "on cellular")

	packets, err := link.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if ended, err := link.Down(); err != nil || ended != 2 || link.Link() != "" {
		t.Fatalf("going down ended %d connections, %v", ended, err)
	}
	if _, err := packets.WriteTo([]byte("x"), packets.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a socket of a device that is down answered %v", err)
	}
	if _, err := link.DialContext(t.Context(), "tcp", address); !errors.Is(err, ErrCaseLinkDown) {
		t.Errorf("a dial with no network answered %v", err)
	}
	if _, err := link.ListenPacket(t.Context(), "udp", "127.0.0.1:0"); !errors.Is(err, ErrCaseLinkDown) {
		t.Errorf("a socket with no network answered %v", err)
	}
	if ended, err := link.Move("wifi"); err != nil || ended != 0 {
		t.Fatalf("coming back ended %d connections, %v", ended, err)
	}
	requireCaseLinkEcho(t, dial(), "back")
	if counts := link.Counts(); counts != (CaseLinkCounts{Opened: 5, Refused: 2, Ended: 3}) {
		t.Errorf("the link counted %+v", counts)
	}
}

// A dial that a move overtakes is on no link the device stands on, and is refused.
func TestCaseLinkRefusesADialThatAMoveOvertook(t *testing.T) {
	address := newCaseLinkServer(t).Addr().String()
	settings := DefaultCaseLinkSettings(false)
	var link *CaseLink
	var dialed net.Conn
	settings.Dial = func(ctx context.Context, network string, address string, localAddress string) (net.Conn, error) {
		conn, err := caseLinkDial(ctx, network, address, localAddress)
		dialed = conn
		if _, moveErr := link.Move("cellular"); moveErr != nil {
			t.Error(moveErr)
		}
		return conn, err
	}
	link, err := NewCaseLink(nil, "phone", settings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := link.DialContext(t.Context(), "tcp", address); !errors.Is(err, ErrCaseLinkDown) {
		t.Fatalf("the overtaken dial answered %v", err)
	}
	if _, err := dialed.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("the overtaken connection stayed open: %v", err)
	}
}

func TestCaseLinkRefusesWhatItWasNotScriptedFor(t *testing.T) {
	log := NewCaseLog()
	link, err := NewCaseLink(log, "phone", nil)
	if err != nil {
		t.Fatal(err)
	}
	unknown := DefaultCaseLinkSettings(false)
	unknown.Start = "satellite"
	_, startErr := NewCaseLink(log, "phone", unknown)
	_, unknownErr := link.Move("satellite")
	_, sameErr := link.Move("wifi")
	_, emptyErr := link.Move("")
	_, downErr := link.Down()
	_, twiceErr := link.Down()
	for _, check := range []struct {
		name string
		err  error
		want string
	}{
		{"start", startErr, "name no such link"},
		{"unknown", unknownErr, "name no such link"},
		{"the same", sameErr, "already stands there"},
		{"no name", emptyErr, "name no such link"},
		{"down twice", twiceErr, "already stands there"},
	} {
		if !errors.Is(check.err, ErrCaseUnscripted) || !strings.Contains(check.err.Error(), check.want) {
			t.Errorf("%s: %v, want %q", check.name, check.err, check.want)
		}
	}
	if downErr != nil {
		t.Errorf("going down: %v", downErr)
	}
	if calls := log.Calls(); len(calls) != 5 || calls[0].Err == "" || calls[3].Err != "" {
		t.Errorf("the log keeps %v", calls)
	}
}
