// What the helper says to systemd-resolved, read by the D-Bus library that ur itself uses.

package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

// A bus that answers each call, one named in errors with that error, and writes down what it was asked.
func testBus(t *testing.T, errors map[string]string) (string, chan string) {
	t.Helper()
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "bus"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	asked := make(chan string, 16)
	go func() {
		defer close(asked)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		hello, _ := reader.ReadString('\n')
		asked <- hello
		io.WriteString(conn, "OK 0123456789abcdef\r\n")
		if begin, _ := reader.ReadString('\n'); begin != "BEGIN\r\n" {
			asked <- begin
			return
		}
		for {
			message, err := dbus.DecodeMessage(reader)
			if err != nil {
				return
			}
			method := message.Headers[dbus.FieldMember].Value().(string)
			asked <- fmt.Sprint(method, message.Body)
			// a signal first, which is nobody's answer
			signal := &dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldInterface: dbus.MakeVariant("org.freedesktop.DBus"), dbus.FieldMember: dbus.MakeVariant("NameAcquired"),
				dbus.FieldPath: dbus.MakeVariant(dbus.ObjectPath("/org/freedesktop/DBus")), dbus.FieldSignature: dbus.MakeVariant(dbus.SignatureOf("")),
			}, Body: []any{":1.7"}}
			signal.EncodeTo(conn, binary.LittleEndian)
			reply := &dbus.Message{Type: dbus.TypeMethodReply, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldReplySerial: dbus.MakeVariant(message.Serial()), dbus.FieldSender: dbus.MakeVariant("org.freedesktop.resolve1"),
			}}
			if name := errors[method]; name != "" {
				reply.Type = dbus.TypeError
				reply.Headers[dbus.FieldErrorName] = dbus.MakeVariant(name)
			}
			reply.EncodeTo(conn, binary.BigEndian)
		}
	}()
	return listener.Addr().String(), asked
}

func TestResolvedHearsWhichNamesGoWhere(t *testing.T) {
	path, asked := testBus(t, map[string]string{"SetLinkDefaultRoute": "org.freedesktop.DBus.Error.UnknownMethod"})
	if err := setResolved(path, 90, []string{"plum.ur.network", "72.100.in-addr.arpa"}, netip.MustParseAddr("100.72.0.53"), true); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for said := range asked {
		got = append(got, said)
	}
	want := []string{
		fmt.Sprintf("AUTH EXTERNAL %x\r\n", fmt.Sprint(os.Geteuid())), "Hello[]", "SetLinkDNS[90 [[2 [100 72 0 53]]]]",
		"SetLinkDomains[90 [[plum.ur.network true] [72.100.in-addr.arpa true]]]", "SetLinkDefaultRoute[90 false]", "SetLinkMulticastDNS[90 yes]",
	}
	if got[0] = strings.TrimPrefix(got[0], "\x00"); !slices.Equal(got, want) {
		t.Fatalf("asked %q", got)
	}
}

func TestResolvedRefuses(t *testing.T) {
	path, _ := testBus(t, map[string]string{"SetLinkDNS": "org.freedesktop.DBus.Error.AccessDenied"})
	err := setResolved(path, 90, []string{"plum.ur.network"}, netip.MustParseAddr("100.72.0.53"), false)
	if err == nil || err.Error() != "SetLinkDNS: org.freedesktop.DBus.Error.AccessDenied" {
		t.Fatalf("%v", err)
	}
	if err := setResolved(filepath.Join(t.TempDir(), "none"), 90, nil, netip.Addr{}, false); err == nil {
		t.Fatal("a computer with no bus answered")
	}
}

// Resolve ordinary names on the tunnel only while it takes default traffic.
func TestFullTunnelResolved(t *testing.T) {
	path, asked := testBus(t, nil)
	if err := setResolved(path, 90, []string{"plum.ur.network", "."}, netip.MustParseAddr("100.72.0.53"), false); err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for said := range asked {
		got = append(got, said)
	}
	if !slices.Contains(got, "SetLinkDefaultRoute[90 true]") || !slices.Contains(got, "SetLinkDomains[90 [[plum.ur.network true] [. true]]]") {
		t.Fatalf("asked %q", got)
	}
}
