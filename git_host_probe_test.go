//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
)

// The host's key is read before the person's own is ever opened, and nothing of theirs goes there.
func TestProbeGitHostKey(t *testing.T) {
	server, settings := newTestGitHostServer(t), DefaultGitHostSettings()
	address := &GitHostAddress{User: "ada", Host: "git.own.example", Port: 2222, Path: "srv/secret-name"}
	pin, err := probeGitHostKey(t.Context(), server.dial, address, settings)
	if err != nil {
		t.Fatal(err)
	}
	if pin != testGitHostPin(server.hostKey.PublicKey()) {
		t.Errorf("%+v", pin)
	}
	notes := server.noted()
	if !slices.Contains(notes, "dial git.own.example:2222") || slices.ContainsFunc(notes, func(note string) bool { return strings.HasPrefix(note, "offer ") }) {
		t.Errorf("%q", notes)
	}
	for name, vector := range map[string]struct{ dialErr, want error }{
		"a port nothing carries": {dialErr: ErrGitHostPort, want: ErrGitHostPort}, "no way out": {dialErr: errors.New("window closed"), want: ErrGitHostUnreachable},
	} {
		dial := func(ctx context.Context, host string, port int) (net.Conn, error) { return nil, vector.dialErr }
		if _, err := probeGitHostKey(t.Context(), dial, address, settings); !errors.Is(err, vector.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := probeGitHostKey(ended, server.dial, address, settings); !errors.Is(err, context.Canceled) {
		t.Errorf("a canceled read: %v", err)
	}
	// something that isn't SSH answers
	left, right := net.Pipe()
	go func() {
		right.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		right.Close()
	}()
	if _, err := probeGitHostKey(t.Context(), func(context.Context, string, int) (net.Conn, error) { return left, nil }, address, settings); !errors.Is(err, ErrGitHostUnreachable) {
		t.Errorf("a host that speaks no SSH: %v", err)
	}
}
