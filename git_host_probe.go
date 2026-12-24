//go:build !ios_extension && !sidecar_http

// The key a git host shows, read for the person before they confirm it (DESIGN-THIRD-PASS.md entry 6, §57; CO-191): the
// host's half of the handshake and nothing else. No key of the person's is opened and no name of theirs or of a
// repository is sent. What it reads is the host's word: the page shows the fingerprint to compare with the one the
// host's owner gives, and only the person's yes pins it (GitHostSetup.ConfirmHost).

package sidecar

import (
	"context"
	"errors"
	"net"

	"golang.org/x/crypto/ssh"
)

// Reads the key of address's host by dial.
func probeGitHostKey(ctx context.Context, dial func(ctx context.Context, host string, port int) (net.Conn, error), address *GitHostAddress, settings *GitHostSettings) (GitHostKeyPin, error) {
	connectCtx, cancel := context.WithTimeout(ctx, settings.ConnectTimeout)
	defer cancel()
	port := address.Port
	if port == 0 {
		port = gitHostDefaultPort
	}
	conn, err := dial(connectCtx, address.Host, port)
	if err != nil {
		return GitHostKeyPin{}, gitHostDialError(ctx, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(connectCtx, func() { conn.Close() })
	defer stop()
	shown := (*GitHostKeyUnknownError)(nil)
	config := &ssh.ClientConfig{
		// the host hears no more of who asks than this name, which every git host takes
		User:              gitHostDefaultUser,
		HostKeyAlgorithms: gitHostKeyAlgorithms(nil),
		HostKeyCallback: func(hostName string, remote net.Addr, key ssh.PublicKey) error {
			shown = &GitHostKeyUnknownError{HostName: address.HostName(), Pin: GitHostKeyPin{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}}
			return shown
		},
	}
	client, _, _, err := ssh.NewClientConn(&gitHostConn{Conn: conn, idleTimeout: settings.IdleTimeout}, address.HostName(), config)
	if err == nil {
		client.Close()
	}
	if ctx.Err() != nil {
		return GitHostKeyPin{}, ctx.Err()
	}
	if shown == nil || !gitHostPinValid(shown.Pin) {
		return GitHostKeyPin{}, ErrGitHostUnreachable
	}
	return shown.Pin, nil
}

// What a failed dial means: a canceled call's own error, a port no way out carries, a team that keeps to its exit, or a
// host that can't be reached.
func gitHostDialError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	for _, known := range []error{ErrGitHostPort, ErrGitHostOwnOff} {
		if errors.Is(err, known) {
			return known
		}
	}
	return ErrGitHostUnreachable
}
