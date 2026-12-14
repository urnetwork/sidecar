//go:build linux && ur_enclave && !ios_extension && !sidecar_http

// The enclave's host-key transport stays in the guest's root namespace and is never a container mount.
package sidecar

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// EnclaveHostKeySocket describes the signing channel the daemon passes to its SSH server.
type EnclaveHostKeySocket struct {
	Path      string
	PublicKey ed25519.PublicKey
	Close     func()
}

// ListenEnclaveHostKey starts a private per-incarnation signing socket in the host's /run.
func ListenEnclaveHostKey(ctx context.Context, signer *EnclaveHostKeySigner, settings *EnclaveDaemonSettings) (*EnclaveHostKeySocket, error) {
	if settings == nil {
		settings = DefaultEnclaveDaemonSettings()
	}
	if os.Geteuid() != 0 || signer == nil || ctx.Err() != nil ||
		settings.HostKeySocketTimeout <= 0 || settings.HostKeySignMaxByteCount <= 0 {
		return nil, ErrEnclaveDaemonUnavailable
	}
	directory, err := os.MkdirTemp("/run", "ur-enclave-ssh-")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "sign.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		os.Remove(directory)
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		os.Remove(directory)
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	timeout, maxByteCount := settings.HostKeySocketTimeout, settings.HostKeySignMaxByteCount
	go func() {
		defer close(done)
		defer os.Remove(directory)
		defer listener.Close()
		stop := context.AfterFunc(ctx, func() { listener.Close() })
		defer stop()
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			handleEnclaveHostKey(ctx, conn, signer, timeout, maxByteCount)
		}
	}()
	return &EnclaveHostKeySocket{
		Path: path, PublicKey: signer.PublicKey(),
		Close: func() {
			cancel()
			<-done
		},
	}, nil
}

// handleEnclaveHostKey checks the caller's uid as seen in the daemon's namespace before reading a request.
func handleEnclaveHostKey(ctx context.Context, conn *net.UnixConn, signer *EnclaveHostKeySigner, timeout time.Duration, maxByteCount int) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var peer *unix.Ucred
	var credentialErr error
	err = raw.Control(func(fd uintptr) {
		peer, credentialErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	if err != nil || credentialErr != nil || peer == nil || peer.Uid != 0 {
		return
	}
	if err := conn.SetDeadline((RealClock{}).Now().Add(timeout)); err != nil {
		return
	}
	_ = serveEnclaveHostKey(conn, signer, maxByteCount)
}

// NewEnclaveHostKeyClient holds only the SSH public key and the path of the daemon's signing socket.
func NewEnclaveHostKeyClient(path string, public ed25519.PublicKey, settings *EnclaveDaemonSettings) (crypto.Signer, error) {
	if !filepath.IsAbs(path) {
		return nil, ErrEnclaveDaemonUnavailable
	}
	return newEnclaveHostKeyClient(func(ctx context.Context) (net.Conn, error) {
		dialer := net.Dialer{}
		return dialer.DialContext(ctx, "unix", path)
	}, public, settings)
}
