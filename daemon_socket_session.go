//go:build !js && !sidecar_http && !ios_extension

// The line that begins a socket session of a daemon's (daemon_socket.go's serveSession), as both ends read it: ur, and a
// desktop app that opens a file link through its daemon.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// A socket session's status line beyond §9.9's error codes (SocketErrorCode, and reset).
const (
	DaemonSocketSessionOk = "ok"
	// The address names a network this daemon does not host.
	DaemonSocketSessionNoNetwork = "no_network"
	// The dial failed for a reason §9.9 has no code for, a malformed address among them.
	DaemonSocketSessionFailed = "failed"
	// §9.9's ErrSocketReset, which a dial answers when its stream reset before it was handed back.
	DaemonSocketSessionReset = "reset"
	// ErrSocketOffline: the daemon has no connection to the platform.
	DaemonSocketSessionOffline = "offline"
)

// The address names a network this daemon does not host.
var ErrDaemonSocketNoNetwork = errors.New("the daemon hosts no network by that name")

// The line a socket session's daemon writes once its dial ends, before any byte of the stream.
type DaemonSocketSessionAnswer struct {
	// DaemonSocketSessionOk, or a SocketErrorCode, reset, offline, no_network or failed.
	Status string `json:"status"`
	// How long to wait, for the codes §9.9 gives one.
	RetryAfterMs uint32 `json:"retry_after_ms,omitempty"`
}

// The error a socket session's status line stands for, as a client reads it: §9.9's value, or a failure that names the
// code. Nil for ok.
func DaemonSocketSessionError(answer *DaemonSocketSessionAnswer) error {
	if answer == nil {
		return errors.New("no socket status")
	}
	codeErr := &SocketCodeError{RetryAfter: time.Duration(answer.RetryAfterMs) * time.Millisecond}
	switch answer.Status {
	case DaemonSocketSessionOk:
		return nil
	case string(SocketErrorCodeNoListener):
		codeErr.Err = ErrSocketNoListener
	case string(SocketErrorCodeBusy):
		codeErr.Err = ErrSocketBusy
	case string(SocketErrorCodeDenied):
		codeErr.Err = ErrSocketDenied
	case string(SocketErrorCodeQuota):
		codeErr.Err = ErrSocketQuota
	case string(SocketErrorCodeUnavailable):
		codeErr.Err = ErrSocketUnavailable
	case DaemonSocketSessionReset:
		codeErr.Err = ErrSocketReset
	case DaemonSocketSessionOffline:
		codeErr.Err = ErrSocketOffline
	case DaemonSocketSessionNoNetwork:
		return ErrDaemonSocketNoNetwork
	default:
		return errors.New("the dial failed")
	}
	return codeErr
}

// The status line a socket session's daemon writes before its bytes, read by its client: the dial's answer as §9.9's
// error, nil for ok. Bounded by maxByteCount, past which the session is no socket session.
func ReadDaemonSocketSessionAnswer(stream io.Reader, maxByteCount int) error {
	line := make([]byte, 0, maxByteCount)
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(stream, one); err != nil {
			return fmt.Errorf("no socket status: %w", net.ErrClosed)
		}
		if one[0] == '\n' {
			break
		}
		if maxByteCount <= len(line) {
			return errors.New("no socket status: the line runs past its bound")
		}
		line = append(line, one[0])
	}
	answer := &DaemonSocketSessionAnswer{}
	if err := json.Unmarshal(line, answer); err != nil {
		return errors.New("no socket status: the line does not read")
	}
	return DaemonSocketSessionError(answer)
}
