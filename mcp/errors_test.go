//go:build !js && !ios && !android && !sdk_mobile_bind

// What an agent is told of an error that says nothing of its call (errors.go): one it can wait out, or its person can
// end, answers with its own constant text and never as "the tool failed", from every tool, and no text names what the
// call was about (I-7, I-13).

package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The store away, a key or the log not synced yet, a lock and a sign-out each answer alike from the tools that word
// their own refusals and from the shared table. An error of no class stays "the tool failed".
func TestToolErrorsTellWhatPassesOrWhatThePersonDoes(t *testing.T) {
	const detail = "src/secret-plan.go of repo 0123456789abcdef"
	tools := map[string]func(err error) error{
		"any tool": func(err error) error { return err },
		"bridge":   mcpBridgeError, "directory": mcpDirectoryRequestError, "evs": mcpEvsError, "mail": mcpMailReadError,
		"record": mcpRecordError, "search": mcpSearchError, "socket": mcpSocketError, "tls": mcpTlsError,
	}
	for _, c := range []struct {
		name      string
		err       error
		code      int64
		part      string
		retryable bool
	}{
		{name: "evs unavailable", err: &sidecar.EvsError{Status: http.StatusServiceUnavailable}, code: McpCodeUnavailable, part: "store does not answer now", retryable: true},
		{name: "gkm unavailable", err: &sidecar.GkmError{Status: http.StatusServiceUnavailable}, code: McpCodeUnavailable, part: "store does not answer now", retryable: true},
		{name: "no answer in time", err: fmt.Errorf("%w: %w", sidecar.ErrEvsReplyLate, context.Canceled), code: McpCodeUnavailable, part: "store does not answer now", retryable: true},
		{name: "the holder away", err: &sidecar.EvsHolderOfflineError{HolderId: sidecar.NewId()}, code: McpCodeUnavailable, part: sidecar.EvsHolderOfflineCode, retryable: true},
		{name: "a first key", err: sidecar.ErrEvsFirstKeyWaits, code: McpCodeUnavailable, part: "no key of the repo yet", retryable: true},
		{name: "a key not delivered", err: sidecar.ErrGkmKeyMissing, code: McpCodeUnavailable, part: "no key of the repo yet", retryable: true},
		{name: "the log unread", err: fmt.Errorf("%w: %w", sidecar.ErrGkmWait, sidecar.ErrConfigStartUnread), code: McpCodeUnavailable, part: "has not read the network's log", retryable: true},
		{name: "the vault unfinished", err: sidecar.ErrRecordVaultNotReady, code: McpCodeUnavailable, part: "storage that keeps this device's work is not ready yet", retryable: true},
		{name: "a run's first message unsealed", err: sidecar.ErrSessionJournalSpooled, code: McpCodeUnavailable, part: "storage that keeps this device's work is not ready yet", retryable: true},
		{name: "the storage moving", err: &sidecar.StorageSwitchingError{}, code: McpCodeUnavailable, part: "storage that keeps this device's work is not ready yet", retryable: true},
		{name: "a vault no device opens", err: fmt.Errorf("%w: %w", sidecar.ErrRecordVaultKeyNoDevice, sidecar.ErrSessionJournalSpooled), code: McpCodeFailed, part: "the tool failed"},
		{name: "locked", err: sidecar.ErrSidecarStoreLocked, code: McpCodeFailedPrecondition, part: "only the person can open it, in the URnetwork app or with ur unlock in their own terminal"},
		{name: "signed out", err: sidecar.ErrSidecarNoIdentity, code: McpCodeFailedPrecondition, part: "run ur login"},
		{name: "canceled", err: context.Canceled, code: McpCodeFailed, part: "canceled", retryable: true},
		{name: "no class", err: errors.New("something else"), code: McpCodeFailed, part: "the tool failed"},
	} {
		for tool, told := range tools {
			answer := mcpWireError(told(fmt.Errorf("%s: %w", detail, c.err)))
			code, retryable := mcpErrorCode(t, answer)
			if code != c.code || retryable != c.retryable || !strings.Contains(answer.Error(), c.part) {
				t.Errorf("%s from %s answers %d, retryable %t: %q", c.name, tool, code, retryable, answer)
			}
			if strings.Contains(answer.Error(), "secret-plan") || strings.Contains(answer.Error(), "0123456789abcdef") {
				t.Errorf("%s from %s names what the call was about: %q", c.name, tool, answer)
			}
		}
	}
}

// A lock or a sign-out that comes while a call runs leaves no credentials to check the call's error against, so the
// error is not shown, and the answer says why.
func TestToolErrorAfterALockSaysTheKeychainIsLocked(t *testing.T) {
	env := newTestToolEnv(t)
	conn := env.conn("2025-06-18")
	for _, c := range []struct {
		err  error
		code int64
		part string
	}{
		{err: fmt.Errorf("secret matcher: %w", sidecar.ErrSidecarStoreLocked), code: McpCodeFailedPrecondition, part: "only the person can open it, in the URnetwork app or with ur unlock in their own terminal"},
		{err: fmt.Errorf("secret matcher: %w", sidecar.ErrSidecarNoIdentity), code: McpCodeFailedPrecondition, part: "run ur login"},
		{err: errors.New("secret matcher: a record that does not decode"), code: McpCodeFailed, part: "the tool failed"},
	} {
		env.tools.stateLock.Lock()
		env.tools.matcherErr = c.err
		env.tools.stateLock.Unlock()
		response := env.callTool(conn, "2025-06-18", "test_fail", map[string]any{"text": "a private name"})
		wantMcpError(t, response, c.code, c.part)
		if strings.Contains(response.Error.Message, "private name") {
			t.Errorf("%v: the answer echoes the call: %q", c.err, response.Error.Message)
		}
	}
}
