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

// SKL-19. A failure that nobody can explain says where the call stood and whether to send it again: a read may be, once,
// and a write only after a look at what stands. Its words are constant.
func TestToolFailureSaysWhetherToTryAgain(t *testing.T) {
	const again = "Nothing was changed: send the same call once more"
	const look = "A part of it may be done: read what stands before you send it again"
	cause := errors.New("a private name")
	for _, c := range []struct {
		err       error
		tier      McpTier
		starts    string
		advice    string
		retryable bool
	}{
		{err: cause, tier: McpTierRead, starts: "the tool failed. ", advice: again, retryable: true},
		{err: cause, tier: McpTierWrite, starts: "the tool failed. ", advice: look},
		{err: cause, tier: McpTierOutward, starts: "the tool failed. ", advice: look},
		{err: errMcpAnswerFailed, tier: McpTierRead, starts: "the tool failed at writing its answer. ", advice: again, retryable: true},
		{err: errMcpAnswerFailed, tier: McpTierWrite, starts: "the tool failed at writing its answer. ", advice: look},
		{err: errMcpReasonSecret, tier: McpTierRead, starts: "the tool failed, and its reason holds a credential", advice: again, retryable: true},
	} {
		answer := mcpTierError(c.err, c.tier, nil)
		if code, retryable := mcpErrorCode(t, answer); code != McpCodeFailed || retryable != c.retryable {
			t.Errorf("%v of tier %d answers %d, retryable %t", c.err, c.tier, code, retryable)
		}
		if text := answer.Error(); !strings.Contains(text, c.starts) || !strings.Contains(text, c.advice) || strings.Contains(text, "private name") {
			t.Errorf("%v of tier %d reads %q", c.err, c.tier, text)
		}
	}
	// what is explained already keeps its own words
	if answer := mcpTierError(errMcpLocked, McpTierWrite, nil); strings.Contains(answer.Error(), look) {
		t.Errorf("a lock reads %q", answer)
	}
	env := newTestToolEnv(t)
	wantMcpError(t, env.callTool(env.conn("2025-06-18"), "2025-06-18", "test_fail", map[string]any{"text": "a private name"}), McpCodeFailed, again)
}

// SKL-19. A refused argument is named with what it takes, never with its value.
func TestToolRefusalNamesTheArgument(t *testing.T) {
	const given = "0123-not-an-id"
	for want, err := range map[string]error{
		"since: a time is like 2026-12-29T09:12:00-06:00, and a day like 2026-12-29": func() error {
			_, err := mcpRecordTime(nil, given, false)
			return mcpRefusalNaming(err, errMcpRecordArgument, "since", sidecar.ToolTakesTime)
		}(),
		"member takes an id as a tool wrote it": func() error {
			_, err := mcpIdFilter(given)
			return mcpRefusalNaming(err, errMcpTeamFilter, "member", sidecar.ToolTakesId)
		}(),
		"cursor takes an earlier page's next_cursor": func() error {
			_, _, _, err := mcpDirectoryPage(given, 3, DefaultMcpDirectorySettings())
			return err
		}(),
		"untrusted takes include, or is left out": func() error { _, err := mcpDirectoryInclude(given); return err }(),
		"repos: no repository has the name or id \"" + given + `"`: func() error {
			_, err := mcpSearchAccess(&McpCall{}, []string{given})
			return err
		}(),
	} {
		answer := mcpWireError(err)
		if code, _ := mcpErrorCode(t, answer); code != McpCodeInvalidArguments || !strings.HasSuffix(answer.Error(), want) {
			t.Errorf("answered %d %q, not %q", code, answer, want)
		}
	}
	// another error is not reworded
	if err := mcpRefusalNaming(errMcpLocked, errMcpRecordArgument, "since", sidecar.ToolTakesTime); err != errMcpLocked {
		t.Errorf("a lock was reworded: %v", err)
	}
}
