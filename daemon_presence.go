//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The daemon's presence prompt and key removal (MCP-M3-09; D-MCP-19, I-8, FS-124, FS-28), over the host's platform
// authenticator, which cli/ sets (PresenceProvider: the ur bundle's Secure Enclave key through purego and
// LocalAuthentication on macOS, Windows Hello through webauthn.dll, a FIDO key over CTAP2 on Linux). Registration and
// the key list, which the protected page shares, are presence_provider.go's:
//
//	prompt    PresencePrompt(running): the one function value an act's presence check, a device revocation and a
//	          presence decision take on this host (SidecarPresenceCheck), each over an act's countersigned bytes, a
//	          decision's being its act of one, since a presence key never signs alone (D-MCP-43). It asserts over the
//	          bytes given with a key this sidecar registered for its member, live at its state, that the
//	          authenticator holds, asking the person afresh at each call: a Secure Enclave key through a fresh
//	          LAContext with no reuse duration (§16.6's countersign row), a FIDO key with a touch and UV. Each prompt
//	          ends by Ingest.PresencePromptTimeout. What it answers is verified by its caller before anything is
//	          signed or filed: the act's Countersign, and the approver's check of the countersignature beside its
//	          decision.
//	remove    RevokePresenceKey: KeyRevoke of one of the member's keys, on a confirmation alone, a presence key only
//	          from a device that registered a live one of its own, the act countersigned (presence_provider.go's
//	          RemovePresenceKey); an sshsig key from any consented, approval-capable device of the member
//	          (daemon_ssh_key.go)
//
// A failed or refused check signs nothing. Real authenticators are external, so everything above the provider runs on
// a fake with fixture keys in tests. Nothing here holds a private key: the authenticator keeps it, so nothing calls
// testHookSecret. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Sets the host's platform authenticator, nil for none, which every prompt then refuses: what cli/ sets at start.
func (self *Daemon) SetPresenceProvider(provider PresenceProvider) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.presenceProvider = provider
}

// The host's platform authenticator, nil for none.
func (self *Daemon) PresenceProvider() PresenceProvider {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.presenceProvider
}

// The daemon's presence prompt for running (the file header's prompt row), nil where no authenticator is set or no
// Sidecar is given.
func (self *Daemon) PresencePrompt(running *Sidecar) SidecarPresenceCheck {
	provider := self.PresenceProvider()
	if provider == nil || running == nil {
		return nil
	}
	return NewPresencePrompt(running, provider)
}

// PresencePrompt for the control request ctx belongs to: the time the person takes is outside the request's bound, and
// a prompt still up ends with the request, so that nothing is signed after its caller was told it timed out.
func (self *Daemon) PresencePromptWithin(ctx context.Context, running *Sidecar) SidecarPresenceCheck {
	provider := self.PresenceProvider()
	if provider == nil || running == nil {
		return nil
	}
	return newPresencePromptWithin(ctx, running, provider)
}

// The presence prompt of running over provider: the first of the keys running registered for its member, live at its
// state, that provider holds, asserted over each message within Ingest.PresencePromptTimeout.
func NewPresencePrompt(running *Sidecar, provider PresenceProvider) SidecarPresenceCheck {
	return newPresencePromptWithin(context.Background(), running, provider)
}

// NewPresencePrompt's prompt, each asking ending with ctx too, and the person's wait outside the bound of the control
// request ctx carries, if any (daemonPersonWait, QD-518).
func newPresencePromptWithin(ctx context.Context, running *Sidecar, provider PresenceProvider) SidecarPresenceCheck {
	return func(message []byte) (*bridge.WebAuthnEvidence, error) {
		if _, err := running.heldPresenceKey(provider); err != nil {
			return nil, err
		}
		promptCtx, cancel := context.WithTimeout(ctx, running.settings.Ingest.PresencePromptTimeout)
		defer cancel()
		defer daemonPersonWait(ctx)()
		return running.assertHeldPresence(promptCtx, provider, message, "")
	}
}

// §16.6's remove row: on the person's confirmation alone, KeyRevoke of one of the member's live keys, the member's SSH
// key or a presence key, the latter as RemovePresenceKey. provider, nil for none, takes the key off this host's
// authenticator once the revocation is signed.
func (self *Sidecar) RevokePresenceKey(ctx context.Context, keyId []byte, provider PresenceProvider, origin SidecarActOrigin, check SidecarPresenceCheck) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	sshKeys, err := self.SshKeys()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(sshKeys, func(key *SidecarSshKey) bool { return bytes.Equal(key.KeyId, keyId) }) {
		return self.revokeMemberKey(ctx, keyId, provider, origin, check)
	}
	return self.RemovePresenceKey(ctx, keyId, provider, origin, check)
}

// Starts a wait on the person within the call: its bound stands still, and the context ends with the caller's session,
// so nothing asks a person who left. Both until the returned function is called, once.
func (self *DaemonCall) PersonWait(ctx context.Context) (context.Context, func()) {
	waitCtx, cancel := context.WithCancel(ctx)
	resume := daemonPersonWait(ctx)
	go func() {
		select {
		case <-self.SessionDone:
			cancel()
		case <-waitCtx.Done():
		}
	}()
	return waitCtx, func() {
		cancel()
		resume()
	}
}
