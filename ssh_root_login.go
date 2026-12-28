//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// A person's login as root in their own enclave through ur daemon (DESIGN-COMPUTE §12.8; owner decisions 1664 and 1665).
// Root reaches all that the enclave holds for its person, and any program of the same user may send a confirmed call. So
// the daemon itself asks before each such login, and what the caller says of the person's yes counts for nothing:
//
//	the unlock    this computer's, in a prompt that names the enclave, the network and the command, or the terminal
//	a key         where this computer has nothing to ask with (personUnlockNone): a presence key of the person's that
//	              it holds signs this one login, touched for it. A prompt that was turned down, that nobody answered or
//	              that broke leads to no second one
//	neither       no login, with a reason that ur has words for
//	one login     a yes opens one terminal or runs one command, and is kept nowhere
//	its end       with the request, the connection, a lock and a sign-out. What was asked about is checked again after it
//
// It adds nothing to who may log in: the enclave's own checks (§12.5) and those of the control session stay, and an
// agent's call never comes this far. The login agent asks nobody here, and neither does the map of a port, whose one
// command has the approval of the address that it opens.

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The local domain of a presence key's signature for one login as root. The signature is checked here and goes nowhere.
const sshRootLoginPurpose = "ssh-root-login"

// Asks the person of core for one login as root: "" once they said yes, else a HarnessLinkRefusal's reason.
type sshRootAsk func(ctx context.Context, core *Sidecar, login *SshReview) string

// What a control of links' connection asks before each login as root.
func (self *harnessDaemonRemote) rootLogin(links *harnessDeviceLinks) func(ctx context.Context, login *SshReview) error {
	return func(ctx context.Context, login *SshReview) error {
		if self.askRoot == nil {
			return &HarnessLinkRefusal{Reason: HarnessLinkUnlockUnsupported}
		}
		open, end := links.whileOpen(ctx)
		defer end()
		stop := context.AfterFunc(links.life, end)
		defer stop()
		reason := self.askRoot(open, links.core, login)
		if reason == "" && open.Err() != nil {
			// locked or left as the answer came
			reason = HarnessLinkUnlockPrefix + string(PersonUnlockEnded)
		}
		if reason != "" {
			return &HarnessLinkRefusal{Reason: reason}
		}
		return nil
	}
}

// See the file header.
func (self *Daemon) askRootLogin(ctx context.Context, core *Sidecar, login *SshReview) string {
	err := self.askPerson(ctx, &PersonUnlockPrompt{Purpose: PersonUnlockEnclaveRoot, Network: core.promptNetwork(), Device: login.Host, Command: login.Command})
	if err == nil {
		return ""
	}
	refusal := &PersonUnlockRefusal{Reason: PersonUnlockFailed}
	errors.As(err, &refusal)
	if personUnlockNone[refusal.Reason] {
		if check := self.rootLoginKey(ctx, core); check != nil {
			if err = core.checkRootLoginKey(login, check); err == nil {
				return ""
			}
			refusal = &PersonUnlockRefusal{Reason: PersonUnlockFailed}
			errors.As(approvalsUnlockKeyRefused(err), &refusal)
		}
	}
	return HarnessLinkUnlockPrefix + string(refusal.Reason)
}

// The prompt of a presence key of core's member that this computer holds, nil for none.
func (self *Daemon) rootLoginKey(ctx context.Context, core *Sidecar) SidecarPresenceCheck {
	provider := self.PresenceProvider()
	if provider == nil {
		return nil
	}
	if _, err := core.heldPresenceKey(provider); err != nil {
		return nil
	}
	return self.PresencePromptWithin(ctx, core)
}

// Has a live presence key of this device's member sign login, asked for by check. The signature is over random bytes made
// here for this login alone, so none serves another.
func (self *Sidecar) checkRootLoginKey(login *SshReview, check SidecarPresenceCheck) error {
	authority, identity, own, err := (&ApprovalApprover{sidecar: self}).standing()
	if err != nil {
		return err
	}
	reviewed, err := json.Marshal(login)
	if err != nil {
		return err
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	body := append([]byte{1}, nonce[:]...)
	body = append(body, identity.NetworkId.Bytes()...)
	body = append(body, own.MemberId.Bytes()...)
	body = append(body, identity.SidecarId.Bytes()...)
	_, err = self.presenceCountersignature(sshRootLoginPurpose, bridge.SignedType_SIGNED_HUMAN_INPUT, append(body, reviewed...), check,
		approverPresenceKey(authority, identity, own), nil)
	return err
}
