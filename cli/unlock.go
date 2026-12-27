// The computer's own unlock for ur daemon (§15.8, D-CORE-13; owner decision 1102): each platform's file gives
// urPlatformPersonUnlock, the root's PersonUnlock over what the system has. The daemon asks for one before a saved
// login's password, one-time code or notes go to the person's own app, and its prompt names the login:
//
//	darwin   LocalAuthentication's deviceOwnerAuthentication through a fresh LAContext: Touch ID, a paired watch or the
//	         account's password (unlock_darwin.go). ur runs outside the App Sandbox beside either app, so the app's
//	         own sandbox changes nothing
//	windows  the system's credential dialog, which offers Windows Hello, a PIN or the password, and then Windows itself
//	         as the judge of what it answered: the sign-in must be this account's (unlock_windows.go)
//	linux    polkit through a small helper of the packages that runs as root, since polkit shows a text of the asker's
//	         only for root (unlock_linux.go)
//
// Each answers for one asking and keeps nothing. Where a system cannot ask, or would say yes by itself, it is a
// refusal with a reason: no file here has a weaker way.

package cli

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// A refusal for reason, nil err for none of the system's own.
func urUnlockRefusal(reason sidecar.PersonUnlockReason, err error) error {
	return &sidecar.PersonUnlockRefusal{Reason: reason, Err: err}
}

// What urCredentialCalls answer beside a result.
var (
	errUrCredentialCancelled = errors.New("the person closed the credential dialog")
	// The system signs nobody in with that credential.
	errUrCredentialWrong = errors.New("no sign-in with that credential")
	// The credential is the account's, and a rule of the system signs nobody in with it here, as with an empty password.
	errUrCredentialRestricted = errors.New("no sign-in here with that credential, though it is right")
)

// How often the credential dialog opens for one asking: a mistyped password gets two more tries, and Windows counts
// each as it counts any.
const urCredentialAskCount = 3

// What the credential dialog answered, in the system's memory.
type urCredential struct {
	authenticationPackage uint32
	buffer                []byte
	// gives buffer back to the system
	free func()
}

// Windows' calls (unlock_windows.go), and a test's.
type urCredentialCalls interface {
	// Whether the person's desktop is on a screen, and whether it is locked now, so that no dialog can open on it.
	onScreen() (on bool, locked bool)
	// This process's own account.
	ownAccount() (string, error)
	// Opens the system's credential dialog for this account and waits for the person. again says that the last answer
	// was wrong.
	ask(caption string, message string, again bool) (*urCredential, error)
	// Whether the credential is a password, and an empty one.
	isEmptyPassword(credential *urCredential) bool
	// The account Windows signs in with the credential, the sign-in ended at once.
	account(credential *urCredential) (string, error)
}

// An unlock through a credential dialog. The system's dialog cannot be taken back, so an asking that ended leaves it
// for the person to close (sidecar.PersonUnlock).
type urCredentialUnlock struct {
	calls urCredentialCalls
}

var _ sidecar.PersonUnlock = (*urCredentialUnlock)(nil)

// See sidecar.PersonUnlock.
func (self *urCredentialUnlock) Unlock(ctx context.Context, prompt *sidecar.PersonUnlockPrompt) error {
	on, locked := self.calls.onScreen()
	switch {
	case !on:
		return urUnlockRefusal(sidecar.PersonUnlockNoDisplay, nil)
	case locked:
		// any program can lock the screen, so this is no computer that can't ask
		return urUnlockRefusal(sidecar.PersonUnlockEnded, nil)
	}
	ownAccount, err := self.calls.ownAccount()
	if err != nil || ownAccount == "" {
		return urUnlockRefusal(sidecar.PersonUnlockFailed, err)
	}
	for i := range urCredentialAskCount {
		if err := ctx.Err(); err != nil {
			return err
		}
		credential, err := self.calls.ask("URnetwork", prompt.Sentences(), 0 < i)
		if errors.Is(err, errUrCredentialCancelled) {
			return urUnlockRefusal(sidecar.PersonUnlockDeclined, nil)
		}
		if err != nil {
			return urUnlockRefusal(sidecar.PersonUnlockFailed, err)
		}
		account, err := func() (string, error) {
			defer credential.free()
			defer clear(credential.buffer)
			empty := self.calls.isEmptyPassword(credential)
			account, err := self.calls.account(credential)
			if empty && (err == nil && account == ownAccount || errors.Is(err, errUrCredentialRestricted)) {
				// the account has none: Windows would sign them in, and so would any program that presses Enter. An empty
				// answer for an account that has one is as wrong as a mistyped one
				return "", urUnlockRefusal(sidecar.PersonUnlockNotSetUp, nil)
			}
			return account, err
		}()
		switch {
		case err == nil && account == ownAccount:
			return nil
		case err == nil, errors.Is(err, errUrCredentialWrong):
			// another account's credential is as wrong as a mistyped one
			continue
		}
		var refusal *sidecar.PersonUnlockRefusal
		if errors.As(err, &refusal) {
			return refusal
		}
		return urUnlockRefusal(sidecar.PersonUnlockFailed, err)
	}
	return urUnlockRefusal(sidecar.PersonUnlockDeclined, nil)
}
