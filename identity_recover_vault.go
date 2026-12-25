//go:build !ios_extension && !sidecar_http

// A person's vault by their recovery code, on a device of theirs that was let in and holds no key of it (owner decision
// 1180). Such a device gets the key from any other that holds it, and where none is left, or none runs, only the copy
// that gkm keeps for the code opens the vault. RecoverWithCode is for a device that nothing let in: it refuses this one.
//
// It waits no 72 h. That window lets a person's other devices stop a stranger who has only the words (§7.9), and this
// device was let in by one of them already, or by the code: it would get the same key from any holder at once.
//
//	who    the member this device's own token names, whose device the log lets in and lets read the vault: a device that
//	       only an admin let in reads no vault until one of the member's own approves it (§8.5)
//	code   the member's binding in effect at the newest state, read from api first, so a code that was replaced or
//	       voided opens nothing
//	key    the vault's alone, held to its signed generation before it is kept (GkmGroupClient.OpenVaultByRecovery)
//
// It files no statement, changes no device and no binding, and rotates nothing. The code and what it derives are in
// memory for this one act.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
)

var (
	// The device isn't one its member's vault is open to: not let in, removed, suspended, or another member's.
	ErrSidecarVaultCodeDevice = errors.New("your recovery code opens your private storage only on a device that is let in as your own")
	// Only an admin let the device in. One of the member's own approves it, and where none is left the person signs out
	// here, signs in again and enters the code, which lets the device in as theirs (RecoverWithCode).
	ErrSidecarVaultCodeNotApproved = errors.New("one of your own devices has to approve this one before your recovery code opens your private storage on it")
	// The code is the member's, and gkm keeps no copy of the vault's newest key for it.
	ErrSidecarVaultCodeNoKey = errors.New("no copy of the key to your private storage is kept for this recovery code")
)

// VaultCodeRefusal's answers.
const (
	// not 12 words of the list
	VaultCodeWords = "code_words"
	// the words don't belong together: one is mistyped
	VaultCodeChecksum = "code_checksum"
	// not the person's code in effect: another's, one that was replaced, or none is set
	VaultCodeNotCurrent = "code_not_current"
	// ErrSidecarVaultCodeDevice
	VaultCodeDevice = "device_not_open"
	// ErrSidecarVaultCodeNotApproved
	VaultCodeNotApproved = "device_not_approved"
	// ErrSidecarVaultCodeNoKey
	VaultCodeNoKey = "code_no_key"
	// this device isn't there yet: signed out, still coming in by a code, or the vault isn't made
	VaultCodeNotReady = "not_ready"
)

// Why OpenVaultWithCode, or the reading of the code before it, refused with err, by a fixed word for an app: empty for
// an error that another try may end, as a server that didn't answer.
func VaultCodeRefusal(err error) string {
	switch {
	case errors.Is(err, ErrRecoveryCodeWords):
		return VaultCodeWords
	case errors.Is(err, ErrRecoveryCodeChecksum):
		return VaultCodeChecksum
	case errors.Is(err, ErrSidecarRecoveryUnbound):
		return VaultCodeNotCurrent
	case errors.Is(err, ErrSidecarVaultCodeDevice):
		return VaultCodeDevice
	case errors.Is(err, ErrSidecarVaultCodeNotApproved):
		return VaultCodeNotApproved
	case errors.Is(err, ErrSidecarVaultCodeNoKey):
		return VaultCodeNoKey
	case errors.Is(err, ErrSidecarNoIdentity), errors.Is(err, ErrSidecarActNoAuthority), errors.Is(err, ErrSidecarRecoveryUnavailable),
		errors.Is(err, ErrSidecarRecoveryUnanchored), errors.Is(err, ErrSidecarRecoveryStopped), errors.Is(err, ErrRecordVaultNotReady),
		errors.Is(err, ErrRecordVaultOtherDevice):
		return VaultCodeNotReady
	}
	return ""
}

// What opens a vault's key by a code at gkm, beside SidecarRecoveryGroups: KEYS' GkmGroupClient.
type sidecarVaultRecovery interface {
	OpenVaultByRecovery(ctx context.Context, binding *GkmRecoveryBinding, repoId Id) error
}

var _ sidecarVaultRecovery = (*GkmGroupClient)(nil)

// An authority that also names a member's vault as this device may read it.
type sidecarVaultAuthority interface {
	memberVault(sidecarId Id, memberId Id) (Id, error)
}

// The member's vault as the config state gives it to this sidecar.
func (self *ConfigAuthority) memberVault(sidecarId Id, memberId Id) (Id, error) {
	return configMemberVault(self.client.State(), sidecarId, memberId)
}

// The member's vault at state, for a device of theirs that may read it.
func configMemberVault(state *ConfigState, sidecarId Id, memberId Id) (Id, error) {
	auth := NewRecordAuthView(state)
	vaultId, ok := auth.Vault(memberId)
	if !ok {
		return Id{}, recordVaultWaiting(auth, sidecarId, fmt.Errorf("%w: the member has no vault", errRecordUnrouted))
	}
	if !auth.Consented(vaultId, sidecarId) {
		if acl, err := state.Acl(); err != nil {
			return Id{}, err
		} else if !acl.Suspended(sidecarId) && !acl.ConsentedFor(sidecarId, memberId) {
			return Id{}, ErrSidecarVaultCodeNotApproved
		}
		return Id{}, ErrSidecarVaultCodeDevice
	}
	return vaultId, nil
}

// Opens this device's member's vault by the member's recovery code (see the file header): nil once this device holds
// its newest key, also where it did before. The code is erased whatever the outcome, and the keys it derives before
// this answers. origin must be the person's confirmation, on /dev/tty or in an app's UI (D-CORE-13). Refusals, each
// with nothing kept: ErrSidecarActMode, ErrSidecarNoIdentity, ErrSidecarActNoAuthority, ErrSidecarRecoveryUnavailable,
// ErrSidecarRecoveryUnanchored, ErrSidecarVaultCodeDevice, ErrSidecarVaultCodeNotApproved, ErrSidecarRecoveryUnbound and
// its ErrSidecarRecoveryNoBinding, a vault that isn't made yet (RecordVaultWaitingReason) and ErrSidecarVaultCodeNoKey; else the error of a server that
// didn't answer.
func (self *Sidecar) OpenVaultWithCode(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin) error {
	if code == nil {
		return fmt.Errorf("%w: no recovery code", ErrSidecarApiArgs)
	}
	defer code.Erase()
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	self.recoveries.flowLock.Lock()
	defer self.recoveries.flowLock.Unlock()
	identity := self.currentIdentity()
	secrets := self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		return ErrSidecarNoIdentity
	}
	keys, err := code.Keys()
	if err != nil {
		return err
	}
	defer keys.Erase()
	keySha256 := keys.KeySha256()

	// a device that comes in by a code goes on with that first, and not past a failed anchor
	record, err := loadSidecarRecoveryRecord(secrets)
	if err != nil {
		return err
	}
	if record != nil && record.Phase != SidecarRecoveryAnchored {
		return ErrSidecarRecoveryUnanchored
	}
	authority := self.authority()
	if authority == nil {
		return ErrSidecarActNoAuthority
	}
	vaults, named := authority.(sidecarVaultAuthority)
	recoveryArgs := self.recoveryArgs()
	if !named || recoveryArgs == nil {
		return ErrSidecarRecoveryUnavailable
	}
	groups, opens := recoveryArgs.Groups.(sidecarVaultRecovery)
	if !opens {
		return ErrSidecarRecoveryUnavailable
	}
	// the newest state, so that a binding, or this device, that is no longer in effect is known to be none
	if catchUp, ok := authority.(interface {
		CatchUp(ctx context.Context) error
	}); ok {
		if err := catchUp.CatchUp(ctx); err != nil {
			return err
		}
	}

	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return err
	}
	memberId, ok := sidecarJwtRecoveryMemberId(byJwt)
	if !ok {
		return fmt.Errorf("%w: the client token names no member", ErrSidecarRecoveryUnbound)
	}
	if !self.admittedBy(authority) || authority.Admission(identity.SidecarId).MemberId != memberId {
		return ErrSidecarVaultCodeDevice
	}
	binding := authority.CurrentBinding(memberId)
	if binding == nil {
		return ErrSidecarRecoveryNoBinding
	}
	if !bytes.Equal(binding.GetKeySha256(), keySha256) {
		return ErrSidecarRecoveryUnbound
	}
	vaultId, err := vaults.memberVault(identity.SidecarId, memberId)
	if err != nil {
		return err
	}
	privateKey, err := keys.XwingPrivateKey()
	if err != nil {
		return err
	}
	return groups.OpenVaultByRecovery(ctx, &GkmRecoveryBinding{MemberId: memberId, PrivateKey: privateKey, KeySha256: keySha256}, vaultId)
}
