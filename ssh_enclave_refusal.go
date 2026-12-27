//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What a person reads where their own device is refused at their enclave.
package sidecar

import (
	"errors"
	"fmt"
	"strings"
)

// No proof, changed authority or unresolved prior consumption.
var ErrSshCommandRefused = errors.New("enclave SSH command refused")

// A refusal whose reason the person reads: the enclave they named and
// the proof it failed (DESIGN-COMPUTE 12.6), or the rule their network's
// policy lacks (12.5). Every other refusal stays
// the constant one, which tells its caller nothing of the target.
type sshEnclaveRefusedError struct {
	name  string
	proof string
	cause error
}

// What the person reads: the enclave that refused, and its reason.
func (self *sshEnclaveRefusedError) Error() string {
	return fmt.Sprintf("%v: enclave %s: %s", ErrSshCommandRefused, self.name, self.proof)
}

// Reads as a refused command, and as its cause.
func (self *sshEnclaveRefusedError) Unwrap() []error {
	return []error{ErrSshCommandRefused, self.cause}
}

// What this device's log says of err: the proof an enclave failed, without the enclave's name, which is what its person
// calls it and no log keeps (I-13). Whoever logs it names the enclave, its device or the session by id.
func sshEnclaveLogged(err error) error {
	var refused *sshEnclaveRefusedError
	if errors.As(err, &refused) {
		return fmt.Errorf("%w: %s", ErrSshCommandRefused, refused.proof)
	}
	return err
}

// Names the enclave where err is a proof it failed, and is err elsewhere.
func sshEnclaveRefusal(name string, err error) error {
	refused := &sshEnclaveRefusedError{name: strings.TrimPrefix(name, "enclave:"), cause: err}
	switch {
	case errors.Is(err, errSshEnclaveHostKey):
		refused.proof = "its host key is not the one registered for it"
	case errors.Is(err, ErrEnclaveEvidenceInvalid), errors.Is(err, ErrEnclaveEvidenceRefused):
		refused.proof = "it gave no valid evidence for this session"
	case errors.Is(err, ErrDeviceUnconsented):
		refused.proof = ErrDeviceUnconsented.Error()
	case errors.Is(err, errAclEnclaveNoRule), errors.Is(err, errAclEnclaveNoAttach), errors.Is(err, errAclEnclaveCheckDue), errors.Is(err, errAclEnclaveUnread):
		refused.proof = sshEnclavePolicyWord(err)
	default:
		return err
	}
	return refused
}

// What the network's policy lacks for a sponsor's own device, with the rule an
// admin adds for it (DESIGN-COMPUTE 16.5).
func sshEnclavePolicyWord(err error) string {
	switch {
	case errors.Is(err, errAclEnclaveCheckDue):
		return errAclEnclaveCheckDue.Error()
	case errors.Is(err, errAclEnclaveUnread):
		return errAclEnclaveUnread.Error()
	case errors.Is(err, errAclEnclaveNoAttach):
		return errAclEnclaveNoAttach.Error() + "; an Owner or Admin adds the rule " + sshEnclaveAttachRule
	}
	return errAclEnclaveNoRule.Error() + "; an Owner or Admin adds one such as " + sshEnclaveSponsorRule
}

// The one rule that opens a person's own sessions, on their other devices and in their own enclaves (owner decision 1144).
const sshEnclaveAttachRule = `{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["attach"]}`

// §16.5's ssh row for a document: each member's own devices to their own
// enclaves, for commands.
const sshEnclaveSponsorRule = `{"src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["ssh"], "users": ["agent", "root"]}`

// What a caller outside this package may read of err: the named refusal, that
// this device waits for its person's consent, or the constant one.
func sshEnclaveRefusalOf(err error, constant error) error {
	var refused *sshEnclaveRefusedError
	if errors.As(err, &refused) {
		return refused
	}
	if errors.Is(err, ErrDeviceUnconsented) {
		return fmt.Errorf("%w: %w", constant, ErrDeviceUnconsented)
	}
	return constant
}
