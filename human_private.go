//go:build !ios_extension && !sidecar_http && !js

// The values of one private command on their way to its enclave (DESIGN-COMPUTE §37.16, D-HUMAN-3). The device seals
// them once more inside the attested SSH session, to a ReaderKey the incarnation's own identity key signed, so only the
// enclave's daemon, outside the agents' container, reads them:
//
//	suite    HPKE base mode, the repository's one suite: X-Wing (MLKEM768X25519), HKDF-SHA256, AES-128-GCM
//	info     "urnetwork-compute-v1/human-bash"
//	aad      SHA-256 of "urnetwork-compute-v1/human-bash/aad" and a zero byte, then SSH's encoding of the command's one-use
//	         receipt (its network, both devices, enclave, incarnation, login, effect key and, for a run's, the run and
//	         agent), its text, egress, service reach, time limit, number of values and the ReaderKey's SHA-256
//	value    each value after its u32be length, in the order of its descriptor, then zeros to a whole multiple of
//	         SshSettings.ExecPrivatePadByteCount, so the size of what is sent does not tell a password's length
//
// The command's text holds descriptor paths alone. No value reaches a log, an error, the record or a file here.
package sidecar

import (
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// The format's names: identifiers, which change only with the format.
const (
	humanPrivateInfo     = "urnetwork-compute-v1/human-bash"
	humanPrivateAadLabel = "urnetwork-compute-v1/human-bash/aad\x00"
	// What testHookSecret names a value by.
	humanPrivateSecretKind = "human_input"
)

// The values do not fit the settings, or the sealed bytes do not open under exactly this command.
var errHumanPrivate = errors.New("human input: the private values do not hold")

// Everything the seal holds a command's values to. A changed command, another enclave or a second use opens nothing.
type humanPrivateBinding struct {
	Action  []byte
	Command string
	Egress  string
	Dials   bool
	Timeout uint32
	Count   uint32
	Reader  []byte
}

// One digest over the canonical encoding.
func (self *humanPrivateBinding) aad() []byte {
	h := sha256.New()
	h.Write([]byte(humanPrivateAadLabel))
	h.Write(ssh.Marshal(*self))
	return h.Sum(nil)
}

// Whether every field names something. Count and Reader stand together with the values.
func (self *humanPrivateBinding) whole() bool {
	return self != nil && len(self.Action) == sha256.Size && len(self.Reader) == sha256.Size && self.Command != "" &&
		self.Egress != "" && self.Timeout != 0 && self.Count != 0
}

// The longest sealed form the settings take.
func humanPrivateSealedMax(settings *SshSettings) int {
	return gkmXWingEncapsulationByteCount + humanPrivatePadded(settings, settings.ExecPrivateMaxByteCount) + deviceSealTagByteCount
}

// How long the padded plaintext of byteCount bytes is, 0 where the settings do not take it.
func humanPrivatePadded(settings *SshSettings, byteCount int) int {
	pad := settings.ExecPrivatePadByteCount
	if pad <= 0 || byteCount <= 0 || settings.ExecPrivateMaxByteCount < byteCount {
		return 0
	}
	return (byteCount + pad - 1) / pad * pad
}

// Seals values, one per descriptor, to publicKey for the one command binding names. The caller keeps and clears values.
func sealHumanPrivate(settings *SshSettings, publicKey hpke.PublicKey, binding *humanPrivateBinding, values [][]byte) ([]byte, error) {
	if settings == nil || publicKey == nil || publicKey.KEM().ID() != hpke.MLKEM768X25519().ID() || !binding.whole() || int(binding.Count) != len(values) {
		return nil, errHumanPrivate
	}
	byteCount := 0
	for _, value := range values {
		if len(value) == 0 || settings.ExecPrivateMaxByteCount < len(value) {
			return nil, errHumanPrivate
		}
		byteCount += 4 + len(value)
	}
	padded := humanPrivatePadded(settings, byteCount)
	if padded == 0 {
		return nil, errHumanPrivate
	}
	plaintext := make([]byte, 0, padded)
	defer func() { clear(plaintext[:cap(plaintext)]) }()
	for _, value := range values {
		testHookSecret(humanPrivateSecretKind, value)
		plaintext = binary.BigEndian.AppendUint32(plaintext, uint32(len(value)))
		plaintext = append(plaintext, value...)
	}
	sealed, err := deviceSealSeal(publicKey, []byte(humanPrivateInfo), binding.aad(), plaintext[:padded])
	if err != nil {
		return nil, fmt.Errorf("%w: its seal", errHumanPrivate)
	}
	return sealed, nil
}

// Opens a command's values in the enclave's daemon. Refuses a wrong count, an empty value, bytes past the last one that
// are not the padding, and any other command, device, enclave or key. The caller clears every value.
func openHumanPrivate(settings *SshSettings, privateKey hpke.PrivateKey, binding *humanPrivateBinding, sealed []byte) ([][]byte, error) {
	if settings == nil || privateKey == nil || privateKey.KEM().ID() != hpke.MLKEM768X25519().ID() || !binding.whole() {
		return nil, errHumanPrivate
	}
	plaintext, err := deviceSealOpen(privateKey, []byte(humanPrivateInfo), binding.aad(), sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: its seal does not open", errHumanPrivate)
	}
	defer clear(plaintext)
	values := [][]byte{}
	refuse := func() ([][]byte, error) {
		clearHumanPrivate(values)
		return nil, errHumanPrivate
	}
	rest := plaintext
	for range binding.Count {
		if len(rest) < 4 {
			return refuse()
		}
		byteCount := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if byteCount == 0 || uint64(len(rest)) < uint64(byteCount) {
			return refuse()
		}
		value := append([]byte(nil), rest[:byteCount]...)
		testHookSecret(humanPrivateSecretKind, value)
		values = append(values, value)
		rest = rest[byteCount:]
	}
	if len(plaintext) != humanPrivatePadded(settings, len(plaintext)-len(rest)) {
		return refuse()
	}
	for _, zero := range rest {
		if zero != 0 {
			return refuse()
		}
	}
	return values, nil
}

// Erases the buffers of a command that ended or never started.
func clearHumanPrivate(values [][]byte) {
	for _, value := range values {
		clear(value)
	}
}
