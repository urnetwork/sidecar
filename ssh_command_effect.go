//go:build !ios_extension && !sidecar_http && !js

// QD-2111. One independently signed purpose on the already authenticated
// SSH exchange. No command, transcript or operation digest enters the log.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The only selector for a private command. An older receiver refuses it.
const sshEffectRequest = "effect@ur.io"

// No proof, changed authority or unresolved prior consumption.
var ErrSshCommandRefused = errors.New("enclave SSH command refused")

// The fields committed in the second signature. The transient digest
// binds a user even on lookup, which never carries executable bytes.
type sshEffectScope struct {
	Version   uint32
	Operation string
	Key       []byte
	Digest    []byte
}

// SSH strings delimit both the scope and the deterministic signed proof.
type sshEffectWire struct {
	Scope []byte
	Proof []byte
}

// The exact bytes submitted after an acknowledged command purpose.
type sshExecFields struct {
	Command string
	Cwd     string
	Stdin   []byte
}

// Only a noninteractive agent command from a run uses version 2.
// The guest rederives both reach fields before claiming the effect.
type sshRunExecFields struct {
	Command string
	Cwd     string
	Stdin   []byte
	Egress  string
	Dials   bool
	Timeout uint32
}

// Keep the version 1 representation unchanged for a human request.
func (self *sshOperation) execBody() []byte {
	if self.egress == "" {
		return ssh.Marshal(self.exec)
	}
	return ssh.Marshal(sshRunExecFields{Command: self.exec.Command, Cwd: self.exec.Cwd, Stdin: self.exec.Stdin, Egress: string(self.egress), Dials: self.dials, Timeout: self.timeout})
}

// Prefixes, optional zero reach, ambiguous booleans and trailing
// bytes are invalid even with a valid signature over other bytes.
func (self *sshOperation) readExec(version uint32, raw []byte) bool {
	switch version {
	case 1:
		if ssh.Unmarshal(raw, &self.exec) != nil {
			return false
		}
	case 2:
		var v sshRunExecFields
		if ssh.Unmarshal(raw, &v) != nil || v.Egress == "" || v.Timeout == 0 {
			return false
		}
		self.exec = sshExecFields{Command: v.Command, Cwd: v.Cwd, Stdin: v.Stdin}
		self.egress, self.dials, self.timeout = EnclaveEgressMode(v.Egress), v.Dials, v.Timeout
	default:
		return false
	}
	return bytes.Equal(raw, self.execBody())
}

// No version downgrade for a command sent by a run.
func sshOperationVersion(origin *HarnessOrigin, operation string) uint32 {
	if operation == "exec" && sshLaunchRun(origin) {
		return 2
	}
	return 1
}

// A person’s shell has only an initial size. The authenticated SSH
// user selects its namespace, never a field provided by the peer.
type sshShellSize struct {
	Cols uint32
	Rows uint32
}

// Limit the dimensions to a terminal’s unsigned short.
func (self sshShellSize) valid() bool {
	return self.Cols > 0 && self.Rows > 0 && self.Cols <= 65535 && self.Rows <= 65535
}

// These bytes are short-lived. Do not hash a resolved dialog value or
// material drawn from a credential store.
type sshOperation struct {
	timeout   uint32
	egress    EnclaveEgressMode
	dials     bool
	user      string
	operation string
	key       []byte
	exec      sshExecFields
	shell     sshShellSize
}

// Only exact nonzero effect keys are accepted.
func sshEffectKeyValid(key []byte) bool {
	return len(key) == sha256.Size && [sha256.Size]byte(key) != ([sha256.Size]byte{})
}

// All fields in the dispatch are checked under one canonical form. A
// lookup never gains the dispatch’s command bytes or shell dimensions.
func (self *sshOperation) scope(settings *SshSettings, origin *HarnessOrigin) ([]byte, error) {
	if self == nil || settings == nil || !sshEffectKeyValid(self.key) || self.user != "agent" && self.user != "root" ||
		harnessOriginCheck(origin) != nil || origin.Kind != HarnessOriginPerson && (!sshLaunchRun(origin) || self.user != "agent") {
		return nil, ErrSshCommandRefused
	}
	version := sshOperationVersion(origin, self.operation)
	if version == 2 {
		if self.timeout == 0 || !slices.Contains(EnclaveEgressModes, self.egress) {
			return nil, ErrSshCommandRefused
		}
	} else if self.egress != "" || self.dials || self.timeout != 0 {
		return nil, ErrSshCommandRefused
	}
	fields := self.exec
	hasExec := fields.Command != "" || fields.Cwd != "" || len(fields.Stdin) != 0
	var body []byte
	switch self.operation {
	case "exec":
		if self.shell != (sshShellSize{}) || fields.Command == "" || strings.IndexByte(fields.Command, 0) >= 0 || !utf8.ValidString(fields.Command) ||
			fields.Cwd != "" && (!path.IsAbs(fields.Cwd) || path.Clean(fields.Cwd) != fields.Cwd || strings.IndexByte(fields.Cwd, 0) >= 0 || !utf8.ValidString(fields.Cwd)) ||
			settings.ExecCommandMaxByteCount <= 0 || len(fields.Command) > settings.ExecCommandMaxByteCount || len(fields.Cwd) > settings.ExecPathMaxByteCount ||
			len(fields.Stdin) > settings.ExecInputMaxByteCount {
			return nil, ErrSshCommandRefused
		}
		body = self.execBody()
	case "shell":
		if hasExec || !self.shell.valid() || origin.Kind != HarnessOriginPerson {
			return nil, ErrSshCommandRefused
		}
		body = ssh.Marshal(self.shell)
	case "lookup":
		if hasExec || self.shell != (sshShellSize{}) {
			return nil, ErrSshCommandRefused
		}
	default:
		return nil, ErrSshCommandRefused
	}
	digest := sha256.Sum256(ssh.Marshal(struct {
		Operation, User string
		Fields          []byte
	}{Operation: self.operation, User: self.user, Fields: body}))
	return ssh.Marshal(sshEffectScope{Version: version, Operation: self.operation, Key: self.key, Digest: digest[:]}), nil
}

// The length of the original exchange is authenticated too. No other
// attach purpose accepts a proof carrying this derived hash.
func sshEffectExchange(exchange, scope []byte) []byte {
	h := sha256.New()
	h.Write([]byte("urnetwork-sidecar-v1/ssh/effect\x00"))
	h.Write(ssh.Marshal(struct{ Exchange, Scope []byte }{Exchange: exchange, Scope: scope}))
	return h.Sum(nil)
}

// The caller signs only after its private authorization has been
// checked. The identity signer never signs caller-supplied statements.
func (self *sshOperation) proof(settings *SshSettings, binding *HarnessAttachOriginArgs, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) ([]byte, error) {
	if binding == nil || sign == nil || binding.Mode != HarnessAttachModeCarried || binding.EnclaveId == (Id{}) || binding.Incarnation == 0 || len(binding.ExchangeHash) == 0 {
		return nil, ErrSshCommandRefused
	}
	scope, err := self.scope(settings, binding.Origin)
	if err != nil {
		return nil, err
	}
	copy := *binding
	copy.ExchangeHash = sshEffectExchange(binding.ExchangeHash, scope)
	statement, err := NewHarnessAttachOrigin(&copy)
	if err != nil {
		return nil, err
	}
	signed, err := sign(statement)
	if err != nil || signed == nil {
		return nil, ErrSshCommandRefused
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, err
	}
	return ssh.Marshal(sshEffectWire{Scope: scope, Proof: body}), nil
}

// Compare the two carried origins. A taint change forces a new
// authorization, even when every id is unchanged.
func sshEffectSameOrigin(first, second *HarnessOrigin) bool {
	if harnessOriginCheck(first) != nil || harnessOriginCheck(second) != nil || first.Kind != second.Kind || first.Tainted != second.Tainted || first.Sender != second.Sender {
		return false
	}
	return first.Kind == HarnessOriginPerson || sshSameLaunchRun(first, second)
}

// A purpose never stands on its own. Verify a second signature over
// exactly the same member device, enclave, incarnation, and origin.
func sshCheckEffectProof(raw, identity []byte, expect *HarnessAttachExpect, first *HarnessAttachHeader) (*sshEffectScope, error) {
	var wire sshEffectWire
	var scope sshEffectScope
	signed := &bridge.Signed{}
	if first == nil || expect == nil || first.SidecarId != expect.SidecarId || first.Mode != HarnessAttachModeCarried || expect.EnclaveId == (Id{}) || expect.Incarnation == 0 || len(expect.ExchangeHash) == 0 ||
		ssh.Unmarshal(raw, &wire) != nil || ssh.Unmarshal(wire.Scope, &scope) != nil || scope.Version != sshOperationVersion(first.Origin, scope.Operation) ||
		!sshEffectKeyValid(scope.Key) || !sshEffectKeyValid(scope.Digest) || scope.Operation != "exec" && scope.Operation != "shell" && scope.Operation != "lookup" ||
		proto.Unmarshal(wire.Proof, signed) != nil {
		return nil, ErrSshCommandRefused
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil || !bytes.Equal(canonical, wire.Proof) || !bytes.Equal(ssh.Marshal(scope), wire.Scope) {
		return nil, ErrSshCommandRefused
	}
	next := *expect
	next.ExchangeHash = sshEffectExchange(expect.ExchangeHash, wire.Scope)
	second, err := VerifyHarnessAttachOrigin(signed, identity, &next)
	if err != nil || second.Mode != first.Mode || second.SidecarId != first.SidecarId || !sshEffectSameOrigin(first.Origin, second.Origin) {
		return nil, ErrSshCommandRefused
	}
	return &scope, nil
}
