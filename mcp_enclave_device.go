//go:build !ios_extension && !sidecar_http

// The network's MCP enclave as this device sees it, for ur mcp --enclave (DESIGN-MCP.md §51.9): what URnetwork provisioned,
// which the bridge compares with what the enclave says of itself, and the sign-in that the enclave gave this device after
// the person's yes (owner decision 1596), sealed among the sidecar's own secrets. No agent and no app is ever handed that
// sign-in: the daemon uses it, and gives out tokens of an hour (cli/mcp_enclave_token.go).

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

var (
	// The network has no MCP enclave that runs or that a session would start.
	ErrMcpEnclaveNone = errors.New("the network has no MCP enclave. ur mcp without --enclave serves the tools from this computer")
	// This device holds no sign-in of the enclave's.
	ErrMcpEnclaveNoSignIn = errors.New("this device isn't signed in to the network's MCP enclave")
)

// The network's MCP enclave as the broker's record has it. A key that the record doesn't have is empty: nothing can be
// compared then, and no session is carried.
type McpEnclaveProvisioned struct {
	// none, awaiting_approval, starting, running, birth_pending, stopping, stopped or lost.
	State string `json:"state"`
	// https://mcp.<net>.<root>/mcp.
	Address string `json:"address,omitempty"`
	// Empty while the enclave's address is reached with its name visible on the path.
	EchConfigList []byte `json:"ech_config_list,omitempty"`
	EnclaveId     string `json:"enclave_id,omitempty"`
	Incarnation   uint64 `json:"incarnation,omitempty"`
	// SHA-256 of the DER SubjectPublicKeyInfo of its TLS key, and its ssh-ed25519 host key's 32 bytes, in lowercase hex.
	TlsSpkiSha256 string `json:"tls_spki_sha256,omitempty"`
	SshHostKey    string `json:"ssh_host_key,omitempty"`
}

// The network's MCP enclave as the broker holds it now, for a device of the network. An enclave host that can read it has
// it beside its EnclaveInspector.
type McpEnclaveReader interface {
	McpEnclave(ctx context.Context) (*McpEnclaveProvisioned, error)
}

// See McpEnclaveReader. ErrMcpEnclaveNone where there is none.
func (self *Sidecar) McpEnclave(ctx context.Context) (*McpEnclaveProvisioned, error) {
	launch, err := self.EnclaveLauncher()
	if err != nil {
		return nil, err
	}
	reader, ok := launch.host.(McpEnclaveReader)
	if !ok {
		return nil, ErrMcpEnclaveNone
	}
	provisioned, err := reader.McpEnclave(ctx)
	if err != nil {
		return nil, err
	}
	if provisioned == nil || provisioned.Address == "" {
		return nil, ErrMcpEnclaveNone
	}
	return provisioned, nil
}

// The sign-in that the enclave at Resource gave this device. RefreshToken is good for one use, so the next one is kept
// before the token that came with it is used.
type McpEnclaveSignIn struct {
	Resource     string `json:"resource"`
	ClientId     string `json:"client_id"`
	RefreshToken string `json:"refresh_token"`
}

const mcpEnclaveSignInSecret = "mcp-enclave/sign-in"

// The sidecar's own sealed secrets, where the enclave's sign-in for this device is kept.
func (self *Sidecar) mcpEnclaveSecrets() (SidecarSecrets, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.coreSecrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	return self.coreSecrets, nil
}

// The sign-in held for resource. ErrMcpEnclaveNoSignIn for none, or for one of another address.
func (self *Sidecar) McpEnclaveSignIn(resource string) (*McpEnclaveSignIn, error) {
	secrets, err := self.mcpEnclaveSecrets()
	if err != nil {
		return nil, err
	}
	names, err := secrets.List(mcpEnclaveSignInSecret)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, ErrMcpEnclaveNoSignIn
	}
	data, err := secrets.Get(mcpEnclaveSignInSecret)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	held := &McpEnclaveSignIn{}
	if err := json.Unmarshal(data, held); err != nil || held.Resource != resource || held.RefreshToken == "" {
		return nil, ErrMcpEnclaveNoSignIn
	}
	return held, nil
}

// Keeps signIn in the place of an earlier one; nil forgets it.
func (self *Sidecar) KeepMcpEnclaveSignIn(signIn *McpEnclaveSignIn) error {
	secrets, err := self.mcpEnclaveSecrets()
	if err != nil {
		return err
	}
	if signIn == nil {
		return secrets.Delete(mcpEnclaveSignInSecret)
	}
	data, err := json.Marshal(signIn)
	if err != nil {
		return err
	}
	defer clear(data)
	return secrets.Put(mcpEnclaveSignInSecret, data)
}
