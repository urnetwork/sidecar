//go:build !ios_extension && !sidecar_http

// The bundled SSH's limits and paths for the device, enclave and agent (DESIGN-COMPUTE §12).

package sidecar

import "time"

// The bundled SSH settings (DESIGN-COMPUTE §12). The forwarding and sidecar_http legs use the empty stand-in
// in sidecar_compute_leg.go.
type SshSettings struct {
	// The number of concurrent sessions admitted from one client, and across the enclave.
	ClientSessionMaxCount  int
	EnclaveSessionMaxCount int
	// A session idle for this long closes.
	SessionIdleTimeout time.Duration
	// Maximum lifetime of a single unconsumed native login review.
	CommandReviewTimeout time.Duration
	// How often to recheck the authority of a silent command.
	CommandRecheckInterval time.Duration
	// QD-1416 bounds the origin-only handshake on a roster read.
	RemoteHarnessProbeInterval time.Duration
	// The limit on another device's or an enclave's answer to a launch or a continuation, which reads the session and starts
	// an agent. EvidenceTimeout is the one of every other call.
	RemoteHarnessStartTimeout time.Duration
	// The bytes retained per stream and the default deadline for ssh_exec.
	ExecStreamMaxByteCount int
	// Maximum command, working directory and standard input lengths in bytes.
	ExecCommandMaxByteCount int
	ExecPathMaxByteCount    int
	ExecInputMaxByteCount   int
	ExecTimeout             time.Duration
	// The default time for which an SSH login's approval satisfies a check rule.
	CheckPeriod time.Duration
	// The limit on waiting for a session's evidence answer.
	EvidenceTimeout time.Duration
	// The agent socket's path relative to the user's home directory.
	AgentSocketPath string
}

// The component's defaults, the only place one is set.
func DefaultSshSettings() *SshSettings {
	return &SshSettings{
		ClientSessionMaxCount:      16,
		EnclaveSessionMaxCount:     64,
		CommandReviewTimeout:       time.Minute,
		CommandRecheckInterval:     time.Second,
		SessionIdleTimeout:         12 * time.Hour,
		RemoteHarnessProbeInterval: time.Minute,
		RemoteHarnessStartTimeout:  5 * time.Minute,
		ExecStreamMaxByteCount:     256 * 1024,
		ExecCommandMaxByteCount:    32 * 1024,
		ExecPathMaxByteCount:       4096,
		ExecInputMaxByteCount:      32 * 1024,
		ExecTimeout:                30 * time.Second,
		CheckPeriod:                12 * time.Hour,
		EvidenceTimeout:            30 * time.Second,
		AgentSocketPath:            ".local/state/ur/ssh-agent.sock",
	}
}
