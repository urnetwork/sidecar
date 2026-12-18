//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Private UI messages for an existing authenticated control only. The
// page cannot request terminals or provide confirmation (QD-2112).
package sidecar

// An exact human review. Shell size and command are mutually exclusive.
type SshReview struct {
	Reference   string `json:"reference"`
	Network     string `json:"network"`
	Host        string `json:"host"`
	EnclaveId   string `json:"enclave_id"`
	Incarnation uint64 `json:"incarnation"`
	Fingerprint string `json:"fingerprint"`
	User        string `json:"user"`
	Cols        uint32 `json:"cols,omitempty"`
	Rows        uint32 `json:"rows,omitempty"`
	Command     string `json:"command,omitempty"`
}

// One output segment or the terminal exit. An empty queue yields no
// event. Bytes are base64 in JSON even for non-UTF-8 terminals.
type SshTerminalEvent struct {
	Data   []byte  `json:"data,omitempty"`
	Stderr bool    `json:"stderr,omitempty"`
	Exit   *uint32 `json:"exit,omitempty"`
}
