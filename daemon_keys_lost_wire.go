//go:build !ios_extension && !sidecar_http && !js

// The wire of getting back into a network whose keys were lost on this computer, over ur daemon (daemon_keys_lost.go;
// §5.9's Absent row and its single-network recovery): ur's own commands and an app that has no core of its own send the
// same. status says unenrolled with reason keystore_lost for each loss, and sidecar.enrollment names the member then too.

package sidecar

const (
	// Opens the network's keys again with its member's recovery code. Every other network of this computer that lost its
	// keys with it waits for its own code or start over.
	DaemonMethodKeychainRecover = "keychain.recover"
	// Retires this computer's lost device in the network, so that its member can enroll the computer as a new one.
	DaemonMethodKeychainStartOver = "keychain.start_over"
	// Takes a start over back while nobody let the new device in: the old one returns with its keys and files, and what
	// this computer stored in the network since then goes with the new one.
	DaemonMethodKeychainTakeBack = "keychain.start_over.take_back"
)

// keychain.recover's params. The refusals are the core's own errors, each with its fixed text: ErrRecoveryCodeWords and
// ErrRecoveryCodeChecksum for words that are no code, ErrRecoveryCopyKey for another code or another member's,
// ErrSidecarPassLimited after too many of those, ErrRecoveryCopyAbsent and ErrSidecarKeystoreLost where no code can open
// this network, ErrSidecarStoreLocked while the keychain is only locked, and ErrSidecarRecoveryUnlockUnavailable where
// nothing is lost.
type DaemonKeychainRecoverParams struct {
	// ExpectedMemberId is required here: whose code it is says who may open the keys.
	DaemonRecoveryScope
	// The code's 12 words, in clear on the owner-only socket as a pass is.
	Words []byte `json:"words"`
}

// keychain.recover's reply.
type DaemonKeychainRecoverReply struct {
	// The network's state after it, as status names it.
	State string `json:"state"`
}

// keychain.start_over's params.
type DaemonKeychainStartOverParams struct {
	// ExpectedMemberId is required here: only the person whose device it was starts over.
	DaemonRecoveryScope
}

// keychain.start_over's reply. The old device stays admitted and listed until the person revokes it from another one.
type DaemonKeychainStartOverReply struct {
	NetworkId    Id `json:"network_id"`
	OldSidecarId Id `json:"old_sidecar_id"`
}

// keychain.start_over.take_back's params: the old device's recovery code or the pass its keychain had, exactly one of
// them. The newest of the network's old devices that it opens comes back. The refusals are the core's own errors:
// ErrSidecarStartOverNothingKept where nothing is kept, ErrSidecarStartOverAdmitted once the new device was let in,
// ErrSidecarStartOverUnchecked while the network's log or the new device's storage can't be read, ErrSidecarStartOverStored
// (data.reason take_back_stored) where that storage holds anything, ErrSidecarStartOverMachines while the new device has
// cloud computers or servers that nothing could stop afterwards, ErrSidecarStartOverRevoked for a revoked old device,
// ErrRecoveryCopyKey and ErrSidecarPassRefused for a wrong code and pass, ErrSidecarPassLimited after too many of them, and
// ErrRecoveryCopyAbsent and ErrSidecarStartOverNoPass where the old device had none.
type DaemonKeychainTakeBackParams struct {
	// ExpectedMemberId is required here: only the person whose device it was takes it back.
	DaemonRecoveryScope
	// In clear on the owner-only socket, as unlock's pass is.
	Words []byte `json:"words,omitempty"`
	Pass  []byte `json:"pass,omitempty"`
}

// keychain.start_over.take_back's reply: the device that is back, and the network's state as status names it, empty where
// the network opens only at the daemon's next start.
type DaemonKeychainTakeBackReply struct {
	NetworkId Id     `json:"network_id"`
	SidecarId Id     `json:"sidecar_id"`
	State     string `json:"state"`
}

// An old device of a network that a start over kept, in status. A page offers to take the start over back while there is
// one.
type DaemonKeptDevice struct {
	SidecarId Id `json:"sidecar_id"`
	// When its person started over.
	RetainedAtMillis int64 `json:"retained_at_ms"`
	// What brings it back.
	CodeOpens bool `json:"code_opens,omitempty"`
	PassOpens bool `json:"pass_opens,omitempty"`
}
