//go:build !ios_extension && !sidecar_http && !js

// The wire of getting back into a network whose keys were lost on this computer, over ur daemon (daemon_keys_lost.go;
// §5.9's Absent row and its single-network recovery): ur's own commands and an app that has no core of its own send the
// same. status says unenrolled with reason keystore_lost for each loss, and sidecar.enrollment names the member then too.

package sidecar

const (
	// Opens the network's keys again with its member's recovery code. Every other network of this computer that lost its
	// keys with it waits for its own code or start over.
	DaemonMethodKeychainRecover = "keychain.recover"
	// Says what is lost and who lets the new device in after a start over, for the page a person reads before they do it.
	DaemonMethodKeychainStartOverAdmission = "keychain.start_over.admission"
	// Retires this computer's lost device in the network, so that its member can enroll the computer as a new one.
	DaemonMethodKeychainStartOver = "keychain.start_over"
	// Takes a start over back while nobody else counts on the device in place: a kept one returns with its keys and files.
	// The one in place is kept in turn where it has a storage of its own, and comes back by the same call.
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

// keychain.start_over.admission's params. ErrSidecarStartOverNothingLost where the network's keys aren't lost, and
// ErrSidecarOtherMember for a member the lost device isn't, or a token of another network.
type DaemonKeychainStartOverAdmissionParams struct {
	// ExpectedMemberId is required here: only the person whose device it was is told.
	DaemonRecoveryScope
	// The token of the app's own device client in the same network, by which api answers the network's log: a lost device
	// has none. In clear on the owner-only socket as a pass is, never kept or said again. None asks api nothing.
	ByJwt []byte `json:"by_jwt,omitempty"`
}

// keychain.start_over.admission's reply.
type DaemonKeychainStartOverAdmissionReply struct {
	Lost DaemonLostKeys `json:"lost"`
	// Absent where api wasn't asked, wasn't reached or couldn't answer: nothing is known then, not even that a new device
	// could be set up. An answer that can't be judged whole is by unknown.
	Admission *DaemonDeviceAdmission `json:"admission,omitempty"`
}

// SidecarLostKeys: what is lost, and what still opens it.
type DaemonLostKeys struct {
	// The device a start over leaves to be revoked.
	SidecarId Id `json:"sidecar_id"`
	// A recovery code opens this device's own copy.
	RecoveryCopy bool `json:"recovery_copy,omitempty"`
	// The pass set before opens them.
	PassOpens bool `json:"pass_opens,omitempty"`
	// Other networks of this computer that wait for their own act, and whether a pass kept from before the loss is there.
	OtherNetworkCount int  `json:"other_network_count,omitempty"`
	OtherPass         bool `json:"other_pass,omitempty"`
	// How long until a code or a pass may be tried again, 0 for now.
	NextTryInMillis int64 `json:"next_try_in_ms,omitempty"`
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

// keychain.start_over.take_back's params: the old device's recovery code or the pass its keychain had, at most one of them.
// The kept device named comes back, or the newest that the code or the pass opens. Neither is needed for a named one that
// status says opens. The refusals are the core's own errors, four of them with a data.reason
// (SidecarTakeBackRefusalReason): ErrSidecarStartOverNothingKept where nothing is kept, ErrSidecarStartOverAdmitted once
// another device let the one in place in, ErrSidecarStartOverShared while others use its storage,
// ErrSidecarStartOverUnchecked while the network's log can't be read, ErrSidecarStartOverMachines while it has
// cloud computers or servers that nothing could stop afterwards, ErrSidecarStartOverRevoked for a revoked old device,
// ErrSidecarStartOverNeedsSecret where the one named needs its code or its pass and neither came,
// ErrRecoveryCopyKey and ErrSidecarPassRefused for a wrong code and pass, ErrSidecarPassLimited after too many of them, and
// ErrRecoveryCopyAbsent and ErrSidecarStartOverNoPass where the old device had none.
type DaemonKeychainTakeBackParams struct {
	// ExpectedMemberId is required here: only the person whose device it was takes it back.
	DaemonRecoveryScope
	// One of status's kept_devices, nil for the newest that opens.
	OldSidecarId *Id `json:"old_sidecar_id,omitempty"`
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

// A device of a network that is kept beside the one in place, in status. A page offers to go back while there is one.
type DaemonKeptDevice struct {
	SidecarId Id `json:"sidecar_id"`
	// When it left its place.
	RetainedAtMillis int64 `json:"retained_at_ms"`
	// What brings it back: the recovery code, the pass it had, or the person's confirmation alone.
	CodeOpens bool `json:"code_opens,omitempty"`
	PassOpens bool `json:"pass_opens,omitempty"`
	Opens     bool `json:"opens,omitempty"`
	// Its keys were never lost: its person set it aside as they went back to an older one.
	SetAside bool `json:"set_aside,omitempty"`
}
