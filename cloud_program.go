//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The clouds' adapters in a program of their own (owner decision 1423): ur.io's page plans and makes a computer in the
// person's own cloud as every app does, but its program has no room for Google's and AWS's interfaces, which few people
// ever use. So a second program of the same origin has them, loaded by the first use, over the same streams as the store's
// (storage_program.go):
//
//	cloud_program_page.go   the page's side: the adapters as the wizard has them, each act a call to the other program
//	cloud_program_serve.go  the clouds' side: the real adapters, and what they ask of the page
//
// What each has:
//
//	page   the wizard, its records and approvals, the network's keys, the device's key for a stack (its signatures, never
//	       the key), and the connections. The clouds' program dials nothing itself: it asks for a stream to an address, and
//	       the page opens one through the person's own egress, to the clouds' endpoints alone
//	cloud  TLS to the cloud, ended there. The setup's sign-in token, in its memory alone as in an app's. The page hands on
//	       the address that brought it and keeps nothing of it, and no call answers it. It ends with the setup, its lapse,
//	       or the Sidecar's end
//
// Both come from one build, so nothing here is a format that another release reads.

package sidecar

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"time"
)

// What the page asks: one act of a cloud's adapter for one Sidecar. Method says which fields it has.
type cloudProgramAsk struct {
	// the page's Sidecar, by an id for the two programs alone
	HostId Id     `json:"host_id"`
	Cloud  string `json:"cloud,omitempty"`
	Method string `json:"method,omitempty"`

	StackId     Id                    `json:"stack_id"`
	Stack       *CloudStackResources  `json:"stack,omitempty"`
	Plan        *CloudPlanArgs        `json:"plan,omitempty"`
	Create      *CloudCreateArgs      `json:"create,omitempty"`
	Begin       *CloudSignInBeginArgs `json:"begin,omitempty"`
	SignIn      *cloudProgramSignIn   `json:"sign_in,omitempty"`
	Identity    *CloudDeviceIdentity  `json:"identity,omitempty"`
	MachineType string                `json:"machine_type,omitempty"`
	DataDiskGiB int64                 `json:"data_disk_gib,omitempty"`
	ByteCount   int64                 `json:"byte_count,omitempty"`
	Devices     []CloudStackDevice    `json:"devices,omitempty"`
	// an invite, a certificate's SHA-256, a disk's id, a redirect, or a sign-in's answer
	Text string `json:"text,omitempty"`
}

// What the clouds' program answers.
type cloudProgramAnswer struct {
	Plan       *CloudPlan           `json:"plan,omitempty"`
	Stack      *CloudStackResources `json:"stack,omitempty"`
	Facts      *CloudStackFacts     `json:"facts,omitempty"`
	Status     *CloudVmStatus       `json:"status,omitempty"`
	Disk       *CloudDataDisk       `json:"disk,omitempty"`
	SignIn     *cloudProgramSignIn  `json:"sign_in,omitempty"`
	Projects   []*CloudProject      `json:"projects,omitempty"`
	Credential *CloudCredential     `json:"credential,omitempty"`
	Console    []byte               `json:"console,omitempty"`
	Present    bool                 `json:"present,omitempty"`
	Parts      []CloudStackPart     `json:"parts,omitempty"`
	// whose sign-in it is
	Text string `json:"text,omitempty"`
}

// A setup sign-in as it crosses: what each side keeps of it stays there, under Id.
type cloudProgramSignIn struct {
	Id        Id                       `json:"id"`
	Url       string                   `json:"url,omitempty"`
	ExpiresMs int64                    `json:"expires_ms,omitempty"`
	StackId   Id                       `json:"stack_id"`
	Scope     *cloudProgramSignInScope `json:"scope,omitempty"`
}

// What an adapter reads of a cloudSignInScope.
type cloudProgramSignInScope struct {
	SidecarId      Id     `json:"sidecar_id"`
	Region         string `json:"region,omitempty"`
	Account        string `json:"account,omitempty"`
	Claimed        bool   `json:"claimed,omitempty"`
	ClaimedAccount string `json:"claimed_account,omitempty"`
	Planned        bool   `json:"planned,omitempty"`
}

// The acts of an adapter, by the methods of CloudAdapter and of what an adapter can do besides.
const (
	cloudProgramPlan            = "plan"
	cloudProgramPlanStack       = "plan_stack"
	cloudProgramCreateStack     = "create_stack"
	cloudProgramFindStack       = "find_stack"
	cloudProgramReadConsole     = "read_console"
	cloudProgramStart           = "start"
	cloudProgramStop            = "stop"
	cloudProgramResize          = "resize"
	cloudProgramDelete          = "delete"
	cloudProgramErasePaid       = "erase_paid"
	cloudProgramEraseRest       = "erase_rest"
	cloudProgramDeleteVm        = "delete_vm"
	cloudProgramDataDisk        = "data_disk"
	cloudProgramDeleteDataDisk  = "delete_data_disk"
	cloudProgramAddIdentity     = "add_identity"
	cloudProgramRemoveIdentity  = "remove_identity"
	cloudProgramIdentityPresent = "identity_present"
	cloudProgramStatus          = "status"
	cloudProgramReplaceInvite   = "replace_invite"
	cloudProgramStackFacts      = "stack_facts"
	cloudProgramBeginSignIn     = "begin_sign_in"
	cloudProgramBeginConsole    = "begin_console"
	cloudProgramSignInProjects  = "sign_in_projects"
	cloudProgramEndSignIn       = "end_sign_in"
	cloudProgramLeaveSignIn     = "leave_sign_in"
	cloudProgramLeaveSetup      = "leave_setup"
	cloudProgramSignedInAs      = "signed_in_as"
)

// The calls between the programs.
const (
	// page to cloud: an act, and that a Sidecar ended
	cloudProgramCallAct   = "cloud/act"
	cloudProgramCallClose = "cloud/close"
	// cloud to page, each for one Sidecar
	cloudProgramCallHost         = "cloud/host"
	cloudProgramCallSecret       = "cloud/secret"
	cloudProgramCallSign         = "cloud/sign"
	cloudProgramCallSignInCheck  = "cloud/sign_in_check"
	cloudProgramCallSignInRecord = "cloud/sign_in_record"
)

// What the clouds' program is told of a Sidecar.
type cloudProgramHost struct {
	SidecarId Id             `json:"sidecar_id"`
	Settings  *CloudSettings `json:"settings"`
	Oauth     *OauthSettings `json:"oauth,omitempty"`
}

// One read or change of what the device keeps of its stacks in its keychain: the credential's names and the stack's CA
// certificate, no secret among them. Any other name is refused.
type cloudProgramSecretAsk struct {
	HostId Id     `json:"host_id"`
	Act    string `json:"act"`
	Name   string `json:"name"`
	Value  []byte `json:"value,omitempty"`
}

const (
	cloudProgramSecretGet    = "get"
	cloudProgramSecretPut    = "put"
	cloudProgramSecretDelete = "delete"
	cloudProgramSecretList   = "list"
)

// What the keychain gave: a value, that none is kept under the name, or the names that begin so.
type cloudProgramSecretAnswer struct {
	Value  []byte   `json:"value,omitempty"`
	Absent bool     `json:"absent,omitempty"`
	Names  []string `json:"names,omitempty"`
}

// A signature by the device's key for a stack, or where Message is nil its public key alone.
type cloudProgramSignAsk struct {
	HostId  Id     `json:"host_id"`
	StackId Id     `json:"stack_id"`
	Create  bool   `json:"create,omitempty"`
	Message []byte `json:"message,omitempty"`
}

// The public key, the signature, or that the device has no key for the stack.
type cloudProgramSignAnswer struct {
	// the key as a SubjectPublicKeyInfo's DER, and an ASN.1 signature over Message's SHA-256
	PublicKey []byte `json:"public_key,omitempty"`
	Signature []byte `json:"signature,omitempty"`
	Absent    bool   `json:"absent,omitempty"`
}

// The page's own checks and records during a sign-in's end.
type cloudProgramSignInAsk struct {
	HostId     Id               `json:"host_id"`
	SignInId   Id               `json:"sign_in_id"`
	Credential *CloudCredential `json:"credential,omitempty"`
}

// How long the clouds' program keeps a Sidecar's adapters after their last act: past every lapse of what they hold in
// memory, a sign-in's token of an hour among it, so that nothing is lost with them.
const cloudProgramHostIdle = 2 * time.Hour

var errCloudProgramKey = errors.New("the stack's key could not be read")

// The P-256 key in a SubjectPublicKeyInfo's DER.
func cloudProgramPublicKey(der []byte) (*ecdsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errCloudProgramKey
	}
	public, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errCloudProgramKey
	}
	return public, nil
}
