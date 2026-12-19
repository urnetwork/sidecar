//go:build !ios_extension && !sidecar_http && !sidecar_page

// The kept credential (D-ENC-21; DESIGN-COMPUTE §11.3; FS-144): one per device and stack, in that device's keychain,
// scoped to the stack the wizard made. What is kept here is the stack's identifiers in the cloud (the project, pool,
// provider and service account on GCP; the account, aliases and role on AWS), none of them a secret; the device's key
// is cloud_key.go's and its CA cloud_ca.go's, and the setup sign-in's token never leaves the adapter's memory. Each
// device signs in itself: v1 shares no credential between devices (QD-1670), so the wizard's Share refuses.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// The core keychain namespace's record prefix of a stack's kept credential.
const cloudCredentialRecordPrefix = "cloud_credential/"

// A credential this device keeps for a stack: the cloud's identifiers, which the adapter's calls name, never a key or
// a token.
type CloudCredential struct {
	Cloud   string `json:"cloud"`
	StackId Id     `json:"stack_id"`
	// The GCP project or the AWS account number, which reaches no URnetwork server.
	Account string `json:"account"`
	Region  string `json:"region"`
	// The identifiers by role: pool, provider and service account; or trust anchor, profile and role.
	Identifiers map[string]string `json:"identifiers"`
}

// What a setup sign-in starts for: the cloud and the stack it signs in to, the zero Id for a new stack.
type CloudSignInBeginArgs struct {
	Cloud   string `json:"cloud"`
	StackId Id     `json:"stack_id"`
	Region  string `json:"region,omitempty"`
}

// A setup sign-in begun: the url the person opens (GCP's sign-in, AWS's quick-create link), and when it lapses. The
// adapter's own state (a PKCE verifier, a loopback) stays in memory here and never in a reply.
type CloudSignInStart struct {
	SignInId  Id     `json:"sign_in_id"`
	Cloud     string `json:"cloud"`
	Url       string `json:"url"`
	ExpiresMs int64  `json:"expires_ms"`
	// the stack the sign-in is for, and the adapter's state
	stackId      Id
	adapterState any
	// The wizard records a provider identity before authorization, while the sign-in still owns this stack.
	recordDevice func(context.Context, *CloudCredential) error
}

// The adapter's state, set by its BeginSignIn.
func (self *CloudSignInStart) SetAdapterState(state any) {
	self.adapterState = state
}

// The state BeginSignIn set.
func (self *CloudSignInStart) AdapterState() any {
	return self.adapterState
}

// The stack the sign-in was begun for, the zero Id for a new stack.
func (self *CloudSignInStart) StackId() Id {
	return self.stackId
}

// Unreadable means a kept credential's record does not decode, so nothing reads it as this stack's.
var ErrCloudCredentialUnreadable = errors.New("the kept cloud credential does not read")

// The kept credentials of one network on this device, in its core keychain namespace.
type CloudCredentialStore struct {
	secrets SidecarSecrets
}

// A store on secrets, the core namespace of the network's keychain.
func NewCloudCredentialStore(secrets SidecarSecrets) *CloudCredentialStore {
	return &CloudCredentialStore{secrets: secrets}
}

// The record name of stackId's credential.
func cloudCredentialRecordName(stackId Id) string {
	return cloudCredentialRecordPrefix + hex.EncodeToString(stackId[:])
}

// The credential kept for stackId, nil without error where none is.
func (self *CloudCredentialStore) Get(stackId Id) (*CloudCredential, error) {
	if self == nil || self.secrets == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "this device keeps no cloud credential")
	}
	data, err := self.secrets.Get(cloudCredentialRecordName(stackId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	credential := &CloudCredential{}
	if err := json.Unmarshal(data, credential); err != nil || credential.StackId != stackId {
		return nil, ErrCloudCredentialUnreadable
	}
	return credential, nil
}

// Keeps credential as its stack's, replacing any earlier one.
func (self *CloudCredentialStore) Put(credential *CloudCredential) error {
	if self == nil || self.secrets == nil {
		return cloudRefusal(CloudCodeSignIn, "this device keeps no cloud credential")
	}
	if credential == nil || credential.StackId == (Id{}) || credential.Cloud == "" {
		return fmt.Errorf("%w: a credential names its cloud and stack", ErrCloud)
	}
	data, err := json.Marshal(credential)
	if err != nil {
		return err
	}
	return self.secrets.Put(cloudCredentialRecordName(credential.StackId), data)
}

// Drops stackId's credential. Nothing there is not an error.
func (self *CloudCredentialStore) Delete(stackId Id) error {
	if self == nil || self.secrets == nil {
		return nil
	}
	return self.secrets.Delete(cloudCredentialRecordName(stackId))
}
