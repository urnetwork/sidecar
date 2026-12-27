//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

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
	"net/url"
	"slices"
	"strings"
)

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

// A setup sign-in starts with a cloud for a new stack, or the existing stack's id. On an existing stack
// the member's record supplies the cloud and region. Any supplied values must agree (QD-2042).
type CloudSignInBeginArgs struct {
	Cloud   string `json:"cloud,omitempty"`
	StackId Id     `json:"stack_id"`
	Region  string `json:"region,omitempty"`
	// The member's own record of the existing stack, which the wizard reads and no caller sets; nil for a new stack.
	record *CloudStackRecord
}

// What an existing stack's sign-in was opened for. A second device signs in as itself, against the same
// member's current stack. No VM status authority or creator authority follows from this read.
type cloudSignInScope struct {
	sidecarId Id
	vaultId   Id
	memberId  Id
	creatorId Id
	cloud     string
	region    string
	kind      string
	account   string
	// Only a device that counts no longer named the stack (CloudStackClaim), at this account. The person says where to
	// look, and the sign-in adds nothing to the stack.
	claimed        bool
	claimedAccount string
	// The stack's making was cut off, and nothing says how much of it stands. The sign-in only lets a delete, or its
	// creator's next run, act there.
	planned bool
}

// Whether an open sign-in for self is still one for what current reads now.
func (self *cloudSignInScope) stands(current *cloudSignInScope) bool {
	if !self.claimed || !current.claimed {
		return *self == *current
	}
	return self.sidecarId == current.sidecarId && self.vaultId == current.vaultId && self.memberId == current.memberId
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
	scope        *cloudSignInScope
	current      func(context.Context) error
}

// Checks the existing resource and device again after a wait, before using the sign-in's authority.
func (self *CloudSignInStart) checkScope(ctx context.Context) error {
	if self.current != nil {
		return self.current(ctx)
	}
	return ctx.Err()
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

// What the way back to a page (CloudSettings.BrowserReturnUrl) carries for this sign-in alone, by which the page there
// finds the one that waits: the state that Google hands back, or the name of the stack that AWS made. "" for none.
func (self *CloudSignInStart) ReturnKey() string {
	switch {
	case self.Cloud == CloudGcp:
		if opened, err := url.Parse(self.Url); err == nil {
			return opened.Query().Get("state")
		}
	case self.Cloud == CloudAws && self.stackId != (Id{}):
		return cloudAwsStackName(self.stackId)
	}
	return ""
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

// The stacks this device has credentials for in this network, ordered by id. Only the keychain's names are read.
func (self *CloudCredentialStore) StackIds() ([]Id, error) {
	if self == nil || self.secrets == nil {
		return nil, cloudRefusal(CloudCodeSignIn, "this device keeps no cloud credential")
	}
	names, err := self.secrets.List(cloudCredentialRecordPrefix)
	if err != nil {
		return nil, err
	}
	names = slices.Clone(names)
	slices.Sort(names)
	ids := make([]Id, 0, len(names))
	for _, name := range slices.Compact(names) {
		suffix, ok := strings.CutPrefix(name, cloudCredentialRecordPrefix)
		var id Id
		if !ok || len(suffix) != hex.EncodedLen(len(id)) {
			return nil, ErrCloudCredentialUnreadable
		}
		if _, err := hex.Decode(id[:], []byte(suffix)); err != nil || id == (Id{}) || cloudCredentialRecordName(id) != name {
			return nil, ErrCloudCredentialUnreadable
		}
		ids = append(ids, id)
	}
	return ids, nil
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
