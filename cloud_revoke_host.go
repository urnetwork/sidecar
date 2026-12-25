//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The enrolled device's cloud revocation host (QD-2055). Preview reads the member vault and private keychain.
// Provider checks and removals belong only to a confirmed landing or retry. A receipt keeps a digest, never
// a credential, a stack record, a provider reply or a token.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The device and provider selection that own these effects.
type cloudRevokeHost struct {
	wizard     *CloudWizard
	enrollment deviceCloudEnrollment
	stateLock  sync.Mutex
	signIns    uint64
	refusals   map[CloudRevokeAttempt]cloudCredentialRefusal
}

// Supplies the native implementation even after restart before the first setup screen opens.
func init() {
	prepareCloudRevokeHost = prepareEnrolledCloudRevokeHost
}

// Reuses an installed selection, including the host's hardware signer. Building adapters opens no sign-in.
func prepareEnrolledCloudRevokeHost(sidecar *Sidecar, enrollment deviceCloudEnrollment) {
	if effects, _, known := sidecar.cloudRevokeEffects(enrollment); effects != nil || known {
		return
	}
	adapters := map[string]CloudAdapter{}
	if aws, err := sidecar.NewCloudAwsAdapterOn(nil); err == nil {
		adapters[CloudAws] = aws
	}
	if gcp, err := sidecar.NewCloudGcpAdapterOn(nil); err == nil {
		adapters[CloudGcp] = gcp
	}
	wizard, err := sidecar.newEnrolledCloudWizard(&CloudWizardHostArgs{Adapters: adapters})
	if err == nil {
		sidecar.installCloudRevokeHost(wizard, enrollment, true)
	}
}

// Registers the cloud operations without changing the installed local commit and tracking callbacks.
func (self *Sidecar) installCloudRevokeHost(wizard *CloudWizard, enrollment deviceCloudEnrollment, initial bool) {
	if enrollment.identity == nil || !enrollment.matches(self.cloudRevokeEnrollment()) {
		return
	}
	plans := &self.revokePlans
	plans.stateLock.Lock()
	defer plans.stateLock.Unlock()
	if initial && enrollment.sameSelection(plans.hostEnrollment) {
		return
	}
	plans.cloudHost = &cloudRevokeHost{wizard: wizard, enrollment: enrollment}
	plans.hostEnrollment = enrollment
	if _, explicit := plans.effects.(SidecarCloudRevokeEffects); !explicit {
		plans.effectsVersion++
	}
}

// A provider verifies the identity by its stack-scoped name and the full certificate fingerprint.
type cloudIdentityChecker interface {
	CloudAdapter
	cloudIdentityPresent(ctx context.Context, stack *CloudStackResources, digest string) (bool, error)
}

// A complete listing is required independently of the credentials this device still holds.
type cloudStackInventory interface {
	cloudStackIds(ctx context.Context) ([]Id, error)
}

// Reads the authenticated directory. Never treats an unavailable holder or an unrecognized file as an empty vault.
func (self *cloudVaultStackStore) cloudStackIds(ctx context.Context) ([]Id, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	vault, ok := place.vault.(interface {
		List(context.Context, *EvsReadArgs) (*EvsListing, error)
	})
	if !ok {
		return nil, ErrCloudStackUnreadable
	}
	directory := strings.TrimSuffix(cloudStackDirectory, "/")
	listing, err := vault.List(ctx, &EvsReadArgs{Path: directory, Fresh: true, NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	if listing == nil || listing.Offline != nil || listing.Path != directory {
		return nil, ErrCloudStackUnreadable
	}
	ids := make([]Id, 0, len(listing.Entries))
	for _, entry := range listing.Entries {
		if entry == nil || entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE {
			return nil, ErrCloudStackUnreadable
		}
		name := string(entry.Name)
		var id Id
		encoded, ok := strings.CutSuffix(name, ".json")
		if !ok || len(encoded) != hex.EncodedLen(len(id)) {
			return nil, ErrCloudStackUnreadable
		}
		if _, err := hex.Decode(id[:], []byte(encoded)); err != nil || id == (Id{}) || CloudStackPath(id) != cloudStackDirectory+name {
			return nil, ErrCloudStackUnreadable
		}
		ids = append(ids, id)
	}
	return ids, ctx.Err()
}

// A missing credential is actionable only for a verified stack. A credential for an unlisted stack is unresolved.
func (self *cloudRevokeHost) stacks(ctx context.Context) ([]Id, error) {
	args := self.wizard.args
	store, ok := args.Stacks.(cloudStackInventory)
	if !ok || args.Credentials == nil || args.Credentials.secrets == nil {
		return nil, ErrCloudStackUnreadable
	}
	ids, err := store.cloudStackIds(ctx)
	if err != nil {
		return nil, err
	}
	names, err := args.Credentials.secrets.List(cloudCredentialRecordPrefix)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(ids, func(a, b Id) int { return bytes.Compare(a[:], b[:]) })
	matched := 0
	for i, id := range ids {
		if id == (Id{}) || i > 0 && id == ids[i-1] {
			return nil, ErrCloudStackUnreadable
		}
		if matched < len(names) && names[matched] == cloudCredentialRecordName(id) {
			matched++
		}
	}
	if matched != len(names) {
		return nil, ErrCloudStackUnreadable
	}
	return ids, ctx.Err()
}

// An untouched device with a verified empty member directory has no cloud item in the preview.
func (self *cloudRevokeHost) cloudInventoryEmpty(ctx context.Context) bool {
	ids, err := self.stacks(ctx)
	return err == nil && len(ids) == 0 && self.current()
}

// Whether the device and the host selected for it remain current.
func (self *cloudRevokeHost) current() bool {
	sidecar := self.wizard.args.Sidecar
	effects, _, _ := sidecar.cloudRevokeEffects(self.enrollment)
	return effects == self && self.enrollment.matches(sidecar.cloudRevokeEnrollment())
}

// A public stack and its local credential, the log positions of the recorded devices and exactly what must go.
// The credential contains only identifiers. All fields except adapter participate in the digest.
type cloudRemovalStack struct {
	Record      *CloudStackRecord
	Credential  *CloudCredential
	VaultId     Id
	Version     uint64
	Revocations []uint64
	Own         string
	Remove      []string
	adapter     cloudIdentityChecker
}

// The receipt's complete input. The pin binds the current standing log, including all other admitted devices.
type cloudRemovalInventory struct {
	Attempt     CloudRevokeAttempt
	MemberId    Id
	SignerId    Id
	ClientId    Id
	Generation  int64
	IdentityKey []byte
	ClientKey   []byte
	Pin         *bridge.AuthPin
	Stacks      []*cloudRemovalStack
	// These transient checks do not enter the durable receipt.
	missing bool
	scope   deviceCloudRevokeScope
	signIns uint64
}

// Reads a fresh record and the credential that can act on precisely that account and stack.
func (self *cloudRevokeHost) stack(ctx context.Context, id Id, authority SidecarAuthority, memberId Id) (*cloudRemovalStack, error) {
	args := self.wizard.args
	var read *CloudStackRead
	var err error
	if vault, ok := args.Stacks.(*cloudVaultStackStore); ok {
		place, err := vault.place()
		if err != nil || place.memberId != memberId || place.sidecarId != self.enrollment.identity.SidecarId {
			return nil, ErrCloudStackUnreadable
		}
		current, err := vault.read(ctx, id, true)
		if err != nil || current == nil || place.vaultId != current.vaultId {
			return nil, ErrCloudStackUnreadable
		}
		read = current
	} else {
		read, err = args.Stacks.Read(ctx, id)
	}
	if err != nil {
		return nil, err
	}
	if read == nil || read.StackId != id || read.Record == nil || read.Record.check(id, self.wizard.settings) != nil {
		return nil, ErrCloudStackUnreadable
	}
	record := read.Record
	resources := record.Resources
	if resources == nil || resources.Account == "" || resources.Region == "" || record.Region != resources.Region || record.Cloud != resources.Cloud || len(resources.Names) == 0 {
		return nil, ErrCloudStackUnreadable
	}
	credential, err := args.Credentials.Get(id)
	if err != nil || credential != nil && (credential.Cloud != record.Cloud || credential.Region != resources.Region || credential.Account != resources.Account || len(credential.Identifiers) == 0) {
		return nil, ErrCloudStackUnreadable
	}
	adapter, _, err := self.wizard.adapter(record.Cloud)
	if err != nil {
		return nil, err
	}
	if gcp, ok := adapter.(*CloudGcpAdapter); ok {
		if _, err := gcp.stackOf(resources); err != nil || credential != nil && !cloudGcpSameStack(id, resources.Names, credential.Identifiers) {
			return nil, ErrCloudStackUnreadable
		}
	}
	checker, ok := adapter.(cloudIdentityChecker)
	if !ok {
		return nil, ErrCloudStackUnreadable
	}
	stack := &cloudRemovalStack{Record: record, Credential: credential, VaultId: read.vaultId, Version: read.base, adapter: checker}
	// Read the public certificate directly. A preview must never ask a hardware key to sign.
	own := ""
	if credential != nil {
		_, name := cloudKeyRecordNames(id)
		cert, err := args.Credentials.secrets.Get(name)
		if err != nil || len(cert) == 0 {
			return nil, ErrCloudStackUnreadable
		}
		sum := sha256.Sum256(cert)
		own = hex.EncodeToString(sum[:])
		stack.Own = own
	}
	found := false
	digests := map[string]bool{}
	for _, device := range record.Devices {
		digest := device.CertificateSha256
		if !cloudCertificateDigest(digest) || digests[digest] || device.SidecarId == (Id{}) {
			return nil, ErrCloudStackUnreadable
		}
		digests[digest] = true
		admission := authority.Admission(device.SidecarId)
		if admission == nil || admission.Row == nil || !bytes.Equal(admission.Row.GetSidecarId(), device.SidecarId.Bytes()) || admission.MemberId != memberId || len(admission.TagIds) != 0 {
			return nil, ErrCloudStackUnreadable
		}
		if !bytes.Equal(admission.Row.GetMemberId(), memberId.Bytes()) {
			return nil, ErrCloudStackUnreadable
		}
		position := admission.Row.GetRevokedAt()
		stack.Revocations = append(stack.Revocations, position)
		if digest == own {
			if device.SidecarId != self.enrollment.identity.SidecarId || position != 0 {
				return nil, ErrCloudStackUnreadable
			}
			found = true
		}
		if position != 0 {
			stack.Remove = append(stack.Remove, digest)
		}
	}
	if len(digests) == 0 || credential != nil && !found {
		return nil, ErrCloudStackUnreadable
	}
	if record.Cloud == CloudAws {
		if err := cloudAwsCheckAnchorNames(record, credential, own); err != nil {
			return nil, err
		}
	}
	return stack, ctx.Err()
}

// Only the canonical lower-case SHA-256 spelling names an identity.
func cloudCertificateDigest(digest string) bool {
	if len(digest) != hex.EncodedLen(sha256.Size) {
		return false
	}
	decoded, err := hex.DecodeString(digest)
	return err == nil && hex.EncodeToString(decoded) == digest
}

// Derives a receipt only with a verified live signer and revocation on a stable log. Never contacts the provider.
func (self *cloudRevokeHost) inventory(ctx context.Context, attempt CloudRevokeAttempt) (*cloudRemovalInventory, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	sidecar := self.wizard.args.Sidecar
	if ctx.Err() != nil || !self.current() || attempt.NetworkId != self.enrollment.identity.NetworkId {
		return nil, zero, ErrCloudStackUnreadable
	}
	identity, authority, scope, err := sidecar.deviceRevokeState()
	if err != nil || !scope.enrollment.matches(self.enrollment) {
		return nil, zero, ErrCloudStackUnreadable
	}
	signer := authority.Admission(identity.SidecarId)
	pin := authority.Pin()
	if pin == nil || len(pin.GetChain()) != sha256.Size || signer == nil || signer.MemberId == (Id{}) || len(signer.TagIds) != 0 {
		return nil, zero, ErrCloudStackUnreadable
	}
	cloud := deviceCloudRevoke{scope: scope, targetId: attempt.SidecarId, memberId: signer.MemberId, revokedAt: attempt.RevokedAt}
	if original, ok := ctx.Value(cloudRevokeScopeKey{}).(deviceCloudRevoke); ok {
		if !scope.matches(original.scope) || original.memberId != signer.MemberId || original.attempt() != attempt {
			return nil, zero, ErrCloudStackUnreadable
		}
		cloud.standingRetry = original.standingRetry
	}
	if !sidecar.cloudRevokeVerified(ctx, cloud, nil) {
		return nil, zero, ErrCloudStackUnreadable
	}
	ids, err := self.stacks(ctx)
	if err != nil {
		return nil, zero, err
	}
	inventory := &cloudRemovalInventory{scope: scope, signIns: self.signInCount(), Attempt: attempt, MemberId: signer.MemberId, SignerId: identity.SidecarId, ClientId: identity.ClientId, Generation: identity.Generation, IdentityKey: identity.IdentityPublicKey, ClientKey: identity.ClientPublicKey, Pin: pin}
	for _, id := range ids {
		stack, err := self.stack(ctx, id, authority, signer.MemberId)
		if err != nil {
			return nil, zero, err
		}
		for _, position := range stack.Revocations {
			if position > pin.GetVersion() {
				return nil, zero, ErrCloudStackUnreadable
			}
		}
		if stack.Credential == nil {
			inventory.missing = true
		}
		inventory.Stacks = append(inventory.Stacks, stack)
	}
	current, err := self.stacks(ctx)
	if err != nil || inventory.signIns != self.signInCount() || !slices.Equal(current, ids) || ctx.Err() != nil || !self.current() || !proto.Equal(authority.Pin(), pin) || !sidecar.cloudRevokeVerified(ctx, cloud, nil) {
		return nil, zero, ErrCloudStackUnreadable
	}
	encoded, err := json.Marshal(inventory)
	if err != nil {
		return nil, zero, err
	}
	return inventory, sha256.Sum256(encoded), nil
}

// One private receipt per target in the current network's core keychain namespace.
func cloudRemovalReceiptName(attempt CloudRevokeAttempt) string {
	return "cloud_revocation/" + hex.EncodeToString(attempt.SidecarId[:])
}

// Reads only a matching complete receipt. An older scope, a missing record or an unreadable vault never confirms.
func (self *cloudRevokeHost) ConfirmedCloudRevocation(ctx context.Context, attempt CloudRevokeAttempt) (CloudRevokeAttempt, error) {
	saved, err := self.wizard.args.Credentials.secrets.Get(cloudRemovalReceiptName(attempt))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return CloudRevokeAttempt{}, nil
	}
	if err != nil {
		return CloudRevokeAttempt{}, err
	}
	inventory, digest, err := self.inventory(ctx, attempt)
	if err != nil || inventory.missing || !bytes.Equal(saved, digest[:]) || ctx.Err() != nil {
		return CloudRevokeAttempt{}, err
	}
	return attempt, nil
}

// The only credential refusal shown by cleanup or an explicit reauthorization. Opening the browser requires a person.
func cloudSignInAgain() error {
	return cloudRefusal(CloudCodeSignIn, "sign in to the cloud on this device and retry")
}

// Ordinary VM operations retain their existing CLOUD_ACCESS_REMOVED code.
func cloudReauthorizationError(err error) error {
	if CloudErrorCode(err) == CloudCodeAccessRemoved {
		return cloudSignInAgain()
	}
	return err
}

// Provider errors are private. A lost response may be reconciled only by a new verified lookup of the same identity.
func cloudRemovalError(err error) error {
	switch CloudErrorCode(err) {
	case CloudCodeAccessRemoved, CloudCodeSignIn:
		return cloudSignInAgain()
	default:
		return cloudRefusal(CloudCodeConflict, "cloud access removal could not be verified")
	}
}

// Removes each recorded revoked identity and known orphan under the verified user's existing rights. An unchanged
// scope is required before the next provider operation and before writing any receipt.
func (self *cloudRevokeHost) RevokeCloudAccess(ctx context.Context, attempt CloudRevokeAttempt) error {
	inventory, digest, err := self.inventory(ctx, attempt)
	if err != nil {
		return cloudRemovalError(err)
	}
	if inventory.missing {
		return cloudSignInAgain()
	}
	current := func() bool {
		next, now, err := self.inventory(ctx, attempt)
		return err == nil && now == digest && next.signIns == inventory.signIns && next.scope.matches(inventory.scope) && ctx.Err() == nil
	}
	failure := func(err error) error {
		if CloudErrorCode(err) == CloudCodeSignIn || CloudErrorCode(err) == CloudCodeAccessRemoved {
			if current() {
				self.rememberRefusal(inventory, digest)
			}
		}
		return cloudRemovalError(err)
	}
	for _, stack := range inventory.Stacks {
		// Check that the caller's credential still works, even on a stack where no recorded identity needs removal.
		if !current() {
			return ErrCloudStackUnreadable
		}
		own, err := stack.adapter.cloudIdentityPresent(ctx, stack.Record.Resources, stack.Own)
		if err != nil {
			return failure(err)
		}
		if !own {
			return failure(cloudSignInAgain())
		}
		for _, certificate := range stack.Remove {
			if !current() {
				return ErrCloudStackUnreadable
			}
			present, err := stack.adapter.cloudIdentityPresent(ctx, stack.Record.Resources, certificate)
			if err != nil {
				return failure(err)
			}
			if !present {
				continue
			}
			if !current() {
				return ErrCloudStackUnreadable
			}
			copy := cloneCloudStackRecord(stack.Record)
			err = stack.adapter.RemoveIdentity(ctx, copy.Resources, certificate)
			if CloudErrorCode(err) == CloudCodeAccessRemoved || CloudErrorCode(err) == CloudCodeSignIn {
				return failure(err)
			}
			if !current() {
				return ErrCloudStackUnreadable
			}
			present, err = stack.adapter.cloudIdentityPresent(ctx, stack.Record.Resources, certificate)
			if err != nil || present {
				return failure(err)
			}
		}
	}
	if !current() {
		return ErrCloudStackUnreadable
	}
	if len(inventory.Stacks) == 0 {
		return nil
	}
	secrets := self.wizard.args.Credentials.secrets
	name := cloudRemovalReceiptName(attempt)
	if err := secrets.Put(name, digest[:]); err != nil {
		return err
	}
	if !current() {
		if saved, err := secrets.Get(name); err == nil && bytes.Equal(saved, digest[:]) {
			if err := secrets.Delete(name); err != nil {
				return err
			}
		}
		return ErrCloudStackUnreadable
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.refusals, attempt)
	return nil
}
