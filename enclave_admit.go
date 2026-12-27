//go:build !ios_extension && !sidecar_http

// Step 7's acts on the device (DESIGN-COMPUTE §11.4, §11.7; R-ENC-6, R-ENC-11, R-CCTX-17, D-ENC-1, D-ENC-11, D-ENC-16,
// IC-3, IC-23; Appendix D's §7.5 and §7.9 rows; ENC-M14-09): the incarnation's SidecarAdmit, its client's single-use
// auth key and the bundle sealed to P. Each runs only as the effect of an approved enclave_create (kind 19) or a
// person's start, which the caller (ENC-M14-08's provisioning) holds; no MCP tool reaches it, so DESIGN §16.6's rule
// that no tool changes enrollment holds.
//
//	admit      for an agents' enclave, the sponsor's member_id beside tag:enclave and tag:enclave-<id> (their derived
//	           atoms, by id, never by name; D-ENC-11), capability bit 3 and never bit 1, a not_after of the image
//	           profile's expires, signed by this device, which must be an untagged consented device of the sponsor
//	           that is no enclave (config_signer); for the network's indexer enclave the two tags alone, no member and
//	           no bit, by an Owner's or Admin's device, the tagged sidecar it then sponsors (Q-ENC-13). Both only once
//	           the network has turned on enclaves (§11.7 step 7), else ErrEnclaveFeatureOff naming who can turn it on.
//	           Where self_admit is off an agents' admission needs an Owner's or Admin's cosign (Appendix D's §7.9 row):
//	           this device files it inside an AuthorityProposal, which the log fixes as PROPOSAL_KIND_ENCLAVE and one
//	           cosign by an Owner's, Admin's or IT admin's device completes (QD-1533; enclave_admit_cosign.go), and
//	           Admit answers its proposal_id with what the person is shown while it waits (EnclaveAdmission). Bit 4,
//	           persistent_disk, rides beside either shape where the enclave's provider gives it a data disk that
//	           outlives the incarnation, always in the person's own cloud (D-ENC-19; cloud_enclave.go)
//	auth key   POST /network/auth-keys as an AdminCommand the host runs with a one-command admin token: for agents an
//	           untagged single-use key, minted on the sponsor's live membership so the client ends with it; for the
//	           indexer a single-use key tagged with the enclave's two tags, minted on the owner of record (owner
//	           decision 700). Its duration is EnclaveSettings.AuthKeyDuration
//	bundle     the auth key, the network's genesis anchor and verified head, and the settings (the enclave's file and,
//	           for agents, the sponsor's models, compute.disclosures and approvals keys), sealed to the P step 6
//	           verified under the enclave, incarnation and SHA-256(B) (SealEnclaveProvisionBundle), and the auth key
//	           erased
//
// A device that is no config_signer, read_only, tagged, suspended or an enclave among them, refuses before it signs or
// mints anything (ErrEnclaveAdmitSigner); the keeper admits as a person's device would and holds no enclave key.
// testHookSecret sees the auth key where it is minted and where it is sealed. Safe for concurrent use: everything is
// read per call.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The admin command's route (§7.8).
const (
	enclaveAuthKeyMethod = "POST"
	enclaveAuthKeyPath   = "/network/auth-keys"
)

var (
	// This device may not admit the incarnation: it is no config_signer device of the sponsor (agents), or no Owner's
	// or Admin's (the indexer). Nothing was signed or minted.
	ErrEnclaveAdmitSigner = errors.New("enclave admission: this device may not admit the incarnation")
	// The network has not turned on the enclaves feature (§16.6), so every reader would refuse the admission. Nothing
	// was signed or minted; EnclaveFeatureOffError names who can turn it on.
	ErrEnclaveFeatureOff = errors.New("enclave admission: the network has not turned on enclaves")
	// What the admission or bundle would be made from is not of its form. Nothing was signed, minted or sealed.
	ErrEnclaveAdmitInvalid = errors.New("enclave admission: malformed")
	// api did not mint the auth key, or answered no key. Nothing was kept.
	ErrEnclaveAuthKey = errors.New("enclave admission: no auth key was minted")
)

// ErrEnclaveFeatureOff, with the Owners and Admins who can turn the feature on (§11.7 step 7).
type EnclaveFeatureOffError struct {
	OwnerAndAdminMemberIds []Id
}

// ErrEnclaveFeatureOff's words, with how many can turn the feature on.
func (self *EnclaveFeatureOffError) Error() string {
	return fmt.Sprintf("%s: %d Owners and Admins can turn it on", ErrEnclaveFeatureOff, len(self.OwnerAndAdminMemberIds))
}

// ErrEnclaveFeatureOff, so errors.Is finds it.
func (self *EnclaveFeatureOffError) Unwrap() error {
	return ErrEnclaveFeatureOff
}

// Runs one admin command with a one-command admin token bound to it (§7.8's ur-cli row) and answers api's body: the
// cli's ur-cli, or an app's network credential. It never logs the body, which holds the key.
type EnclaveAdminCommandRunner interface {
	RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error)
}

// Mints the one auth key of an indexer's incarnation, with the enclave's two tags. The server finds for itself that an Owner
// or Admin approved that enclave and let that incarnation in, so nothing but its names is sent.
type EnclaveIndexerKeyMinter interface {
	MintIndexerKey(ctx context.Context, enclaveId Id, incarnation uint64, lifetime time.Duration) (*AuthKey, error)
}

// What an admitter runs on.
type EnclaveAdmitterArgs struct {
	// The device that verified the evidence: it signs the admission as an act.
	Sidecar *Sidecar
	// The newest verified config state; an error admits nothing.
	State func() (*ConfigState, error)
	// The admin command runner for the auth key; nil mints none. One that is an EnclaveIndexerKeyMinter too mints an
	// indexer's key itself.
	AdminCommands EnclaveAdminCommandRunner
	// Nil is DefaultEnclaveSettings.
	Settings *EnclaveSettings
}

// Step 7's acts. See the file header.
type EnclaveAdmitter struct {
	args     *EnclaveAdmitterArgs
	settings *EnclaveSettings
}

// An admitter on args.
func NewEnclaveAdmitter(args *EnclaveAdmitterArgs) (*EnclaveAdmitter, error) {
	if args == nil || args.Sidecar == nil || args.State == nil {
		return nil, fmt.Errorf("%w: an admitter needs its sidecar and its state", ErrEnclaveAdmitInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultEnclaveSettings()
	}
	return &EnclaveAdmitter{args: args, settings: settings}, nil
}

// Where an act stands: the verified state, this device, B, and the sponsor B's role needs.
type enclaveAdmitPlace struct {
	state     *ConfigState
	acl       *AclState
	identity  *SidecarIdentity
	memberId  Id
	bootstrap *protocol.EnclaveBootstrap
	enclaveId Id
}

// The place for B: B parsed and of this device's network, whichever of the sponsor's devices made it, since the launch
// that made it checks which (launchPlace, D-ENC-10); the enclaves feature on, else ErrEnclaveFeatureOff naming the Owners and
// Admins; and this device a config_signer of its member, which for the indexer must be an Owner or Admin. Each refusal
// before anything is signed or minted.
func (self *EnclaveAdmitter) place(bootstrapBytes []byte) (*enclaveAdmitPlace, error) {
	bootstrap, err := ParseEnclaveBootstrap(bootstrapBytes, self.settings.Formats)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveAdmitInvalid, err)
	}
	identity := self.args.Sidecar.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if !bytes.Equal(bootstrap.GetNetworkId(), identity.NetworkId.Bytes()) {
		return nil, fmt.Errorf("%w: another network's B", ErrEnclaveAdmitInvalid)
	}
	state, err := self.args.State()
	if err != nil {
		return nil, err
	}
	if state == nil {
		return nil, fmt.Errorf("%w: no verified state", ErrEnclaveAdmitInvalid)
	}
	if !state.AuthFeatureOn(AuthFeatureEnclaves) {
		owners := []Id{}
		for _, memberId := range state.MemberIds() {
			if configRoleAdmitsMembers(state.Member(memberId).GetRole()) {
				owners = append(owners, memberId)
			}
		}
		return nil, &EnclaveFeatureOffError{OwnerAndAdminMemberIds: owners}
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	row, standing := state.standingSidecar(identity.SidecarId, state.TimeMs())
	if !standing {
		return nil, fmt.Errorf("%w: this device is not standing", ErrEnclaveAdmitSigner)
	}
	memberId, untagged := configRowMember(row)
	if !untagged || !acl.ConfigSigner(identity.SidecarId, memberId) {
		return nil, fmt.Errorf("%w: this device is no config_signer of its member", ErrEnclaveAdmitSigner)
	}
	if bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && !configRoleAdmitsMembers(state.Member(memberId).GetRole()) {
		return nil, fmt.Errorf("%w: the indexer enclave is admitted by an Owner's or Admin's device", ErrEnclaveAdmitSigner)
	}
	enclaveId, err := IdFromBytes(bootstrap.GetEnclaveId())
	if err != nil {
		return nil, fmt.Errorf("%w: enclave_id", ErrEnclaveAdmitInvalid)
	}
	return &enclaveAdmitPlace{state: state, acl: acl, identity: identity, memberId: memberId, bootstrap: bootstrap, enclaveId: enclaveId}, nil
}

// What Admit files.
type EnclaveAdmitArgs struct {
	// B as sent, which names the enclave, its incarnation, network and role.
	Bootstrap []byte
	// The incarnation's sidecar, a new id this device draws (NewId) and seals to it with the bundle, so no broker
	// chooses it; and its identity key, the whole double key, whose hash step 6 verified its evidence bound
	// (EnclavePublicKeys.identity_public_key; QD-1736).
	SidecarId         Id
	IdentityPublicKey []byte
	// The image profile's expires (§5.4, §11.11), ms since the epoch: the admission's not_after.
	ProfileExpiresMs int64
	// The act's origin and presence check: the approved kind 19's effect, or the person's start.
	Origin SidecarActOrigin
	Check  SidecarPresenceCheck
	// Capability bit 4, persistent_disk: the provider gives the incarnation a data disk that outlives it, which every
	// enclave in the person's own cloud has (D-ENC-19). Readers take it beside either shape and refuse it elsewhere.
	PersistentDisk bool
}

// The SidecarAdmit Admit files, before it is signed: what the log's enclave rules take (config_enclave.go).
func (self *EnclaveAdmitter) admission(place *enclaveAdmitPlace, args *EnclaveAdmitArgs) (*protocol.SidecarAdmit, error) {
	switch {
	case args.SidecarId == (Id{}):
		return nil, fmt.Errorf("%w: no sidecar", ErrEnclaveAdmitInvalid)
	case !configIdentityKeyValid(args.IdentityPublicKey):
		return nil, fmt.Errorf("%w: the identity key", ErrEnclaveAdmitInvalid)
	case args.ProfileExpiresMs <= place.state.TimeMs():
		return nil, fmt.Errorf("%w: the image profile has expired", ErrEnclaveAdmitInvalid)
	}
	admit := &protocol.SidecarAdmit{
		NetworkId:         place.identity.NetworkId.Bytes(),
		SidecarId:         args.SidecarId.Bytes(),
		IdentityPublicKey: bytes.Clone(args.IdentityPublicKey),
		IdentityAlg:       configIdentityAlgDouble,
		TagIds:            [][]byte{EnclaveTagAtom().Bytes(), EnclaveIdTagAtom(place.enclaveId).Bytes()},
		NotAfter:          args.ProfileExpiresMs,
	}
	if place.bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS {
		admit.MemberId = place.memberId.Bytes()
		admit.Capabilities = configCapabilityEnclave
	}
	if args.PersistentDisk {
		admit.Capabilities |= configCapabilityPersistentDisk
	}
	return admit, nil
}

// What Admit filed.
type EnclaveAdmission struct {
	// The 32-byte proposal_id of the AuthorityProposal filed where self_admit is off (PROPOSAL_KIND_ENCLAVE), which the
	// cosign of an Owner's, Admin's or IT admin's device names; nil where the SidecarAdmit went alone and took effect at
	// its own entry.
	ProposalId []byte
	// When the proposal expires with no cosign: its own header's not_after. Zero where none was filed.
	NotAfter time.Time
	// What the person is shown while the admission waits, naming the proposal and who may cosign it; empty where
	// nothing waits.
	Waiting string
}

// Files the incarnation's SidecarAdmit (§11.7 step 7), or for an agents' enclave where self_admit is off the
// AuthorityProposal carrying it, and answers what it filed. See the file header. With ErrSidecarActPending the
// admission comes back too: its statements are signed and go again with the same bytes, under the same proposal_id.
func (self *EnclaveAdmitter) Admit(ctx context.Context, args *EnclaveAdmitArgs) (*EnclaveAdmission, error) {
	if args == nil {
		return nil, fmt.Errorf("%w: no admission", ErrEnclaveAdmitInvalid)
	}
	place, err := self.place(args.Bootstrap)
	if err != nil {
		return nil, err
	}
	admit, err := self.admission(place, args)
	if err != nil {
		return nil, err
	}
	if place.bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS && !place.state.SelfAdmit() {
		return self.proposeAdmission(ctx, args, place, admit)
	}
	if err := self.args.Sidecar.runAdmissionAct(ctx, args.Origin, args.Check, place.memberId, nil, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, nil); err != nil {
		if errors.Is(err, ErrSidecarActPending) {
			return &EnclaveAdmission{}, err
		}
		return nil, err
	}
	return &EnclaveAdmission{}, nil
}

// Files admit inside an AuthorityProposal this device signs as the sponsor's config_signer device, which the log fixes
// as PROPOSAL_KIND_ENCLAVE (QD-1533), never a k of n, under the act's one presence check where the log covers it; and
// answers its proposal_id, its expiry and the words that name it while it waits for its one cosign.
func (self *EnclaveAdmitter) proposeAdmission(ctx context.Context, args *EnclaveAdmitArgs, place *enclaveAdmitPlace, admit *protocol.SidecarAdmit) (*EnclaveAdmission, error) {
	act, err := self.args.Sidecar.newAct(args.Origin)
	if err != nil {
		return nil, err
	}
	if err := act.addProposal(bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit, nil); err != nil {
		return nil, err
	}
	proposalId := act.proposalId(0)
	notAfter := time.UnixMilli(act.statements[0].notAfterMs)
	waiting, err := HoldWait(&HarnessWait{Row: "K-46", Cause: HarnessWaitApproval, Holds: HarnessWaitHoldsCall,
		On:       fmt.Sprintf("an Owner's, Admin's or IT admin's device cosigns proposal %s", hex.EncodeToString(proposalId)),
		Deadline: notAfter}, clockOrReal(self.args.Sidecar.clock).Now())
	if err != nil {
		return nil, err
	}
	admission := &EnclaveAdmission{
		ProposalId: proposalId,
		NotAfter:   notAfter,
		Waiting: fmt.Sprintf("self_admit is off: enclave %s's incarnation %s is admitted once %s, before %s",
			hex.EncodeToString(place.enclaveId.Bytes()), hex.EncodeToString(args.SidecarId.Bytes()), waiting.On,
			waiting.Deadline.UTC().Format(time.RFC3339)),
	}
	if _, err := act.Run(ctx, args.Check); err != nil {
		if errors.Is(err, ErrSidecarActPending) {
			return admission, err
		}
		return nil, err
	}
	return admission, nil
}

// The admin command MintAuthKey runs: one use, AuthKeyDuration, untagged for agents and tagged with the enclave's two
// tags for the indexer.
func (self *EnclaveAdmitter) authKeyCommand(place *enclaveAdmitPlace) (*AdminCommand, error) {
	if place.bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		return enclaveAuthKeyCommand(self.settings, &place.enclaveId)
	}
	return enclaveAuthKeyCommand(self.settings, nil)
}

// What the command asks of POST /network/auth-keys.
type enclaveAuthKeyRequest struct {
	DurationSeconds int64    `json:"duration_seconds"`
	MaxUses         int      `json:"max_uses"`
	Tags            []string `json:"tags,omitempty"`
}

// authKeyCommand's command: tagged for the indexer enclave indexerId names, untagged for nil.
func enclaveAuthKeyCommand(settings *EnclaveSettings, indexerId *Id) (*AdminCommand, error) {
	request := &enclaveAuthKeyRequest{DurationSeconds: int64(max(settings.AuthKeyDuration, 0) / time.Second), MaxUses: 1}
	if indexerId != nil {
		allTag, ownTag := EnclaveTagAtom(), EnclaveIdTagAtom(*indexerId)
		request.Tags = []string{hex.EncodeToString(allTag[:]), hex.EncodeToString(ownTag[:])}
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	command := &AdminCommand{Method: enclaveAuthKeyMethod, Path: enclaveAuthKeyPath, Body: data}
	if err := command.Validate(); err != nil {
		return nil, err
	}
	return command, nil
}

// What command asks, where it is one an incarnation's key is made by: a single use, for a whole number of seconds.
func enclaveAuthKeyRequestOf(command *AdminCommand) (*enclaveAuthKeyRequest, error) {
	if command == nil || command.Method != enclaveAuthKeyMethod || command.Path != enclaveAuthKeyPath {
		return nil, fmt.Errorf("%w: an enclave's launch runs no other admin command", ErrSidecarGateDenied)
	}
	request := &enclaveAuthKeyRequest{}
	if err := jsonv2.Unmarshal(command.Body, request, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, ErrEnclaveAuthKey
	}
	if lifetime := request.lifetime(); request.MaxUses != 1 || lifetime <= 0 || lifetime/time.Second != time.Duration(request.DurationSeconds) {
		return nil, ErrEnclaveAuthKey
	}
	return request, nil
}

// How long the key asked for lives.
func (self *enclaveAuthKeyRequest) lifetime() time.Duration {
	return time.Duration(self.DurationSeconds) * time.Second
}

// The own tag of the indexer enclave the key is asked for, false for one with any tags but an indexer's two.
func (self *enclaveAuthKeyRequest) indexerTagId() (Id, bool) {
	allTag := EnclaveTagAtom()
	if len(self.Tags) != 2 || self.Tags[0] != hex.EncodeToString(allTag[:]) {
		return Id{}, false
	}
	data, err := hex.DecodeString(self.Tags[1])
	if err != nil || hex.EncodeToString(data) != self.Tags[1] {
		return Id{}, false
	}
	tagId, err := IdFromBytes(data)
	return tagId, err == nil && tagId != (Id{}) && tagId != allTag
}

// api's answer to POST /network/auth-keys, as model.CreateAuthKeyResult writes it.
type enclaveAuthKeyResult struct {
	AuthKey string `json:"auth_key"`
	Error   *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Mints the incarnation's client's single-use auth key (§11.7 step 7, Appendix D's §7.5 row) for the enclave B names, by
// this device, under Admit's rules for who may. The caller erases it once SealBundle has sealed it.
func (self *EnclaveAdmitter) MintAuthKey(ctx context.Context, bootstrapBytes []byte) (*AuthKey, error) {
	place, err := self.place(bootstrapBytes)
	if err != nil {
		return nil, err
	}
	if self.args.AdminCommands == nil {
		return nil, fmt.Errorf("%w: no admin command runner", ErrEnclaveAuthKey)
	}
	if minter, ok := enclaveIndexerKeyMinterOf(self.args.AdminCommands); ok && place.bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER {
		authKey, err := minter.MintIndexerKey(ctx, place.enclaveId, place.bootstrap.GetIncarnation(), max(self.settings.AuthKeyDuration, 0))
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrEnclaveAuthKey, err)
		}
		testHookSecret("enclave_auth_key", []byte(authKey.Bearer()))
		return authKey, nil
	}
	command, err := self.authKeyCommand(place)
	if err != nil {
		return nil, err
	}
	answer, err := self.args.AdminCommands.RunAdminCommand(ctx, command)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEnclaveAuthKey, err)
	}
	defer clear(answer)
	result := &enclaveAuthKeyResult{}
	if err := json.Unmarshal(answer, result); err != nil {
		return nil, fmt.Errorf("%w: the answer does not parse", ErrEnclaveAuthKey)
	}
	if result.Error != nil {
		// the model's refusal names a rule, never a key
		return nil, fmt.Errorf("%w: %s", ErrEnclaveAuthKey, result.Error.Message)
	}
	authKey, err := ParseAuthKey(result.AuthKey, nil)
	result.AuthKey = ""
	if err != nil || authKey.Bundle() != nil {
		return nil, fmt.Errorf("%w: the answer holds no single bearer key", ErrEnclaveAuthKey)
	}
	testHookSecret("enclave_auth_key", []byte(authKey.Bearer()))
	return authKey, nil
}

// The runner as what mints an indexer's key, or the source that it wraps.
func enclaveIndexerKeyMinterOf(runner EnclaveAdminCommandRunner) (EnclaveIndexerKeyMinter, bool) {
	if source, ok := runner.(EnclaveProvisionSource); ok {
		return enclaveProvisionSourceAs[EnclaveIndexerKeyMinter](source)
	}
	minter, ok := runner.(EnclaveIndexerKeyMinter)
	return minter, ok
}

// What SealBundle seals.
type EnclaveSealArgs struct {
	// B as sent, and the P step 6 verified its evidence bound.
	Bootstrap             []byte
	ProvisioningPublicKey []byte
	// The incarnation's sidecar, the id Admit's admission named, which this device chose (NewId) and the incarnation
	// enrolls as.
	SidecarId Id
	// MintAuthKey's key, which SealBundle erases whatever the outcome.
	AuthKey *AuthKey
	// enclaves/<id>.json as the vault holds it, and for agents the sponsor's models, compute.disclosures and approvals
	// keys as JSON.
	EnclaveSettings []byte
	HarnessConfig   []byte
}

// The bundle sealed to P (§11.7 step 7): the auth key, the genesis anchor and the verified head this device admits at,
// and the settings, bound to the enclave, incarnation and SHA-256(B); the auth key erased whatever the outcome.
func (self *EnclaveAdmitter) SealBundle(args *EnclaveSealArgs) ([]byte, error) {
	if args == nil || args.AuthKey == nil {
		return nil, fmt.Errorf("%w: no auth key", ErrEnclaveAdmitInvalid)
	}
	defer args.AuthKey.Erase()
	place, err := self.place(args.Bootstrap)
	if err != nil {
		return nil, err
	}
	if args.AuthKey.Bearer() == "" {
		return nil, fmt.Errorf("%w: an erased auth key", ErrEnclaveAdmitInvalid)
	}
	if args.SidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: no sidecar", ErrEnclaveAdmitInvalid)
	}
	if place.bootstrap.GetRole() == protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER && len(args.HarnessConfig) != 0 {
		return nil, fmt.Errorf("%w: the indexer enclave runs no agents and takes no harness config", ErrEnclaveAdmitInvalid)
	}
	binding, err := NewEnclaveBundleBinding(place.bootstrap, args.Bootstrap)
	if err != nil {
		return nil, err
	}
	genesisChain := place.state.genesisChain
	bundle := &protocol.EnclaveProvisionBundle{
		AuthKey:         args.AuthKey.Bearer(),
		GenesisSha256:   bytes.Clone(genesisChain[:]),
		Head:            place.state.Pin(),
		EnclaveSettings: bytes.Clone(args.EnclaveSettings),
		HarnessConfig:   bytes.Clone(args.HarnessConfig),
		SidecarId:       args.SidecarId.Bytes(),
	}
	sealed, err := SealEnclaveProvisionBundle(args.ProvisioningPublicKey, bundle, binding, self.settings.Formats)
	bundle.AuthKey = ""
	return sealed, err
}
