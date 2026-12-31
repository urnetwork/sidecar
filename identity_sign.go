// Sidecar.Sign (§5.4, §6.9, D-CORE-6): the identity key signs every statement the server stores or verifies, and every
// approval, a presence decision with a presence key's countersignature beside it, since a presence key never signs
// alone (§16.6; D-MCP-43). Sign builds §6.9's typed Signed with signer_id the sidecar_id, and takes only a (purpose,
// type) pair the identity key signs, so no caller can sign one type's body under another's purpose or a body the
// identity key is not the signer of.
//
// The ClientKey signs only the binding and §7.4's DPoP proofs (D-CORE-6), so nothing here reaches it: Sign reads
// the identity seed alone, and the binding's purposes are refused, since NewSidecarIdentityBinding signs those with
// both keys at once. Agent subkeys sign only sealed provenance (identity_agent.go's SignProvenance), so an agent id
// here selects no key: the identity key signs every statement whatever agent it names, and agent ids stay off the server
// (D-CORE-6).
//
// Nothing here names a connect type, so it builds on every leg.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Sign refused the purpose or the type before reading any key: the identity key signs no such statement. The
// error names the type's number and the purpose it expects, never the body.
var ErrSidecarSignRefused = errors.New("sign refused")

// The purpose the identity key signs signedType under, from signed.proto's registry (§6.11), and false for a type
// the identity key never signs: SIGNED_TYPE_NONE and unknown values, a socket ticket (a sockets service key's), a
// ShareCert (its ShareKey's) and the binding (NewSidecarIdentityBinding's, with the ClientKey). A type an area adds
// to signed.proto joins here with the purpose its format names.
func sidecarIdentitySignedPurpose(signedType bridge.SignedType) (string, bool) {
	switch signedType {
	case bridge.SignedType_SIGNED_SOCKET_REGISTRATION:
		return "socket-registration", true
	case bridge.SignedType_SIGNED_PAIRED_REACH:
		// what a paired device's stream answers, for the asker's VPN component (pairing_statement.go)
		return pairedReachPurpose, true
	case bridge.SignedType_SIGNED_PAIRED_SSH_KEY:
		return pairedSshKeyPurpose, true

	case bridge.SignedType_SIGNED_GRANT_ACTIVATE, bridge.SignedType_SIGNED_GRANT_REVOKE, bridge.SignedType_SIGNED_SUSPEND,
		bridge.SignedType_SIGNED_UNSUSPEND, bridge.SignedType_SIGNED_EVS_SHARE, bridge.SignedType_SIGNED_OWNER_CONFIRM,
		bridge.SignedType_SIGNED_REPO_CREATE, bridge.SignedType_SIGNED_REPO_ADMIN, bridge.SignedType_SIGNED_REPO_GRANT,
		bridge.SignedType_SIGNED_REPO_REVOKE, bridge.SignedType_SIGNED_REPO_DELETE, bridge.SignedType_SIGNED_REPO_RESTORE,
		bridge.SignedType_SIGNED_REPO_VERSIONING, bridge.SignedType_SIGNED_REPO_PREFIX_RULES, bridge.SignedType_SIGNED_APPROVAL_DELIVERY:
		return bridge.SignedPurposeAcl, true
	case bridge.SignedType_SIGNED_AUDIT_OPT_IN, bridge.SignedType_SIGNED_AUDIT_OPT_OUT:
		return bridge.SignedPurposeAuthority, true

	case bridge.SignedType_SIGNED_GENESIS, bridge.SignedType_SIGNED_ADMIN_SET, bridge.SignedType_SIGNED_MEMBER_ADMIT,
		bridge.SignedType_SIGNED_MEMBER_REVOKE, bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		bridge.SignedType_SIGNED_ADMISSION_CONFIRM, bridge.SignedType_SIGNED_SPONSOR_SET, bridge.SignedType_SIGNED_INDEXER_SET,
		bridge.SignedType_SIGNED_RECOVERY_BIND, bridge.SignedType_SIGNED_RECOVERY_REBIND, bridge.SignedType_SIGNED_KEY_REGISTER,
		bridge.SignedType_SIGNED_KEY_REVOKE, bridge.SignedType_SIGNED_DELEGATION, bridge.SignedType_SIGNED_DELEGATION_REVOKE,
		bridge.SignedType_SIGNED_SERVICE_SETTINGS, bridge.SignedType_SIGNED_VERSIONING_RULES,
		bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, bridge.SignedType_SIGNED_AUTHORITY_COSIGN,
		bridge.SignedType_SIGNED_RECOVERY_VETO, bridge.SignedType_SIGNED_PROJECTION_HEADER, bridge.SignedType_SIGNED_ROLE_RIGHTS,
		bridge.SignedType_SIGNED_ROLE_FOLLOW, bridge.SignedType_SIGNED_ROLE_LEAVE:
		return bridge.SignedPurposeAuthority, true

	case bridge.SignedType_SIGNED_GEN_ROTATE:
		return "gen-rotate", true
	case bridge.SignedType_SIGNED_READER_KEY:
		return "reader-key", true
	case bridge.SignedType_SIGNED_READER_WRAP, bridge.SignedType_SIGNED_DELEGATION_WRAP:
		return "reader-wrap", true
	case bridge.SignedType_SIGNED_GROUP_FORM:
		return "group-form", true

	case bridge.SignedType_SIGNED_EVS_PUSH:
		return "evs-push", true
	case bridge.SignedType_SIGNED_EVS_RESEED:
		return "evs-reseed", true
	case bridge.SignedType_SIGNED_EVS_PATH_MAP:
		return "evs-path-epoch", true
	case bridge.SignedType_SIGNED_EVS_IMPORT:
		return "evs-import", true
	case bridge.SignedType_SIGNED_EVS_MOVED:
		// a merged repo's boundary per ref, by a repo admin in the destination (11.13.1's boundary row)
		return "evs-moved", true
	case bridge.SignedType_SIGNED_EVS_STORE_MANIFEST:
		// a store export's manifest, by the exporting device (11.13.1's export)
		return "store-export", true

	case bridge.SignedType_SIGNED_TLS_KEY_ATTESTATION:
		return TlsKeyAttestationPurpose, true
	case bridge.SignedType_SIGNED_TLS_EDGE_LOGIN:
		// TlsEdgeLoginPurpose, which tls_members_device.go holds off this file's legs
		return "edge-login", true
	case bridge.SignedType_SIGNED_TLS_LINK:
		// TlsLinkPurpose, which tls_link.go holds off this file's legs
		return "tls-link", true
	case bridge.SignedType_SIGNED_SMTP_OUTBOX:
		// SmtpOutboxPurpose, which smtp_outbox.go holds off this file's legs
		return "smtp-outbox", true
	case bridge.SignedType_SIGNED_MEMBER_ACT:
		// MemberActPurpose, which identity_member_act.go holds off this file's legs
		return "member-act", true
	case bridge.SignedType_SIGNED_MAIL_BURNED:
		// MailBurnedPurpose, which mail_burned.go holds off this file's legs
		return "mail-burned", true

	case bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedType_SIGNED_RETENTION_POLICY:
		return "record-entry", true
	case bridge.SignedType_SIGNED_APPROVAL_DECISION, bridge.SignedType_SIGNED_APPROVAL_CANCEL:
		return "approval", true
	case bridge.SignedType_SIGNED_ATTACH_ORIGIN:
		// HarnessAttachOriginPurpose, which harness_origin.go holds off this file's legs (DESIGN-COMPUTE §7.10, §12.5)
		return "attach-origin", true
	case bridge.SignedType_SIGNED_ENCLAVE_SETUP:
		// EnclaveSetupStatementPurpose, which enclave_formats.go holds off this file's legs (DESIGN-COMPUTE §11.7): an
		// indexer incarnation's sponsor's word for what its device installed over SSH
		return "enclave-setup", true
	case bridge.SignedType_SIGNED_DISCLOSURE_ACK:
		// ComputeDisclosureAckPurpose, which disclosure_network.go holds off this file's legs (DESIGN-COMPUTE §2.8): an
		// Owner's or Admin's acknowledgment of a disclosure for the network
		return "disclosure-ack", true
	case bridge.SignedType_SIGNED_DIRECTORY_CARD, bridge.SignedType_SIGNED_DIRECTORY_REPO:
		return "directory", true

	case bridge.SignedType_SIGNED_BRIDGE_BLOCK, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, bridge.SignedType_SIGNED_BRIDGE_ROUTE,
		bridge.SignedType_SIGNED_BRIDGE_MAP, bridge.SignedType_SIGNED_BRIDGE_EGRESS, bridge.SignedType_SIGNED_BRIDGE_ALIAS,
		bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, bridge.SignedType_SIGNED_SHARE_STATEMENT:
		return bridge.SignedPurposeBridge, true
	case bridge.SignedType_SIGNED_WINDOW_DELEGATION:
		return "window-delegation", true
	}
	return "", false
}

// The local domain for one authorization under verified presence.
const humanInputPurpose = "human-input"

// What an Owner's device signs, inside the person's confirmed act alone, so that a restarted enclave opens the disk that
// holds the network's storage (enclave_store_reopen.go).
const enclaveStoreReopenPurpose = "enclave-store-reopen"

// The purpose of an IndexerSet that is told to our servers alone (storage_holder_api.go), no purpose of the log's.
const storageHolderPurpose = "storage-holder"

// §6.9's Signed over body, as signedType under purpose, by this sidecar's identity key, signer_id its sidecar_id and
// key_id empty: the double signature, Ed25519 and ML-DSA-65, 3,373 bytes, its ML-DSA half hedged, so two signings of
// one body differ and each verifies (owner decision 821). Refuses, before reading any key, a pair the identity key
// does not sign (ErrSidecarSignRefused) and, on a read_only device, a statement verifiers refuse from one
// (ErrSidecarSignReadOnly); on every device, an admission its member could never use as its own
// (identity_first_device.go); on a device recovering by code, anything but its ReaderKey and its sign-out until its
// recovery anchor passes (ErrSidecarRecoveryUnanchored); on a removed device, anything but the manifest of an export of
// the storage it still keeps (owner decision 1655); answers a clean error wrapping ErrSidecarStoreLocked while
// Locked, and ErrSidecarNoIdentity before enrollment. agentId is the caller's provenance label (source =
// agent_asserted, §5.5) and selects no key: an agent's subkey signs only sealed provenance (SignProvenance), never a
// statement, so the identity key signs whatever it names. body is copied.
func (self *Sidecar) Sign(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) {
	if purpose == storageHolderPurpose {
		// signStorageHolder's alone
		return nil, fmt.Errorf("%w: no caller's purpose", ErrSidecarSignRefused)
	}
	return self.signIdentityStatement(purpose, signedType, body, agentId, false)
}

// A private confirmation is signable only after this device has verified
// the live presence key over the same statement (QD-2000).
func (self *Sidecar) signIdentityStatement(purpose string, signedType bridge.SignedType, body []byte, agentId *Id, presenceVerified bool) (*bridge.Signed, error) {
	expectedPurpose, ok := sidecarIdentitySignedPurpose(signedType)
	if presenceVerified && signedType == bridge.SignedType_SIGNED_HUMAN_INPUT {
		expectedPurpose, ok = humanInputPurpose, true
	}
	if presenceVerified && signedType == bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN {
		expectedPurpose, ok = enclaveStoreReopenPurpose, true
	}
	if purpose == storageHolderPurpose && signedType == bridge.SignedType_SIGNED_INDEXER_SET {
		// told to our servers, and no statement of the log (storage_holder_api.go)
		expectedPurpose, ok = storageHolderPurpose, true
	}
	if !ok {
		return nil, fmt.Errorf("%w: the identity key signs no type %#x", ErrSidecarSignRefused, int32(signedType))
	}
	if purpose != expectedPurpose {
		return nil, fmt.Errorf("%w: type %#x is signed under purpose %s", ErrSidecarSignRefused, int32(signedType), expectedPurpose)
	}
	// a read_only device's courtesy refusal of what every verifier refuses from it (identity_readonly.go)
	if err := self.checkReadOnlySign(signedType, body); err != nil {
		return nil, err
	}
	// an admission that would leave its member a device no one can consent (identity_first_device.go)
	if err := self.checkFirstDeviceSign(signedType, body); err != nil {
		return nil, err
	}
	// a set of roles an earlier signature would leave open, or that could lock the admins out (identity_admin_set_sign.go)
	if err := self.checkAdminSetSign(signedType, body); err != nil {
		return nil, err
	}
	// what would make or remove an Owner, or concern billing, without an Owner's signature (config_owner.go)
	if err := self.checkOwnerSign(signedType, body); err != nil {
		return nil, err
	}
	var state SidecarState
	var secrets SidecarSecrets
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		state = self.lifecycle.state
		secrets = self.coreSecrets
	}()
	switch state {
	case SidecarStateLocked:
		return nil, fmt.Errorf("sign: %w", ErrSidecarStoreLocked)
	case SidecarStateRevoked:
		if signedType != bridge.SignedType_SIGNED_EVS_STORE_MANIFEST {
			return nil, fmt.Errorf("%w: this sidecar is revoked", ErrSidecarSignRefused)
		}
		// an export of what it still keeps is no act in the network it was removed from
	}
	if secrets == nil {
		return nil, fmt.Errorf("sign: %w", ErrSidecarNoIdentity)
	}
	// a code-only recovery acts only once its anchor passes (identity_recover.go)
	if err := self.checkRecoveryAnchorSign(secrets, signedType, body); err != nil {
		return nil, err
	}
	record, err := loadSidecarIdentity(secrets)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	defer record.keys.erase()
	identityKey, err := bridge.NewSigningKey(record.keys.identitySeed)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	signature, err := identityKey.Sign(purpose, signedType, body)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if agentId != nil && self.log.V(2).Enabled() {
		self.log.Infof("[identity]signed type %#x for agent %s", int32(signedType), agentId.String())
	}
	signed := &bridge.Signed{
		Body:      bytes.Clone(body),
		SignerId:  record.identity.SidecarId.Bytes(),
		Signature: signature,
		Type:      uint32(signedType),
	}
	if SignedCarriesSignerKey(signedType) {
		signed.PublicKey = identityKey.PublicKey()
	}
	return signed, nil
}

// Whether a statement of signedType carries its signer's identity key in Signed.public_key: those the device role
// checks by itself while its rows and state hold only the key's hash (question sig-plan-device-key-source, QD-1732;
// D-TEAM-44). A base header; every statement the forwarding role's posture applies as a denial between compiles on
// its signer's identity key (§17.8's forwarding roles): a SidecarRevoke, MemberRevoke, Suspend, GrantRevoke,
// BridgeWithdraw and DelegationRevoke, and a Delegation, whose forwarding kind supersedes the older key; an
// Unsuspend, as QD-1732 lists it; a WindowDelegation, which a host checks under the subject's
// BridgeIdentity.identity_key_sha256 (§17.9's verify); an enclave's setup statement, which an incarnation hands
// members' devices with its evidence, to be checked under the hash its signer's row holds (QD-1736); a paired device's
// two statements, which the other island checks under its bit-5 row's hash (pairing_statement.go); a share's
// statement, which another network's devices check under the hash the invite's table named (decision 1593); and an
// Owner's yes to an enclave's store, which the enclave checks under the hash that the log on its disk holds
// (enclave_store_reopen.go). A statement outside these carries none: its verifiers find the key by its row's hash
// (SigningKeyStore).
func SignedCarriesSignerKey(signedType bridge.SignedType) bool {
	switch signedType {
	case bridge.SignedType_SIGNED_PROJECTION_HEADER,
		bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_MEMBER_REVOKE, bridge.SignedType_SIGNED_SUSPEND,
		bridge.SignedType_SIGNED_UNSUSPEND, bridge.SignedType_SIGNED_GRANT_REVOKE, bridge.SignedType_SIGNED_BRIDGE_WITHDRAW,
		bridge.SignedType_SIGNED_DELEGATION_REVOKE, bridge.SignedType_SIGNED_DELEGATION,
		bridge.SignedType_SIGNED_WINDOW_DELEGATION, bridge.SignedType_SIGNED_ENCLAVE_SETUP,
		bridge.SignedType_SIGNED_PAIRED_REACH, bridge.SignedType_SIGNED_PAIRED_SSH_KEY,
		bridge.SignedType_SIGNED_SHARE_STATEMENT, bridge.SignedType_SIGNED_ENCLAVE_STORE_REOPEN:
		return true
	}
	return false
}

// This sidecar's identity, a copy, or nil before the keychain holds one.
func (self *Sidecar) currentIdentity() *SidecarIdentity {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.identity == nil {
		return nil
	}
	return self.identity.clone()
}

// This sidecar's ids, generation and public keys, a copy holding no private key, for a host such as §18.5's
// GetSidecarId: nil before the keychain holds an identity, so while Locked before its first unlock and before
// enrollment.
func (self *Sidecar) Identity() *SidecarIdentity {
	return self.currentIdentity()
}

// Points the sidecar at secrets, the core's namespace of its network's keychain, and reads the identity it holds:
// what NewSidecar and an unlock do (CORE-M1-08), and enrollment once it has persisted one (CORE-M1-09).
// ErrSidecarNoIdentity leaves the sidecar pointed at secrets with no identity, as before enrollment.
func (self *Sidecar) adoptIdentity(secrets SidecarSecrets) error {
	record, err := loadSidecarIdentity(secrets)
	if err != nil && !errors.Is(err, ErrSidecarNoIdentity) {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.coreSecrets = secrets
	self.identity = nil
	if record != nil {
		record.keys.erase()
		self.identity = record.identity
	}
	return nil
}
