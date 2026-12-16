// The daemon's passkey methods for a remote-mode app's Burner (§15.8's passkeys, owner decision 917; AN-8;
// sdk-ui-mail-passkeys), beside daemon_mail.go's vault methods, each acting on its call's network through that
// Sidecar's MailClient:
//
//	mail.vault.passkey.create   makes the site entry's passkey (MailClient.CreatePasskey) and answers its WebAuthn
//	                            registration, attestation format none: the credential id, the authenticator data, the
//	                            attestation object, the client data where the core built it, and the public key
//	mail.vault.passkey.assert   signs for the entry's passkey (MailClient.PasskeyAssertion): the authenticator data,
//	                            the client data where the core built it, the signature and the user handle
//
// Both are the person's act and the vault's, so both are Confirm methods, as every vault method is (daemon_mail.go's
// header): only a control call a person confirmed in an app's UI reaches one, no ur command sends one, an MCP session
// and a hook reach neither, and ur native-host relays neither (D-CORE-13, QD-673). MailVault refuses every device but
// the mailbox owner's consented ones, which answers the call's refusal.
//
// Params are read strictly, and bytes travel as JSON's base64. A reply carries the passkey's public parts and a
// signature, never its private key, which never leaves the core. No method logs a key, a challenge, a user, an origin
// or a site, and no refusal names one.

package main

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The methods.
const (
	urMethodMailPasskeyCreate = "mail.vault.passkey.create"
	urMethodMailPasskeyAssert = "mail.vault.passkey.assert"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailPasskeyMethods)
}

// The daemon's MailClient as the passkey methods use it: *sidecar.MailClient is one, and a test stands a fake in.
type urMailPasskeyClient interface {
	CreatePasskey(ctx context.Context, args *sidecar.MailPasskeyCreateArgs) (*sidecar.MailPasskeyRegistration, error)
	PasskeyAssertion(ctx context.Context, args *sidecar.MailPasskeyAssertionArgs) (*sidecar.MailPasskeyAssertion, error)
}

var _ urMailPasskeyClient = (*sidecar.MailClient)(nil)

// What the daemon's mail makes neither method with: a MailClient that predates them.
var errUrMailPasskeyUnsupported = errors.New("this daemon's mail has no passkey calls")

// A ceremony's client data, as both methods take it: the platform's hash, or the challenge and origin the core builds
// the client data from (mail_passkey.go's client row).
type urMailPasskeyClientParams struct {
	ClientDataHash []byte `json:"client_data_hash,omitempty"`
	Challenge      []byte `json:"challenge,omitempty"`
	Origin         string `json:"origin,omitempty"`
	// The app verified the person for this ceremony.
	UserVerified bool `json:"user_verified,omitempty"`
}

// mail.vault.passkey.create's params.
type urMailPasskeyCreateParams struct {
	Network    string      `json:"network,omitempty"`
	EntryId    *sidecar.Id `json:"entry_id,omitempty"`
	RpId       string      `json:"rp_id"`
	UserHandle []byte      `json:"user_handle"`
	UserName   string      `json:"user_name,omitempty"`
	urMailPasskeyClientParams
	// The person said to replace the passkey the entry holds.
	Replace bool `json:"replace,omitempty"`
}

// mail.vault.passkey.assert's params.
type urMailPasskeyAssertParams struct {
	Network string      `json:"network,omitempty"`
	EntryId *sidecar.Id `json:"entry_id,omitempty"`
	RpId    string      `json:"rp_id"`
	urMailPasskeyClientParams
	// The credential ids the relying party allows; none allows the entry's.
	AllowCredentialIds [][]byte `json:"allow_credential_ids,omitempty"`
}

// mail.vault.passkey.create's reply: a registration with nothing secret in it.
type urMailPasskeyRegistrationReply struct {
	CredentialId       []byte `json:"credential_id"`
	RpId               string `json:"rp_id"`
	UserHandle         []byte `json:"user_handle"`
	AuthenticatorData  []byte `json:"authenticator_data"`
	AttestationObject  []byte `json:"attestation_object"`
	ClientDataJson     []byte `json:"client_data_json,omitempty"`
	PublicKey          []byte `json:"public_key"`
	PublicKeyAlgorithm int64  `json:"public_key_algorithm"`
	CreatedMs          int64  `json:"created_ms"`
}

// mail.vault.passkey.assert's reply.
type urMailPasskeyAssertionReply struct {
	CredentialId      []byte `json:"credential_id"`
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJson    []byte `json:"client_data_json,omitempty"`
	Signature         []byte `json:"signature"`
	UserHandle        []byte `json:"user_handle"`
}

// The client data the params name.
func (self *urMailPasskeyClientParams) client() sidecar.MailPasskeyClient {
	return sidecar.MailPasskeyClient{
		ClientDataHash: self.ClientDataHash, Challenge: self.Challenge, Origin: self.Origin, UserVerified: self.UserVerified,
	}
}

// The methods over target, when it hosts Sidecars that run mail (the file's comment).
func urMailPasskeyMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	mail, ok := target.(urMailTarget)
	if !ok {
		return nil
	}
	client := func(call *sidecar.DaemonCall, params any, network func() string) (urMailPasskeyClient, error) {
		if err := decodeUrParams(call, params); err != nil {
			return nil, err
		}
		mailClient, err := mail.mailClient(network())
		if err != nil {
			return nil, err
		}
		passkeys, ok := mailClient.(urMailPasskeyClient)
		if !ok {
			return nil, errUrMailPasskeyUnsupported
		}
		return passkeys, nil
	}
	entryIdOf := func(entryId *sidecar.Id) (sidecar.Id, error) {
		if entryId == nil || *entryId == (sidecar.Id{}) {
			return sidecar.Id{}, errors.New("no entry id")
		}
		return *entryId, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodMailPasskeyCreate,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailPasskeyCreateParams{}
				passkeys, err := client(call, params, func() string { return params.Network })
				if err != nil {
					return nil, err
				}
				entryId, err := entryIdOf(params.EntryId)
				if err != nil {
					return nil, err
				}
				registration, err := passkeys.CreatePasskey(ctx, &sidecar.MailPasskeyCreateArgs{
					EntryId: entryId, RpId: params.RpId, UserHandle: params.UserHandle, UserName: params.UserName,
					Client: params.client(), Replace: params.Replace,
				})
				if err != nil {
					return nil, err
				}
				return &urMailPasskeyRegistrationReply{
					CredentialId:       registration.CredentialId.Bytes(),
					RpId:               registration.RpId,
					UserHandle:         registration.UserHandle,
					AuthenticatorData:  registration.AuthenticatorData,
					AttestationObject:  registration.AttestationObject,
					ClientDataJson:     registration.ClientDataJson,
					PublicKey:          registration.PublicKey,
					PublicKeyAlgorithm: registration.PublicKeyAlgorithm,
					CreatedMs:          registration.Created.UnixMilli(),
				}, nil
			},
		},
		{
			Name:    urMethodMailPasskeyAssert,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urMailPasskeyAssertParams{}
				passkeys, err := client(call, params, func() string { return params.Network })
				if err != nil {
					return nil, err
				}
				entryId, err := entryIdOf(params.EntryId)
				if err != nil {
					return nil, err
				}
				assertion, err := passkeys.PasskeyAssertion(ctx, &sidecar.MailPasskeyAssertionArgs{
					EntryId: entryId, RpId: params.RpId, Client: params.client(), AllowCredentialIds: params.AllowCredentialIds,
				})
				if err != nil {
					return nil, err
				}
				return &urMailPasskeyAssertionReply{
					CredentialId:      assertion.CredentialId.Bytes(),
					AuthenticatorData: assertion.AuthenticatorData,
					ClientDataJson:    assertion.ClientDataJson,
					Signature:         assertion.Signature,
					UserHandle:        assertion.UserHandle,
				}, nil
			},
		},
	}
}
