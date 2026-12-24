//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// A desktop app's passkey calls for its person's Burner (§15.8's passkeys, owner decision 917; owner decision 1102's
// unlock), beside mail_secret_daemon.go's reveal, whose admission, unlock, limits and end they share:
//
//	create   makes a passkey for one login's site (MailClient.CreatePasskey) and answers its WebAuthn registration,
//	         attestation format none, its public parts alone
//	assert   signs in once with one login's passkey (MailClient.PasskeyAssertion): the authenticator data, the client
//	         data where the core built it, the signature and the user handle
//
// Each signature and each registration tells the site that the person was verified, so ur has the person unlock the
// computer for each, its prompt naming the site and the account, and says so for no other reason: what an app claims of
// an unlock has no place in the params. A request the vault would refuse is refused before the prompt, and a login that
// changed while it stood is not used. No reply, log line or error holds the private key.

package sidecar

import "context"

// See the file header's create row.
func (self *mailSecretDaemon) createPasskey(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailPasskeyCreateParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) {
		return nil, ErrMailSecretInvalid
	}
	args := &MailPasskeyCreateArgs{
		EntryId: params.EntryId, RpId: params.RpId, UserHandle: params.UserHandle, UserName: params.UserName,
		Client: params.DaemonMailPasskeyClient.client(), Replace: params.Replace,
	}
	var registration *MailPasskeyRegistration
	refused, err := self.unlocked(ctx, call, &params.MemberReviewScope, func(ctx context.Context) (*PersonUnlockPrompt, error) {
		login, err := client.PasskeyCreationLogin(ctx, args)
		if err != nil {
			return nil, err
		}
		args.Login = login
		return &PersonUnlockPrompt{Purpose: PersonUnlockPasskeyNew, Site: login.Site, Account: login.Account}, nil
	}, func(ctx context.Context) error {
		args.Client.UserVerified = true
		var err error
		registration, err = client.CreatePasskey(ctx, args)
		return err
	})
	if err != nil {
		return nil, err
	}
	if refused != "" {
		return &DaemonMailPasskeyRegistration{Refused: refused}, nil
	}
	self.log.Infof("[mail]made a passkey for a login of its person, who unlocked for it")
	return &DaemonMailPasskeyRegistration{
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
}

// See the file header's assert row.
func (self *mailSecretDaemon) assertPasskey(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonMailPasskeyAssertParams{}
	client, err := self.admit(ctx, call, params, &params.MemberReviewScope)
	if err != nil {
		return nil, err
	}
	if params.EntryId == (Id{}) {
		return nil, ErrMailSecretInvalid
	}
	args := &MailPasskeyAssertionArgs{
		EntryId: params.EntryId, RpId: params.RpId, Client: params.DaemonMailPasskeyClient.client(), AllowCredentialIds: params.AllowCredentialIds,
	}
	var assertion *MailPasskeyAssertion
	refused, err := self.unlocked(ctx, call, &params.MemberReviewScope, func(ctx context.Context) (*PersonUnlockPrompt, error) {
		login, err := client.PasskeyAssertionLogin(ctx, args)
		if err != nil {
			return nil, err
		}
		args.Login = login
		return login.passkeyPrompt(), nil
	}, func(ctx context.Context) error {
		args.Client.UserVerified = true
		var err error
		assertion, err = client.PasskeyAssertion(ctx, args)
		return err
	})
	if err != nil {
		return nil, err
	}
	if refused != "" {
		return &DaemonMailPasskeyAssertion{Refused: refused}, nil
	}
	self.log.Infof("[mail]signed in with a login's passkey for its person, who unlocked for it")
	return &DaemonMailPasskeyAssertion{
		CredentialId:      assertion.CredentialId.Bytes(),
		AuthenticatorData: assertion.AuthenticatorData,
		ClientDataJson:    assertion.ClientDataJson,
		Signature:         assertion.Signature,
		UserHandle:        assertion.UserHandle,
	}, nil
}

// What the prompt says of a sign-in: the host the passkey signs in to, which the login's title need not name, and the
// account there, else the login's.
func (self *MailSecretLogin) passkeyPrompt() *PersonUnlockPrompt {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockPasskeyUse, Site: self.PasskeySite, Account: self.PasskeyAccount}
	if prompt.Site == "" {
		prompt.Site = self.Site
	}
	if prompt.Account == "" {
		prompt.Account = self.Account
	}
	return prompt
}

// The client data as the core takes it. The person counts as verified once they unlocked, and not before.
func (self *DaemonMailPasskeyClient) client() MailPasskeyClient {
	return MailPasskeyClient{ClientDataHash: self.ClientDataHash, Challenge: self.Challenge, Origin: self.Origin}
}
