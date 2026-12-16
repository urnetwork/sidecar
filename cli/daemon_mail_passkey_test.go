// The passkey methods against a fake daemon (daemon_mail_passkey.go): both refuse an unconfirmed control call and
// every hook call and reach nothing; a confirmed call hands the core exactly what its params name and answers the
// registration's and the assertion's public parts; a daemon whose mail has no passkey calls says so; and a vault
// entry's reply carries its passkey's public parts and never its private key.

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A synthetic private key, which no reply may carry in any spelling.
var testUrMailPasskeyKey = bytes.Repeat([]byte("synthetic passkey key!!!"), 2)[:32]

// A MailClient with the Burner calls and the passkey calls, which keeps the args each took.
type testUrMailPasskeyClient struct {
	*testUrMailAppClient
	passkeyLock sync.Mutex
	created     []*sidecar.MailPasskeyCreateArgs
	asserted    []*sidecar.MailPasskeyAssertionArgs
}

func (self *testUrMailPasskeyClient) CreatePasskey(ctx context.Context, args *sidecar.MailPasskeyCreateArgs) (*sidecar.MailPasskeyRegistration, error) {
	self.took()
	self.passkeyLock.Lock()
	defer self.passkeyLock.Unlock()
	self.created = append(self.created, args)
	if args.RpId != "shop.example" {
		return nil, sidecar.ErrMailPasskeyRpMismatch
	}
	return &sidecar.MailPasskeyRegistration{
		CredentialId: sidecar.Id{0x61}, RpId: args.RpId, UserHandle: args.UserHandle, AuthenticatorData: []byte("synthetic authenticator data"),
		AttestationObject: []byte("synthetic attestation object"), ClientDataJson: []byte(`{"type":"webauthn.create"}`),
		PublicKey: []byte("synthetic public key"), PublicKeyAlgorithm: -7, Created: time.UnixMilli(1794312000000),
	}, nil
}

func (self *testUrMailPasskeyClient) PasskeyAssertion(ctx context.Context, args *sidecar.MailPasskeyAssertionArgs) (*sidecar.MailPasskeyAssertion, error) {
	self.took()
	self.passkeyLock.Lock()
	defer self.passkeyLock.Unlock()
	self.asserted = append(self.asserted, args)
	return &sidecar.MailPasskeyAssertion{
		CredentialId: sidecar.Id{0x61}, AuthenticatorData: []byte("synthetic assertion data"), Signature: []byte("synthetic signature"),
		UserHandle: []byte("synthetic user handle"),
	}, nil
}

// A daemon target whose network's mail has the passkey calls.
type testUrMailPasskeyTarget struct {
	testUrDaemonTarget
	client urMailClient
}

func (self *testUrMailPasskeyTarget) mailClient(network string) (urMailClient, error) {
	return self.client, nil
}

// Both methods take only a confirmed control call; a confirmed one reaches the core with exactly its params and
// answers the public parts, which carry no private key.
func TestUrMailPasskeyMethodsTakeOnlyAConfirmedCall(t *testing.T) {
	client := &testUrMailPasskeyClient{testUrMailAppClient: newTestUrMailAppClient()}
	target := &testUrMailPasskeyTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	hook := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeHook)
	ctx := context.Background()
	clientDataHash := bytes.Repeat([]byte{0x5a}, 32)
	createParams := map[string]any{
		"entry_id": sidecar.Id{0x31}, "rp_id": "shop.example", "user_handle": []byte("synthetic user handle"), "user_name": "shopper",
		"challenge": []byte("a synthetic challenge of 32 b..."), "origin": "https://shop.example", "user_verified": true, "replace": true,
	}
	assertParams := map[string]any{
		"entry_id": sidecar.Id{0x31}, "rp_id": "shop.example", "client_data_hash": clientDataHash,
		"allow_credential_ids": [][]byte{sidecar.Id{0x61}.Bytes()},
	}
	calls := []struct {
		method string
		params any
	}{
		{method: urMethodMailPasskeyCreate, params: createParams},
		{method: urMethodMailPasskeyAssert, params: assertParams},
	}
	for _, call := range calls {
		for name, session := range map[string]*sidecar.DaemonClient{"unconfirmed": control, "hook": hook} {
			var refusal *sidecar.DaemonRpcError
			err := session.Call(ctx, call.method, call.params, name == "hook", &json.RawMessage{})
			if !errors.As(err, &refusal) || refusal.Code != sidecar.DaemonRpcConfirmationRequired {
				t.Errorf("%s %s answered %v", name, call.method, err)
			}
		}
	}
	if count := client.callCount(); count != 0 {
		t.Fatalf("a refused call reached the client %d times", count)
	}
	for _, method := range urMailPasskeyMethods(target) {
		if !method.Confirm {
			t.Errorf("%s runs unconfirmed", method.Name)
		}
	}

	registration := &urMailPasskeyRegistrationReply{}
	if err := control.Call(ctx, urMethodMailPasskeyCreate, createParams, true, registration); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(registration.CredentialId, sidecar.Id{0x61}.Bytes()) || registration.RpId != "shop.example" ||
		string(registration.AttestationObject) != "synthetic attestation object" || registration.PublicKeyAlgorithm != -7 ||
		registration.CreatedMs != 1794312000000 || string(registration.ClientDataJson) != `{"type":"webauthn.create"}` {
		t.Errorf("the registration %+v", registration)
	}
	assertion := &urMailPasskeyAssertionReply{}
	if err := control.Call(ctx, urMethodMailPasskeyAssert, assertParams, true, assertion); err != nil {
		t.Fatal(err)
	}
	if string(assertion.Signature) != "synthetic signature" || string(assertion.UserHandle) != "synthetic user handle" ||
		assertion.ClientDataJson != nil {
		t.Errorf("the assertion %+v", assertion)
	}
	client.passkeyLock.Lock()
	created, asserted := client.created, client.asserted
	client.passkeyLock.Unlock()
	if len(created) != 1 || len(asserted) != 1 {
		t.Fatalf("%d creations, %d assertions", len(created), len(asserted))
	}
	if args := created[0]; args.EntryId != (sidecar.Id{0x31}) || args.RpId != "shop.example" || string(args.UserHandle) != "synthetic user handle" ||
		args.UserName != "shopper" || string(args.Client.Challenge) != "a synthetic challenge of 32 b..." || args.Client.Origin != "https://shop.example" ||
		!args.Client.UserVerified || args.Client.ClientDataHash != nil || !args.Replace {
		t.Errorf("the creation's args %+v", args)
	}
	if args := asserted[0]; args.EntryId != (sidecar.Id{0x31}) || !bytes.Equal(args.Client.ClientDataHash, clientDataHash) ||
		args.Client.Challenge != nil || args.Client.UserVerified || len(args.AllowCredentialIds) != 1 {
		t.Errorf("the assertion's args %+v", args)
	}

	// a refusal is the core's, a call naming no entry or a field the method does not take is refused before it
	if err := control.Call(ctx, urMethodMailPasskeyCreate, map[string]any{"entry_id": sidecar.Id{0x31}, "rp_id": "other.example", "user_handle": []byte{1}}, true, &json.RawMessage{}); err == nil ||
		!strings.Contains(err.Error(), sidecar.ErrMailPasskeyRpMismatch.Error()) {
		t.Errorf("another site: %v", err)
	}
	calls0 := client.callCount()
	if err := control.Call(ctx, urMethodMailPasskeyAssert, map[string]any{"rp_id": "shop.example"}, true, &json.RawMessage{}); err == nil {
		t.Error("an assertion naming no entry answered")
	}
	if err := control.Call(ctx, urMethodMailPasskeyAssert, map[string]any{"entry_id": sidecar.Id{0x31}, "rp_id": "shop.example", "private_key": []byte{1}}, true, &json.RawMessage{}); err == nil {
		t.Error("an assertion with a field it does not take answered")
	}
	if client.callCount() != calls0 {
		t.Error("a refused call reached the client")
	}
}

// A daemon whose mail has no passkey calls refuses both methods by name.
func TestUrMailPasskeyMethodsNeedAClientWithThem(t *testing.T) {
	target := &testUrMailPasskeyTarget{client: newTestUrMailAppClient()}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	err := control.Call(context.Background(), urMethodMailPasskeyAssert, map[string]any{"entry_id": sidecar.Id{0x31}, "rp_id": "shop.example"}, true, &json.RawMessage{})
	if err == nil || !strings.Contains(err.Error(), errUrMailPasskeyUnsupported.Error()) {
		t.Fatalf("a client without passkeys: %v", err)
	}
}

// A vault entry's reply carries its passkey's credential id, rp id, user and time, and never its private key.
func TestUrMailVaultEntryCarriesThePasskeysPublicParts(t *testing.T) {
	client := newTestUrMailAppClient()
	client.entries[0].Passkey = &protocol.VaultPasskey{
		CredentialId: sidecar.Id{0x61}.Bytes(), RpId: "shop.example", UserHandle: []byte("synthetic user handle"), UserName: "shopper",
		PrivateKey: testUrMailPasskeyKey, Created: 3000,
	}
	target := &testUrMailAppTarget{client: client}
	daemon := startTestControlDaemon(t, target, nil)
	control := dialTestUrMailDaemon(t, daemon, sidecar.DaemonModeControl)
	ctx := context.Background()
	for _, method := range []string{urMethodMailVaultList, urMethodMailVaultGet} {
		raw := json.RawMessage{}
		if err := control.Call(ctx, method, map[string]any{"entry_id": sidecar.Id{0x31}}, true, &raw); err != nil && method == urMethodMailVaultGet {
			t.Fatal(err)
		}
		for _, spelling := range []string{
			string(testUrMailPasskeyKey), base64.StdEncoding.EncodeToString(testUrMailPasskeyKey), hex.EncodeToString(testUrMailPasskeyKey),
		} {
			if strings.Contains(string(raw), spelling) {
				t.Errorf("%s's reply carries the private key", method)
			}
		}
	}
	reply := &urMailVaultEntryReply{}
	if err := control.Call(ctx, urMethodMailVaultGet, map[string]any{"entry_id": sidecar.Id{0x31}}, true, reply); err != nil {
		t.Fatal(err)
	}
	passkey := reply.Entry.Passkey
	if passkey == nil || !bytes.Equal(passkey.CredentialId, sidecar.Id{0x61}.Bytes()) || passkey.RpId != "shop.example" ||
		string(passkey.UserHandle) != "synthetic user handle" || passkey.UserName != "shopper" || passkey.CreatedMs != 3000 {
		t.Fatalf("the passkey %+v", passkey)
	}
}
