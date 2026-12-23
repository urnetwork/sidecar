// A vault entry's reply carries its passkey's public parts and never its private key (daemon_mail.go). The passkey
// calls themselves are the core's (mail_passkey_daemon.go), each behind an unlock.

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A synthetic private key, which no reply may carry in any spelling.
var testUrMailPasskeyKey = bytes.Repeat([]byte("synthetic passkey key!!!"), 2)[:32]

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
