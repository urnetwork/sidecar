//go:build !ios_extension && !sidecar_http && !sidecar_page

// The cloud invite (STORAGE-814 T65, question storage-plan-cloud-invite-mint): the admin minter asks for one use and
// the lifetime alone and takes back a single bearer key; the invite is the bearer and a bundle that admits nothing.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Answers each admin command with answer, keeping the commands.
type testCloudAdminRunner struct {
	commands []*AdminCommand
	answer   string
}

func (self *testCloudAdminRunner) RunAdminCommand(ctx context.Context, command *AdminCommand) ([]byte, error) {
	self.commands = append(self.commands, command)
	return []byte(self.answer), nil
}

// The minter posts {duration_seconds, max_uses: 1} to /network/auth-keys and parses the key back; an answer with an
// error, or with no key, mints nothing.
func TestCloudAdminInviteMinterAsksForOneUse(t *testing.T) {
	bearer := authKeyPrefix + authKeyEncoding.EncodeToString(make([]byte, authKeyIdByteCount)) + "-" +
		authKeyEncoding.EncodeToString(countingBytes(3, authKeySecretByteCount))
	runner := &testCloudAdminRunner{answer: `{"auth_key":"` + bearer + `"}`}
	key, err := NewCloudAdminInviteMinter(runner).MintCloudInvite(t.Context(), 15*time.Minute)
	if err != nil || key.Bearer() != bearer {
		t.Fatalf("the minted key: %v", err)
	}
	if len(runner.commands) != 1 || runner.commands[0].Method != "POST" || runner.commands[0].Path != "/network/auth-keys" {
		t.Fatalf("the commands: %+v", runner.commands)
	}
	body := map[string]any{}
	if err := json.Unmarshal(runner.commands[0].Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 2 || body["duration_seconds"] != float64(900) || body["max_uses"] != float64(1) {
		t.Fatalf("the body asks for %v", body)
	}
	for _, answer := range []string{`{"error":{"message":"refused"}}`, `{}`, `{"auth_key":"not a key"}`, `not json`} {
		runner.answer = answer
		if _, err := NewCloudAdminInviteMinter(runner).MintCloudInvite(t.Context(), 15*time.Minute); !errors.Is(err, ErrCloud) {
			t.Errorf("%s: %v", answer, err)
		}
	}
	if _, err := NewCloudAdminInviteMinter(nil).MintCloudInvite(t.Context(), 15*time.Minute); !errors.Is(err, ErrCloud) {
		t.Fatalf("no runner: %v", err)
	}
}

// The invite refuses an anchor with no genesis or head, and erases its key once written.
func TestCloudInviteNeedsItsAnchor(t *testing.T) {
	text := authKeyPrefix + authKeyEncoding.EncodeToString(countingBytes(1, authKeyIdByteCount)) + "-" +
		authKeyEncoding.EncodeToString(countingBytes(2, authKeySecretByteCount))
	chain := sha256.Sum256([]byte("a head"))
	for _, anchor := range []*CloudInviteAnchor{
		nil,
		{GenesisSha256: countingBytes(1, 16), Head: &bridge.AuthPin{Version: 1, Chain: chain[:]}},
		{GenesisSha256: countingBytes(1, sha256.Size)},
		{GenesisSha256: countingBytes(1, sha256.Size), Head: &bridge.AuthPin{Version: 0, Chain: chain[:]}},
	} {
		key, err := ParseAuthKey(text, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := formatCloudInvite(key, anchor); !errors.Is(err, ErrCloud) {
			t.Errorf("%+v: %v", anchor, err)
		}
	}
	key, err := ParseAuthKey(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := formatCloudInvite(key, &CloudInviteAnchor{GenesisSha256: countingBytes(1, sha256.Size), Head: &bridge.AuthPin{Version: 3, Chain: chain[:]}})
	if err != nil || !strings.HasPrefix(invite, text+authKeyBundleSeparator) {
		t.Fatalf("the invite: %v", err)
	}
	if key.Bearer() == text {
		t.Fatal("the key outlived its invite")
	}
}
