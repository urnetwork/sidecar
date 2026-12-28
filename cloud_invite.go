//go:build !ios_extension && !sidecar_http

// The VM's single-use invite (D-CORE-26, D-TEAM-40; question storage-plan-cloud-invite-mint, QD-1539): one auth key,
// single use, expiring at most 15 minutes after it is minted, never pre-approved, on the caller's own membership. Its
// #bundle carries what the VM's first start anchors to and nothing that admits: the genesis hash, the head this device
// stood at and, on Community, the store holder's sidecar id (holder_sidecar_id), as `ur daemon --cloud-boot` reads it
// (cli/cloud_boot_metadata.go). The VM enrolls with it and waits for the person's admission (cloud_wizard.go's admit).
//
// The string is a secret wherever it goes: the wizard holds it in memory, hands it to the adapter's CreateStack, which
// writes it to the VM's metadata alone, and erases its copy. No reply, log, stack record or error carries it.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The admin command's route that mints the key (§7.8): the same route an enclave's key is minted on.
const (
	cloudInviteMethod = "POST"
	cloudInvitePath   = "/network/auth-keys"
)

// Mints one invite's key: single use, living lifetime at most, never pre-approved. The key's bundle, if any, is
// refused: the wizard writes its own.
type CloudInviteMinter interface {
	MintCloudInvite(ctx context.Context, lifetime time.Duration) (*AuthKey, error)
}

// Additional authority for the network's indexer enclave. Its two tags come from the approved enclave id. An ordinary
// member's device has none: the server gives such a key to an Owner's or Admin's alone (cloudDeviceInviteMinter).
type CloudIndexerInviteMinter interface {
	MintCloudIndexerInvite(ctx context.Context, lifetime time.Duration, enclaveId Id) (*AuthKey, error)
}

// A minter over the admin command runner the device signs its admin commands through (an app's network credential).
type cloudAdminInviteMinter struct {
	runner EnclaveAdminCommandRunner
}

// A minter running POST /network/auth-keys through runner.
func NewCloudAdminInviteMinter(runner EnclaveAdminCommandRunner) CloudInviteMinter {
	return &cloudAdminInviteMinter{runner: runner}
}

// One key: max_uses 1, duration_seconds the lifetime, no tags, never pre-approved.
func (self *cloudAdminInviteMinter) MintCloudInvite(ctx context.Context, lifetime time.Duration) (*AuthKey, error) {
	return self.mint(ctx, lifetime, nil)
}

// Uses only the network indexer tags of Appendix D, as EnclaveAdmitter does.
func (self *cloudAdminInviteMinter) MintCloudIndexerInvite(ctx context.Context, lifetime time.Duration, enclaveId Id) (*AuthKey, error) {
	if enclaveId == (Id{}) {
		return nil, cloudRefusal(CloudCodeInvalid, "the indexer needs its enclave id")
	}
	all, own := EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)
	return self.mint(ctx, lifetime, []string{hex.EncodeToString(all[:]), hex.EncodeToString(own[:])})
}

// A confirmed administrative command, with no preapproval and no caller-provided tags.
func (self *cloudAdminInviteMinter) mint(ctx context.Context, lifetime time.Duration, tags []string) (*AuthKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !cloudInviteLifetimeValid(lifetime) {
		return nil, cloudRefusal(CloudCodeInvalid, "the invite needs a valid lifetime in whole seconds")
	}
	if self.runner == nil {
		return nil, fmt.Errorf("%w: no admin command runner mints the invite", ErrCloud)
	}
	body := struct {
		DurationSeconds int64    `json:"duration_seconds"`
		MaxUses         int      `json:"max_uses"`
		Tags            []string `json:"tags,omitempty"`
	}{DurationSeconds: int64(lifetime / time.Second), MaxUses: 1, Tags: tags}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	command := &AdminCommand{Method: cloudInviteMethod, Path: cloudInvitePath, Body: data}
	if err := command.Validate(); err != nil {
		return nil, err
	}
	answer, err := self.runner.RunAdminCommand(ctx, command)
	defer clear(answer)
	if stopped := ctx.Err(); stopped != nil {
		return nil, stopped
	}
	if err != nil {
		return nil, cloudRefusal(CloudCodeDenied, "the invite was not minted")
	}
	result := &enclaveAuthKeyResult{}
	if err := json.Unmarshal(answer, result); err != nil {
		return nil, fmt.Errorf("%w: the invite's answer does not parse", ErrCloud)
	}
	return cloudInviteKey(result)
}

// Take only a single bearer. Refuse any bundle, even one that also contains a valid key.
func cloudInviteKey(result *enclaveAuthKeyResult) (*AuthKey, error) {
	text := result.AuthKey
	result.AuthKey = ""
	if result.Error != nil {
		return nil, cloudRefusal(CloudCodeDenied, "the invite was refused")
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil || authKey.Bundle() != nil {
		if authKey != nil {
			authKey.Erase()
		}
		return nil, cloudRefusal(CloudCodeInvalid, "the answer holds no single bearer key")
	}
	return authKey, nil
}

// What the invite's bundle anchors the VM to.
type CloudInviteAnchor struct {
	GenesisSha256 []byte
	// The head this device stood at.
	Head *bridge.AuthPin
	// On Community, the store holder's sidecar, which the VM's first join reaches; nil elsewhere.
	HolderSidecarId *Id
}

// The invite string for key and anchor: the bearer, then # and the base64url of an AuthKeyBundle of version, genesis,
// head and holder alone, which admits nothing. Erases key.
func formatCloudInvite(key *AuthKey, anchor *CloudInviteAnchor) (string, error) {
	if key == nil {
		return "", fmt.Errorf("%w: no invite key", ErrCloud)
	}
	defer key.Erase()
	if key.Bundle() != nil {
		return "", fmt.Errorf("%w: a pre-approved key is never a cloud invite", ErrCloud)
	}
	bearer, err := parseAuthKeyBearer(key.Bearer())
	if err != nil {
		return "", err
	}
	if anchor == nil || len(anchor.GenesisSha256) != sha256.Size || anchor.Head == nil || anchor.Head.GetVersion() == 0 ||
		len(anchor.Head.GetChain()) != sha256.Size {
		return "", fmt.Errorf("%w: the invite needs the genesis and the head this device stands at", ErrCloud)
	}
	message := &protocol.AuthKeyBundle{
		Version:       authKeyBundleVersion,
		GenesisSha256: anchor.GenesisSha256,
		Head:          &bridge.AuthPin{Version: anchor.Head.GetVersion(), Chain: anchor.Head.GetChain()},
	}
	if anchor.HolderSidecarId != nil && *anchor.HolderSidecarId != (Id{}) {
		message.HolderSidecarId = anchor.HolderSidecarId.Bytes()
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		return "", fmt.Errorf("%w: the invite's bundle does not encode", ErrCloud)
	}
	testHookSecret("cloud_invite", []byte(bearer))
	return bearer + authKeyBundleSeparator + base64.RawURLEncoding.EncodeToString(encoded), nil
}

// A minted invite held in memory, erased once used.
type cloudInvite struct {
	text      string
	expiresAt time.Time
}

// Drops the invite's text. A Go string cannot be zeroed in place, so its bytes stay until collected.
func (self *cloudInvite) erase() {
	if self != nil {
		self.text = ""
	}
}
