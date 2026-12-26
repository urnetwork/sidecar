//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func (self *recoverTestAuthority) memberVault(sidecarId Id, memberId Id) (Id, error) {
	return configMemberVault(self.state(), sidecarId, memberId)
}

// A recovery client that also opens a vault's key, and keeps what it was asked.
type recoverTestVaultGroups struct {
	*recoverTestGroups
	bindings []*GkmRecoveryBinding
	vaultIds []Id
	err      error
}

func (self *recoverTestVaultGroups) OpenVaultByRecovery(ctx context.Context, binding *GkmRecoveryBinding, repoId Id) error {
	if err := checkGkmRecoveryBinding(binding); err != nil {
		return err
	}
	self.bindings, self.vaultIds = append(self.bindings, binding), append(self.vaultIds, repoId)
	return self.err
}

// A world whose device the member's laptop let in, with a vault the laptop made.
func newRecoverTestVaultWorld(t *testing.T) (*recoverTestWorld, *recoverTestVaultGroups, Id) {
	t.Helper()
	world := newRecoverTestWorld(t, false)
	world.admitSelf(world.laptop, world.memberId)
	vaultId := testConfigId("m vault")
	world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_REPO_CREATE,
		&protocol.RepoCreate{Header: world.net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	groups := &recoverTestVaultGroups{recoverTestGroups: world.groups}
	t.Cleanup(world.sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: groups, Heads: world.heads}))
	return world, groups, vaultId
}

// Lets the world's device in as memberId's, by signer.
func (self *recoverTestWorld) admitSelf(signer testConfigDevice, memberId Id) {
	self.t.Helper()
	identity := self.sidecar.currentIdentity()
	self.net.mustPost(signer, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: self.net.header(), NetworkId: self.net.networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
		IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, MemberId: memberId.Bytes(),
	})
}

func (self *recoverTestWorld) openVault(words string) error {
	return self.sidecar.OpenVaultWithCode(self.ctx, recoverTestCode(self.t, words), SidecarActConfirmed)
}

// Owner decision 1180: a device that another of the person's let in opens their vault by the code in effect, asking for
// that one repo as that one member, and posts nothing.
func TestAnAdmittedDeviceOpensItsMembersVaultByTheCode(t *testing.T) {
	world, groups, vaultId := newRecoverTestVaultWorld(t)
	posts, events := len(world.api.postsSoFar(t)), len(world.net.entries)
	if err := world.openVault(world.words); err != nil {
		t.Fatal(err)
	}
	keys := recoverTestKeys(t, world.words)
	defer keys.Erase()
	if len(groups.vaultIds) != 1 || groups.vaultIds[0] != vaultId || groups.bindings[0].MemberId != world.memberId ||
		!bytes.Equal(groups.bindings[0].KeySha256, keys.KeySha256()) {
		t.Fatalf("asked for %v as %+v", groups.vaultIds, groups.bindings)
	}
	if len(world.api.postsSoFar(t)) != posts || len(world.net.entries) != events {
		t.Error("the act filed something")
	}
	if record, err := loadSidecarRecoveryRecord(world.sidecar.currentCoreSecrets()); err != nil || record != nil {
		t.Errorf("the act began a recovery: %+v, %v", record, err)
	}
	if len(world.groups.calls) != 0 {
		t.Errorf("the act ran the recovery's steps: %v", world.groups.calls)
	}

	groups.err = ErrSidecarVaultCodeNoKey
	if err := world.openVault(world.words); !errors.Is(err, ErrSidecarVaultCodeNoKey) {
		t.Errorf("gkm's own refusal: %v", err)
	}
}

// Everything that is not the person's own word, code, device and vault is refused before gkm is asked, by one word an
// app has a sentence for.
func TestAVaultOpensOnlyByItsPersonsCodeInEffect(t *testing.T) {
	for _, c := range []struct {
		name    string
		refusal string
		err     error
		// changes the world and answers the words typed, empty for the member's own
		change func(world *recoverTestWorld) string
	}{
		{name: "other words", refusal: VaultCodeNotCurrent, err: ErrSidecarRecoveryUnbound, change: func(world *recoverTestWorld) string {
			return recoverTestWords(world.t, 0x55)
		}},
		{name: "a code that was replaced after the device was let in", refusal: VaultCodeNotCurrent, err: ErrSidecarRecoveryUnbound, change: func(world *recoverTestWorld) string {
			replaced := world.words
			world.bind(recoverTestWords(world.t, 0x22), world.net.log.State().Pin().GetChain())
			return replaced
		}},
		{name: "another member's code", refusal: VaultCodeNotCurrent, err: ErrSidecarRecoveryUnbound, change: func(world *recoverTestWorld) string {
			colleague := *world
			colleague.memberId, colleague.laptop = world.net.consentedMember("a colleague")
			words := recoverTestWords(world.t, 0x33)
			colleague.bind(words, world.net.log.State().Pin().GetChain())
			return words
		}},
		{name: "a removed device", refusal: VaultCodeDevice, err: ErrSidecarVaultCodeDevice, change: func(world *recoverTestWorld) string {
			world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
				Header: world.net.header(), SidecarId: world.selfId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
			})
			return ""
		}},
		{name: "a recovery that waits for its admission", refusal: VaultCodeNotReady, err: ErrSidecarRecoveryUnanchored, change: func(world *recoverTestWorld) string {
			if err := persistSidecarRecoveryRecord(world.sidecar.currentCoreSecrets(), &sidecarRecoveryRecord{
				MemberId: world.memberId, KeySha256: make([]byte, 32), Phase: SidecarRecoveryPending,
			}); err != nil {
				world.t.Fatal(err)
			}
			return ""
		}},
	} {
		world, groups, _ := newRecoverTestVaultWorld(t)
		words := c.change(world)
		if words == "" {
			words = world.words
		}
		if err := world.openVault(words); !errors.Is(err, c.err) || VaultCodeRefusal(err) != c.refusal {
			t.Errorf("%s: %v (%q)", c.name, err, VaultCodeRefusal(err))
		}
		if len(groups.vaultIds) != 0 {
			t.Errorf("%s: gkm was asked", c.name)
		}
	}

	// before the person has a vault, and on a device that only an admin let in
	bare := newRecoverTestWorld(t, false)
	bare.admitSelf(bare.laptop, bare.memberId)
	groups := &recoverTestVaultGroups{recoverTestGroups: bare.groups}
	t.Cleanup(bare.sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: groups, Heads: bare.heads}))
	if err := bare.openVault(bare.words); RecordVaultWaitingReason(err) != RecordVaultWaitingNotReady || VaultCodeRefusal(err) != VaultCodeNotReady {
		t.Errorf("no vault yet: %v", err)
	}
	parked := newRecoverTestWorld(t, false)
	parked.net.mustPost(parked.laptop, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: parked.net.header(), RepoId: testConfigId("m vault").Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	parked.admitSelf(parked.net.owner, parked.memberId)
	t.Cleanup(parked.sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: groups, Heads: parked.heads}))
	if err := parked.openVault(parked.words); !errors.Is(err, ErrSidecarVaultCodeNotApproved) || VaultCodeRefusal(err) != VaultCodeNotApproved {
		t.Errorf("a device that only an admin let in: %v", err)
	}
	if err := parked.openVault(recoverTestWords(t, 0x55)); VaultCodeRefusal(err) != VaultCodeNotCurrent {
		t.Errorf("other words on that device: %v", err)
	}

	// not confirmed by the person, and on a host with no recovery client
	world, asked, _ := newRecoverTestVaultWorld(t)
	code := recoverTestCode(t, world.words)
	if err := world.sidecar.OpenVaultWithCode(world.ctx, code, SidecarActOrigin(0)); !errors.Is(err, ErrSidecarActMode) {
		t.Errorf("an act nobody confirmed: %v", err)
	}
	if _, err := code.Keys(); !errors.Is(err, ErrRecoveryCodeErased) {
		t.Errorf("the refused act kept the code: %v", err)
	}
	t.Cleanup(world.sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: world.groups, Heads: world.heads}))
	if err := world.openVault(world.words); !errors.Is(err, ErrSidecarRecoveryUnavailable) {
		t.Errorf("no recovery client: %v", err)
	}
	if len(groups.vaultIds)+len(asked.vaultIds) != 0 {
		t.Error("gkm was asked for a refused act")
	}
	for err, refusal := range map[error]string{
		ErrRecoveryCodeWords: VaultCodeWords, ErrRecoveryCodeChecksum: VaultCodeChecksum, ErrSidecarRecoveryNoBinding: VaultCodeNotCurrent,
		ErrSidecarVaultCodeNoKey: VaultCodeNoKey, ErrGkmUnavailable: "", ErrStorageStoreUnreachable: "",
	} {
		if got := VaultCodeRefusal(err); got != refusal {
			t.Errorf("%v: %q, not %q", err, got, refusal)
		}
	}
}

// recoverTestVaultGroups that also opens the config's key, by the anchor's proof, after which the world's log stands.
type recoverTestConfigGroups struct {
	*recoverTestVaultGroups
	// makes the running device's log stand once the key is kept
	stands func()
	proofs []error
	moves  int
}

func (self *recoverTestConfigGroups) OpenConfigByRecovery(ctx context.Context, args *GkmRecoverArgs) error {
	if err := checkGkmRecoveryBinding(args.Binding); err != nil {
		return err
	}
	if 0 < self.moves {
		self.moves -= 1
		self.world.net.mustPost(self.world.laptop, bridge.SignedType_SIGNED_REPO_CREATE,
			&protocol.RepoCreate{Header: self.world.net.header(), RepoId: NewId().Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	}
	err := args.Anchor(ctx, self.key)
	self.proofs = append(self.proofs, err)
	if err == nil {
		self.stands()
	}
	return err
}

// Owner decision 1180 where nobody was left to give the device the key of the network's config either: its log is
// unconfirmed, and the code opens that key first, by the proof a recovery by a code asks, and then the vault. A code or a
// device that isn't the member's, and a network the code never signed, open nothing and leave the log unconfirmed.
func TestAnAdmittedDeviceWithoutTheConfigsKeyOpensItsVaultByTheCode(t *testing.T) {
	for _, c := range []struct {
		name string
		// nil where the vault opens
		err    error
		proofs int
		moves  int
		// changes the world and answers the words typed, empty for the member's own
		change func(world *recoverTestWorld) string
	}{
		{name: "the member's code", proofs: 1},
		{name: "the log moves meanwhile", proofs: 2, moves: 1},
		{name: "other words", err: ErrSidecarRecoveryUnbound, change: func(world *recoverTestWorld) string { return recoverTestWords(world.t, 0x55) }},
		{name: "a removed device", err: ErrSidecarVaultCodeDevice, change: func(world *recoverTestWorld) string {
			world.net.mustPost(world.laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
				Header: world.net.header(), SidecarId: world.selfId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST,
			})
			return ""
		}},
		{name: "a network the code never signed", err: ErrSidecarRecoveryStopped, proofs: 1, change: func(world *recoverTestWorld) string {
			words := recoverTestWords(world.t, 0x22)
			world.bind(words, make([]byte, 32))
			return words
		}},
	} {
		world, vaults, vaultId := newRecoverTestVaultWorld(t)
		words := ""
		if c.change != nil {
			words = c.change(world)
		}
		if words == "" {
			words = world.words
		}
		remove := world.sidecar.InstallAuthority(nil)
		groups := &recoverTestConfigGroups{recoverTestVaultGroups: vaults, moves: c.moves, stands: func() { world.sidecar.InstallAuthority(world.authority) }}
		uninstall := world.sidecar.InstallRecovery(&SidecarRecoveryArgs{Groups: groups, Heads: world.heads, JoiningAuthority: func() SidecarAuthority { return world.authority }})
		err := world.openVault(words)
		if !errors.Is(err, c.err) || c.err == nil && err != nil || len(groups.proofs) != c.proofs {
			t.Errorf("%s: %v after the proofs %v", c.name, err, groups.proofs)
		}
		if opened := len(groups.vaultIds) == 1 && groups.vaultIds[0] == vaultId; opened != (c.err == nil) || c.err != nil && world.sidecar.authority() != nil {
			t.Errorf("%s: the vaults asked for are %v", c.name, groups.vaultIds)
		}
		if record, err := loadSidecarRecoveryRecord(world.sidecar.currentCoreSecrets()); err != nil || record != nil {
			t.Errorf("%s: the act began a recovery: %+v, %v", c.name, record, err)
		}
		uninstall()
		remove()
	}

	// no unconfirmed log either: the device isn't that far
	world, _, _ := newRecoverTestVaultWorld(t)
	defer world.sidecar.InstallAuthority(nil)()
	if err := world.openVault(world.words); VaultCodeRefusal(err) != VaultCodeNotReady {
		t.Errorf("a device with no log: %v", err)
	}
}
