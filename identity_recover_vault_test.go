//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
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

// The daemon's method runs only as the person's own confirmed act, answers a refusal by its word, and says nothing of
// the words in any answer.
func TestDaemonOpensAVaultByTheCodeOnceConfirmed(t *testing.T) {
	world, groups, vaultId := newRecoverTestVaultWorld(t)
	started := startTestDaemon(t, nil)
	if err := started.daemon.AddSidecar(world.net.networkId, world.sidecar); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonRecoveryVaultMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	open := func(words string, confirmed bool) (*DaemonRecoveryOpenVaultReply, error) {
		reply := &DaemonRecoveryOpenVaultReply{}
		err := client.Call(t.Context(), DaemonMethodRecoveryOpenVault, &DaemonRecoveryOpenVaultParams{Words: []byte(words)}, confirmed, reply)
		if err != nil {
			for _, word := range strings.Fields(words) {
				if strings.Contains(err.Error(), word) {
					t.Errorf("the answer repeats %q: %v", word, err)
				}
			}
		}
		return reply, err
	}
	if _, err := open(world.words, false); err == nil || len(groups.vaultIds) != 0 {
		t.Fatalf("not confirmed: %v, asked %v", err, groups.vaultIds)
	}
	if _, err := open("", true); err == nil {
		t.Error("no words were taken")
	}
	words := strings.Fields(world.words)
	swapped := append([]string{words[1], words[0]}, words[2:]...)
	for typed, refusal := range map[string]string{
		strings.Join(words[:11], " "): VaultCodeWords,
		strings.Join(swapped, " "):    VaultCodeChecksum,
		recoverTestWords(t, 0x55):     VaultCodeNotCurrent,
	} {
		if reply, err := open(typed, true); err != nil || reply.Refusal != refusal {
			t.Errorf("a code refused with %s: %+v, %v", refusal, reply, err)
		}
	}
	if len(groups.vaultIds) != 0 {
		t.Fatalf("gkm was asked for a refused code")
	}
	if reply, err := open(world.words, true); err != nil || reply.Refusal != "" || len(groups.vaultIds) != 1 || groups.vaultIds[0] != vaultId {
		t.Errorf("the person's code: %+v, %v, asked %v", reply, err, groups.vaultIds)
	}
	asked := len(groups.vaultIds)
	other := &DaemonRecoveryOpenVaultParams{ExpectedMemberId: NewId().String(), Words: []byte(world.words)}
	if err := client.Call(t.Context(), DaemonMethodRecoveryOpenVault, other, true, &DaemonRecoveryOpenVaultReply{}); err == nil || len(groups.vaultIds) != asked {
		t.Errorf("for another member than this device's: %v", err)
	}
	groups.err = ErrGkmUnavailable
	if _, err := open(world.words, true); err == nil {
		t.Error("a server that didn't answer reads as an open vault")
	}
}
