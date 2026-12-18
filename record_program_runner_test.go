//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The runner is an active, consented agents' incarnation. Its proof
// still depends on actual vault rights, for a signed start and a restore.
func TestProgramScheduleRunnerNeedsSponsorVault(t *testing.T) {
	net := newTestEnclaveNet(t)
	vault := testConfigId("schedule sponsor vault")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	runner := net.incarnation("schedule runner")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT,
		net.enclaveAdmission(runner, net.member, testConfigId("schedule enclave")))
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		at := time.UnixMilli(phase.state.TimeMs())
		auth := newConfigRecordAuth(phase.state, at)
		acl, err := phase.state.Acl()
		if err != nil || !acl.EvsMember(runner.sidecarId, net.member, at) {
			t.Fatal(phase.name, "no live sponsor consent", err)
		}
		if id, ok := recordProgramVault(auth, net.sponsorDevice.sidecarId); !ok || id != vault {
			t.Fatal(phase.name, "unreadable owner vault", id)
		}
		if _, ok := recordProgramVault(auth, runner.sidecarId); ok {
			t.Fatal(phase.name, "runner could edit programs")
		}
		member, id, ok := recordProgramRunnerVault(auth, runner.sidecarId)
		allowed := auth.Reads(vault, runner.sidecarId) && auth.Writes(vault, runner.sidecarId)
		if ok != allowed || ok && (member != net.member || id != vault) {
			t.Fatal(phase.name, "schedule did not follow actual rights", member, id, ok, allowed)
		}
		t.Log(phase.name, "runner has both sponsor vault rights", allowed)
		expired := time.UnixMilli(phase.state.SidecarRow(runner.sidecarId).GetNotAfter())
		if _, _, ok := recordProgramRunnerVault(newConfigRecordAuth(phase.state, expired), runner.sidecarId); ok {
			t.Fatal(phase.name, "retained runner past its admission")
		}
		if _, _, ok := recordProgramRunnerVault(auth, net.sponsorDevice.sidecarId); ok {
			t.Fatal(phase.name, "treated ordinary sponsor as an enclave")
		}
	}
}
