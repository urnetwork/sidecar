//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A second device merges its sessions into the vault that the person's first device made, and only an admin of that
// vault closes the merge's stream. So it makes itself one first, once.
func TestASecondDeviceBecomesAnAdminOfTheVaultItMergesInto(t *testing.T) {
	net := newTestConfigNet(t)
	laptop := net.designated("laptop")
	vaultId := testConsentRowsRepo(net, net.owner, "the vault", protocol.RepoKind_REPO_KIND_VAULT)
	if NewRecordAuthView(net.log.State()).Admins(vaultId, laptop.sidecarId) {
		t.Fatal("a device that didn't make the vault administers it already")
	}
	statements := storageSecondVaultAdmin(net.log.State().Repo(vaultId), laptop.sidecarId)
	if len(statements) != 1 || statements[0].signedType != bridge.SignedType_SIGNED_REPO_ADMIN {
		t.Fatalf("the statements: %+v", statements)
	}
	admin := statements[0].body.(*protocol.RepoAdmin)
	admin.Header = net.header()
	net.mustPost(laptop, statements[0].signedType, admin)
	if !NewRecordAuthView(net.log.State()).Admins(vaultId, laptop.sidecarId) {
		t.Error("the device is still no admin of the vault")
	}
	if again := storageSecondVaultAdmin(net.log.State().Repo(vaultId), laptop.sidecarId); len(again) != 0 {
		t.Errorf("it asks once more: %+v", again)
	}
}
