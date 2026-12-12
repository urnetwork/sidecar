//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

func TestStorageMigrateWholeOrderTakesMailFirstOnADowngrade(t *testing.T) {
	a, mail, b := &SidecarMigrationRepo{RepoId: NewId()}, &SidecarMigrationRepo{RepoId: NewId(), Mail: true}, &SidecarMigrationRepo{RepoId: NewId()}
	down := storageMigrateWholeOrder(SidecarMigrationDowngrade, []*SidecarMigrationRepo{a, mail, b})
	if down[0] != mail || down[1] != a || down[2] != b {
		t.Fatal("a downgrade's order")
	}
	up := storageMigrateWholeOrder(SidecarMigrationUpgrade, []*SidecarMigrationRepo{a, mail, b})
	if up[0] != a || up[1] != mail || up[2] != b {
		t.Fatal("an upgrade's order")
	}
}
