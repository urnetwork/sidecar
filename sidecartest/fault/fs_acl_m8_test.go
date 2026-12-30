//go:build !sidecar_http && !ios_extension

// ACL-M8-01's first schedule on T2 (fs_acl_m8.go): FS-19's quick-burner case under every rule §22.8 gives it.
// server's sidecart3 runs FS-19's registration on T3 (TestT3Rows).

package fault

import "testing"

func TestFs19QuickBurner(t *testing.T) {
	RunRow(t, "FS-19", "quick-burner", nil)
}
