//go:build sidecar_testhooks

package fault

import "testing"

// FS-139 at T2: the Pro twin refused at the gates, its Community twin passing them on membership alone, refused by
// Y's AclEngine, and a revocation removing R's client at api at once.
func TestFs139CommunityGatesCheckMembership(t *testing.T) {
	RunRow(t, "FS-139", "", nil)
}
