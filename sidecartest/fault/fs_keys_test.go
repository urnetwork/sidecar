// FS-15, FS-18, FS-20, FS-22, FS-23 with its mailbox case, FS-24, FS-104 and FS-105 on T2 (KEYS-M2-27, KEYS-M2-28,
// KEYS-M2-29, KEYS-M7-01; FS-15, FS-20, FS-24 and FS-104 on v0's deliveries, QD-1086): each registered case and
// clause under every rule §22.8 gives its row (fs_keys.go). Without sidecar_testhooks the barriers are no-ops, so the
// explorer's seeds repeat the fixed order; under it they choose who runs at each barrier.

package fault

import (
	"testing"
)

func TestFs15(t *testing.T) {
	RunRow(t, "FS-15", "", nil)
}

func TestFs15RemovalOffline(t *testing.T) {
	RunRegisteredClause(t, "FS-15", "removal offline", nil)
}

func TestFs15KillsBetweenWrites(t *testing.T) {
	RunRegisteredClause(t, "FS-15", "kills between writes", nil)
}

func TestFs15StaleTip(t *testing.T) {
	RunRegisteredClause(t, "FS-15", "stale tip", nil)
}

func TestFs18(t *testing.T) {
	RunRow(t, "FS-18", "", nil)
}

func TestFs20(t *testing.T) {
	RunRow(t, "FS-20", "", nil)
}

func TestFs20Kf1Kills(t *testing.T) {
	RunRegisteredClause(t, "FS-20", "kf1 kills", nil)
}

func TestFs22(t *testing.T) {
	RunRow(t, "FS-22", "", nil)
}

func TestFs23(t *testing.T) {
	RunRow(t, "FS-23", "", nil)
}

func TestFs23Mailbox(t *testing.T) {
	RunRow(t, "FS-23", "mailbox", nil)
}

func TestFs24(t *testing.T) {
	RunRow(t, "FS-24", "", nil)
}

func TestFs24RotationGroupHint(t *testing.T) {
	RunRegisteredClause(t, "FS-24", "rotation group hint", nil)
}

func TestFs104(t *testing.T) {
	RunRow(t, "FS-104", "", nil)
}

func TestFs104TrailingClock(t *testing.T) {
	RunRegisteredClause(t, "FS-104", "trailing clock", nil)
}

func TestFs105(t *testing.T) {
	RunRow(t, "FS-105", "", nil)
}
