//go:build sidecar_testhooks

// FS-64 to FS-67 on T2 (purge_cases.go; owner decision 1586): the versionless purge deleting for real, each registered
// case and each clause under every rule §22.8 gives its row.

package fault

import (
	"testing"
)

func TestFs64(t *testing.T) {
	RunRow(t, "FS-64", "", nil)
}

func TestFs64CachedHead(t *testing.T) {
	RunRegisteredClause(t, "FS-64", "cached head", nil)
}

func TestFs64CitedElsewhere(t *testing.T) {
	RunRegisteredClause(t, "FS-64", "cited elsewhere", nil)
}

func TestFs65(t *testing.T) {
	RunRow(t, "FS-65", "", nil)
}

func TestFs65KilledAtTheCertainty(t *testing.T) {
	RunRegisteredClause(t, "FS-65", "killed at the certainty", nil)
}

func TestFs65KilledBeforeTheFirstDelete(t *testing.T) {
	RunRegisteredClause(t, "FS-65", "killed before the first delete", nil)
}

func TestFs65KilledAfterHalfItsDeletes(t *testing.T) {
	RunRegisteredClause(t, "FS-65", "killed after half its deletes", nil)
}

func TestFs65ADeletesAnswerLost(t *testing.T) {
	RunRegisteredClause(t, "FS-65", "a delete's answer lost", nil)
}

func TestFs65AClockAhead(t *testing.T) {
	RunRegisteredClause(t, "FS-65", "a clock ahead", nil)
}

func TestFs65TwoSweepsAtOnce(t *testing.T) {
	RunRegisteredClause(t, "FS-65", "two sweeps at once", nil)
}

func TestFs66(t *testing.T) {
	RunRow(t, "FS-66", "", nil)
}

func TestFs66TheReplacementPending(t *testing.T) {
	RunRegisteredClause(t, "FS-66", "the replacement pending", nil)
}

func TestFs67(t *testing.T) {
	RunRow(t, "FS-67", "", nil)
}

func TestFs67ARemovalRacingAWrite(t *testing.T) {
	RunRegisteredClause(t, "FS-67", "a removal racing a write", nil)
}
