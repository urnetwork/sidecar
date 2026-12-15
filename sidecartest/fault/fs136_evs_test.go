//go:build sidecar_testhooks

// FS-136's evs legs on T2 (gate_m2_out.go): the M2-out case and its lapse mail clause, each through the rules.

package fault

import (
	"testing"
)

func TestFs136(t *testing.T) {
	RunRow(t, "FS-136", "", nil)
}

func TestFs136EvsLapseMail(t *testing.T) {
	RunRegisteredClause(t, "FS-136", "evs lapse mail", nil)
}
