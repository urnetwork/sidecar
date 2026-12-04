//go:build sidecar_testhooks

package fault

import "testing"

func TestFs128LogParity(t *testing.T) {
	RunRegisteredClause(t, "FS-128", "log parity", nil)
}

func TestFs135LogCut(t *testing.T) {
	RunRegisteredClause(t, "FS-135", "log cut", nil)
}

func TestFs136LogCut(t *testing.T) {
	RunRegisteredClause(t, "FS-136", "log cut", nil)
}
