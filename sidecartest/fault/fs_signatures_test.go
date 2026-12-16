//go:build sidecar_testhooks

// FS-150 on T2: the clauses of fs_signatures.go under every rule §22.8 gives the row. The row's own case has no test
// yet: its registered builder waits for the clauses the file header lists, so the case reads missing.

package fault

import (
	"testing"
)

func TestFs150ConfigStatements(t *testing.T) {
	RunRegisteredClause(t, "FS-150", "config statements", nil)
}

func TestFs150ConfigStatementsSequenced(t *testing.T) {
	RunRegisteredClause(t, "FS-150", "config statements sequenced", nil)
}
