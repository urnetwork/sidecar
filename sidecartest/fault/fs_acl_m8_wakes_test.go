//go:build !sidecar_http && !ios_extension && !js

// ACL-M8-01's wakes on T2 (fs_acl_m8_wakes.go): FS-85's acl wakes as a clause beside RECORD-M8-01's wakes case.

package fault

import (
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs85WakesAclWakes(t *testing.T) {
	RunRegisteredClause(t, "FS-85", "acl wakes", nil)
}

// FS-85's acl wakes run outside the registry, which TestEveryRegisteredActorFitsATrace walks: each actor is one word,
// so a failing seed's trace replays.
func TestAclM8WakeActorsFitATrace(t *testing.T) {
	net := sidecartest.NewNet(t.Context(), nil)
	defer net.Close()
	expectActorsFitATrace(t, "FS-85's acl wakes", Fs85AclWakes(net))
}

// A clause of a named case that runs on T2 alone names one test, its case's name in it (register_clause_test.go has the
// clauses of every build).
func TestAclM8WakesClauseNamesItsTest(t *testing.T) {
	registration := LookupClause("FS-85", "acl wakes")
	if registration == nil {
		t.Fatal("FS-85's acl wakes are not registered")
	}
	if name, tests := GateClauseT2TestName(registration), GateClauseTests(registration); name != "TestFs85WakesAclWakes" || len(tests) != 1 {
		t.Errorf("%s: T2 test %s, and it names %s", registration, name, gateTestsStringForTest(tests))
	}
}
