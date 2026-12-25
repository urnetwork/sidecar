//go:build !ios_extension

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The policy a compile world's head compiles under features, refused where the compile is.
func testAutoLocal(t testing.TB, source string, features AuthFeature) (*AclLocalPolicy, *protocol.AclRows, error) {
	t.Helper()
	world := newAclCompileWorld("auto evidence")
	if source != "" {
		world.setPolicy(t, source)
	}
	input := world.input()
	input.AuthFeatures = features
	local, err := CompileAclLocal(input)
	if err != nil {
		return nil, nil, err
	}
	rows, err := CompileAcl(input)
	if err != nil {
		return nil, nil, err
	}
	return local, rows, nil
}

// testAutoLocal, failing the test where the head does not compile.
func testAutoMustLocal(t testing.TB, source string, features AuthFeature) (*AclLocalPolicy, *protocol.AclRows) {
	t.Helper()
	local, rows, err := testAutoLocal(t, source, features)
	if err != nil {
		t.Fatalf("%s: %v", source, err)
	}
	return local, rows
}
