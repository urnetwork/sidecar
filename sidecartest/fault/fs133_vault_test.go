//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

package fault

import (
	"testing"
)

func TestFs133Vault(t *testing.T) {
	schedule, err := fs133Vault(nil)
	if err != nil {
		t.Fatal(err)
	}
	RunTest(t, schedule, nil)
}

func TestFs133VaultMerge(t *testing.T) {
	RunRegisteredClause(t, "FS-133", "vault merge", nil)
}
