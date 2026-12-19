//go:build sidecar_testhooks && !sidecar_http && !ios_extension

// The control and refusal at the consuming service on T2.
package fault

import "testing"

// A real service refuses the invalid bearer and accepts the intact one.
func TestFs150TokensVisitorService(t *testing.T) {
	report := RunRegisteredClause(t, "FS-150", "visitor service", nil)
	if report.Fixed == nil || report.Twin == nil {
		t.Fatal("missing the refusal schedule or its valid service twin")
	}
}
