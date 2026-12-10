//go:build sidecar_testhooks

package fault

import (
	"testing"
)

func TestFs148DerivedAddresses(t *testing.T) {
	RunRegisteredClause(t, "FS-148", "derived addresses", nil)
}
