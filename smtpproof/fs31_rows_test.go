//go:build sidecar_testhooks

package smtpproof

import (
	"slices"
	"testing"
)

// server's T3 runs the rows RelationFs31Rows names, so a row added here without its T3 row fails there.
func TestFs31RowsAreTheListT3IsHeldTo(t *testing.T) {
	names := []string{}
	for _, row := range fs31Rows() {
		names = append(names, row.name)
	}
	if listed := RelationFs31Rows(); !slices.Equal(names, listed) {
		t.Errorf("fs31Rows has %d rows and RelationFs31Rows %d, or in another order:\n%q\n%q", len(names), len(listed), names, listed)
	}
}
