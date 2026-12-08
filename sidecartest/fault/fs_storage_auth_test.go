//go:build sidecar_testhooks

package fault

import (
	"testing"
)

func TestFs129StoreDesignationReaders(t *testing.T) {
	RunRegisteredClause(t, "FS-129", "store designation readers", nil)
}

func TestFs142CloudPersistentDiskReaders(t *testing.T) {
	RunRegisteredClause(t, "FS-142", "persistent disk readers", nil)
}

func TestFs148PairedAdmissionReaders(t *testing.T) {
	RunRegisteredClause(t, "FS-148", "paired admission readers", nil)
}
