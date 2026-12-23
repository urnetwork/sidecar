//go:build linux && ur_enclave

package main

import (
	"github.com/urnetwork/sidecar"
)

// An import's harness is driven by the enclave's own Harness (DESIGN-COMPUTE §43.11).
func init() {
	urEnclaveImportDriver = func(boot *urEnclaveBootState) (sidecar.ProgramImportDriver, error) {
		return boot.Sidecar.ProgramImportDriver(), nil
	}
}
