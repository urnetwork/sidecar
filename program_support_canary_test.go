//go:build !ios_extension && !sidecar_http

// The programs component's one support-log canary driver (support_log_canary_test.go takes one a component), made of
// a part for each piece of the component that writes its codes: standing approvals (program_standing_test.go) and a
// new session's prompt program (program_session_support_test.go).

package sidecar_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

var testProgramsSupportLogCanaryParts = map[string]func(t *testing.T, log *sidecar.SupportLog){}

// Adds drive as the programs driver's part named part.
func registerProgramsSupportLogCanaryPart(part string, drive func(t *testing.T, log *sidecar.SupportLog)) {
	if part == "" || drive == nil || testProgramsSupportLogCanaryParts[part] != nil {
		panic("invalid or duplicate programs support log canary part " + part)
	}
	testProgramsSupportLogCanaryParts[part] = drive
}

func init() {
	sidecar.RegisterSupportLogCanaryDriverForTest("programs", func(t *testing.T, log *sidecar.SupportLog) {
		for _, part := range slices.Sorted(maps.Keys(testProgramsSupportLogCanaryParts)) {
			testProgramsSupportLogCanaryParts[part](t, log)
		}
	})
}
