//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The sources and design text the waits register is checked over (DESIGN-COMPUTE §34.5; INTEGRATION.md's PAR-14), as
// the tested build holds them: the end-to-end test runs from a prebuilt binary beside no checkout, so it reads Appendix
// K, its decided amendments and the Harness's files from here and holds one to the other with sidecartest/harnesswaits.
// Only the sidecar_testhooks build has it, which no release leg is (§22.4), and only a binary that calls it carries it.

package sidecar

import (
	"embed"
	"io/fs"
)

//go:embed DESIGN-COMPUTE.md DESIGN-SECOND-PASS.md harness*.go agents_work_activity.go
//go:embed file_open_park.go human_park.go infer_tee_schedule.go program_scheduled_execution.go program_scheduled_parks.go ssh_exec.go
var testHookHarnessWaitSources embed.FS

// TestHookHarnessWaitSources answers DESIGN-COMPUTE.md, DESIGN-SECOND-PASS.md, every file of the root package named
// harness*.go and every other file of it that names a row of Appendix K, by name.
func TestHookHarnessWaitSources() fs.FS {
	return testHookHarnessWaitSources
}
