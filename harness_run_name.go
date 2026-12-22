// The names sidecar's own Harness writes to its runs, which every build that reads a record tells from another harness's.
package sidecar

// The name sidecar's own Harness writes to new run files and records.
const HarnessRunHarnessName = "ur"

// The name carried by older run files and signed coverage.
const legacyHarnessRunName = "ur-harness"

// Matches the two names sidecar's own Harness has written to records. Callers verify provenance separately.
func IsNativeHarnessRunName(name string) bool {
	return name == HarnessRunHarnessName || name == legacyHarnessRunName
}
