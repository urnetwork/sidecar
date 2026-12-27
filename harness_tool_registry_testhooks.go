//go:build sidecar_testhooks && !ios_extension && !sidecar_http

package sidecar

import "maps"

// Every registered tool beside more, for a test's own Harness (HarnessArgs.Tools). A spec of more replaces a
// registered one of its name.
func HarnessToolSpecsForTest(more ...*HarnessToolSpec) map[string]*HarnessToolSpec {
	specs := maps.Clone(harnessToolSpecs)
	for _, spec := range more {
		specs[spec.Name] = spec
	}
	return specs
}
