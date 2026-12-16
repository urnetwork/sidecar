//go:build !ios_extension && !sidecar_http

// Calendar tools use the daemon's own link store in the local and enclave profiles (DESIGN-COMPUTE §23.8).

package sidecar

import "slices"

// The four calendar tools keep one registration each and also serve the enclave profile.
func CalendarEnclaveTools(spec *HarnessToolSpec) *HarnessToolSpec {
	if spec == nil {
		return nil
	}
	switch spec.Name {
	case CalendarToolList, CalendarToolAdd, CalendarToolUpdate, CalendarToolDelete:
		if !slices.Contains(spec.Profiles, HarnessProfileEnclave) {
			registered := *spec
			registered.Profiles = append(slices.Clone(spec.Profiles), HarnessProfileEnclave)
			return &registered
		}
	}
	return spec
}
