//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The support log registry's seam for the end-to-end suite (DESIGN-COMPUTE §28.7, QD-1693): an event a component's
// registry file adds is generated Go, which a running test cannot compile, so a case that has added one there puts the
// same row here, and drives it into a real ring. Only the sidecar_testhooks build has it.

package sidecar

import (
	"fmt"
	"maps"
	"sync"
)

// Adds a code to component as the generator writes it, and counts the component's version up by one, until the answered
// restore runs. A ring opened meanwhile takes the event. Its fields are ones the registry declares. The registry is the
// process's, so a case restores it before the next one starts. Panics on a row the generator would refuse.
func AddSupportLogCodeForTest(component string, name string, number uint32, severity string, fieldNames ...string) (restore func()) {
	saved := supportLogRegistry
	refuse := func(what string) {
		panic(fmt.Sprintf("support log code %s.%s, %d: %s", component, name, number, what))
	}
	row := &supportLogCodeRow{name: name}
	for candidate, candidateName := range saved.components {
		if candidateName == component {
			row.component = candidate
		}
	}
	for candidate, candidateName := range supportLogSeverityNames {
		if candidateName == severity {
			row.severity = candidate
		}
	}
	if row.component == 0 || row.severity == 0 || saved.codes[SupportLogCode(number)] != nil {
		refuse("no such component or severity, or the number is taken")
	}
	for _, fieldName := range fieldNames {
		found := SupportLogFieldNumber(0)
		for candidate, field := range saved.fields {
			if field.name == fieldName {
				found = candidate
			}
		}
		if found == 0 {
			refuse("no field " + fieldName)
		}
		row.fields = append(row.fields, found)
	}
	added := *saved
	added.version += 1
	added.codes = maps.Clone(saved.codes)
	added.codes[SupportLogCode(number)] = row
	supportLogRegistry = &added
	var once sync.Once
	return func() {
		once.Do(func() {
			supportLogRegistry = saved
		})
	}
}
