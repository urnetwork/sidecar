//go:build !ios_extension && !sidecar_http

// Limits on the signed plan definitions (§30.4).

package sidecar

// Bounds which the definitions reader applies before exposing any plan.
type PlanSettings struct {
	// Maximum size of a plans line in bytes. Zero allows only an absent line.
	DefinitionLineMaxByteCount int
	// Maximum nesting depth of a plans line with its array at depth one.
	DefinitionMaxDepth int
	// Maximum size of each array in a definition, including scope and error lists.
	DefinitionMaxListCount int
	// Maximum UTF-8 byte count of each string in the line.
	DefinitionMaxStringByteCount int
	// Maximum byte count of a DNS host without its scheme or port.
	HostMaxByteCount int
}

// Bounds a two-plan policy line and the lists each provider can supply.
func DefaultPlanSettings() *PlanSettings {
	return &PlanSettings{
		DefinitionLineMaxByteCount:   32 * 1024,
		DefinitionMaxDepth:           8,
		DefinitionMaxListCount:       32,
		DefinitionMaxStringByteCount: 1024,
		HostMaxByteCount:             253,
	}
}
