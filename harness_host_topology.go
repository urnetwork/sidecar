//go:build !ios_extension && !sidecar_http

// Count Windows processor cores without relying on a fixed group count.
package sidecar

import "encoding/binary"

// Each RelationProcessorCore record represents one physical core and
// may contain several affinity masks. Hardware threads share that core.
// Refuse a truncated array instead of reporting a partial topology.
func harnessWindowsCores(records []byte, logical int) int {
	cores := 0
	for len(records) > 0 {
		if len(records) < 32 || binary.LittleEndian.Uint32(records) != 0 {
			return 0
		}
		size := int(binary.LittleEndian.Uint32(records[4:]))
		groups := int(binary.LittleEndian.Uint16(records[30:]))
		if groups == 0 || size > len(records) || size < 32+12*groups {
			return 0
		}
		cores++
		records = records[size:]
	}
	// The process can be limited to a subset of the installed CPUs.
	return min(logical, cores)
}
