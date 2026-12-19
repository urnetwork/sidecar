//go:build !ios_extension && !sidecar_http

// Synthetic Windows topology records are independent of the test machine.
package sidecar

import "testing"

// Count a processor once even with several group affinities. Refuse
// truncated results, records for caches and nonadvancing record sizes.
func TestHarnessHostsWindowsTopology(t *testing.T) {
	topology := make([]byte, 48+64)
	topology[4], topology[30], topology[32] = 48, 1, 3
	topology[48+4], topology[48+30], topology[48+32], topology[48+48] = 64, 2, 3, 1
	if harnessWindowsCores(topology, 5) != 2 || harnessWindowsCores(topology, 1) != 1 {
		t.Fatal("processor group or thread counted as a physical core")
	}
	for _, size := range []int{0, 31, 47, 49, 111} {
		if harnessWindowsCores(topology[:size], 5) != 0 {
			t.Fatalf("accepted truncated record at %d", size)
		}
	}
	for _, index := range []int{0, 4, 30, 48, 48 + 4, 48 + 30} {
		old := topology[index]
		topology[index] = 0
		if old == 0 {
			topology[index] = 2
		}
		if harnessWindowsCores(topology, 5) != 0 {
			t.Fatalf("accepted invalid relationship at byte %d", index)
		}
		topology[index] = old
	}
}
