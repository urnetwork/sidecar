//go:build js

// The js/wasm legs (check/legs_test.go), each a browser Worker's: the page Worker's sidecar_http leg, sdk's js build
// and the tests' js leg. Their defaults are the desktop daemon's but for what owner decision 815 gives a Worker, so
// that M13a's page Worker starts inside its 64 MiB heap (§18.4): §6.6's mobile values, §5.9's wasm pass cost, a 32 MiB
// budget, one search at a time in the targets row's 8 MiB beside the version-table pages and one sync round, as
// DESIGN-DETAILS 7.2.1 gives page Workers (ApplyWorkerSidecarSearchSettings), and evs uploads one at a time, since Go's
// fetch transport holds each request's whole body (ApplyWorkerEvsSettings). The design holds only mobile to 1 MiB
// diffs, 2 transfers and 1 MiB map parts (§11.11's mobile row, DESIGN-DETAILS 9.2.2) and gives the Worker a 64 MiB
// heap, not R-EVS-14's 4 MiB, so the Worker keeps the desktop's other evs values; its main sets §18.4's other search
// values, which differ between the page Worker and the extension's.

package sidecar

// This leg's class.
const sidecarSettingsLeg = sidecarLegWorker
