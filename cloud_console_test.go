//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Synthetic, offline controls for reading a cloud boot observation.

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

const (
	testCloudBootConsoleId     = "0123456789abcdef0123456789abcdef"
	testCloudBootConsoleSafety = "012345678901234567890123456789012345678901234567890123456789"
	testCloudBootConsoleRecord = "ur-cloud-v1 boot sidecar_id=" + testCloudBootConsoleId + " safety=" + testCloudBootConsoleSafety
)

// Ordinary console text and evidence records can surround a boot record. Only complete boot lines count.
func TestCloudConsoleReadsCompleteBootLines(t *testing.T) {
	sidecarId, err := ParseId(testCloudBootConsoleId)
	if err != nil {
		t.Fatal(err)
	}
	diagnostics := "Starting services\nur-cloud-v1 bootloader ready\nur-cloud-v1 evidence 1/2 Zml4dHVyZQ\n"
	fragment := strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleId, "1123456789abcdef0123456789abcdef", 1)
	for _, output := range []string{"", diagnostics, diagnostics + fragment} {
		got, found, err := ParseCloudBootConsole([]byte(output), int64(len(output))+1)
		if err != nil || found || got != (CloudBootObservation{}) {
			t.Errorf("console without a complete boot record returned %+v, found %t, error %v", got, found, err)
		}
	}

	output := diagnostics + testCloudBootConsoleRecord + "\r\n" + testCloudBootConsoleRecord + "\n" + fragment
	got, found, err := ParseCloudBootConsole([]byte(output), int64(len(output)))
	want := CloudBootObservation{SidecarId: sidecarId, SafetyNumber: testCloudBootConsoleSafety}
	if err != nil || !found || got != want {
		t.Fatalf("complete boot records returned %+v, found %t, error %v, want %+v", got, found, err, want)
	}
}

// Malformed complete records refuse the snapshot even after a valid boot record.
func TestCloudConsoleRefusesMalformedBootLines(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{name: "missing fields", line: "ur-cloud-v1 boot"},
		{name: "wrong separator", line: strings.Replace(testCloudBootConsoleRecord, "boot ", "boot\t", 1)},
		{name: "short id", line: strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleId, testCloudBootConsoleId[:31], 1)},
		{name: "dashed id", line: strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleId, "01234567-89ab-cdef-0123-456789abcdef", 1)},
		{name: "nonhex id", line: strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleId, "z"+testCloudBootConsoleId[1:], 1)},
		{name: "zero id", line: strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleId, strings.Repeat("0", 32), 1)},
		{name: "short safety number", line: testCloudBootConsoleRecord[:len(testCloudBootConsoleRecord)-1]},
		{name: "nondigit safety number", line: testCloudBootConsoleRecord[:len(testCloudBootConsoleRecord)-1] + "x"},
		{name: "trailing fields", line: testCloudBootConsoleRecord + " extra=1"},
	}
	for _, c := range cases {
		output := testCloudBootConsoleRecord + "\n" + c.line + "\n"
		got, found, err := ParseCloudBootConsole([]byte(output), int64(len(output)))
		if !errors.Is(err, ErrCloudBootConsoleRecord) || found || got != (CloudBootObservation{}) {
			t.Errorf("%s returned %+v, found %t, error %v", c.name, got, found, err)
		}
	}
}

// A second completed record may repeat the first observation. A disagreement in either field is refused.
func TestCloudConsoleTwoBootLinesRefused(t *testing.T) {
	lines := []string{
		strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleId, "1123456789abcdef0123456789abcdef", 1),
		strings.Replace(testCloudBootConsoleRecord, testCloudBootConsoleSafety, "1"+testCloudBootConsoleSafety[1:], 1),
	}
	for _, line := range lines {
		output := testCloudBootConsoleRecord + "\n" + line + "\n"
		got, found, err := ParseCloudBootConsole([]byte(output), int64(len(output)))
		if !errors.Is(err, ErrCloudBootConsoleConflict) || found || got != (CloudBootObservation{}) {
			t.Errorf("different boot records returned %+v, found %t, error %v", got, found, err)
		}
	}
}

// The caller's console byte budget applies to the entire snapshot, including unrelated lines.
func TestCloudConsoleEnforcesBootByteLimit(t *testing.T) {
	output := []byte("Starting services\n" + testCloudBootConsoleRecord + "\n")
	for _, limit := range []int64{-1, 0, int64(len(output)) - 1} {
		got, found, err := ParseCloudBootConsole(output, limit)
		if !errors.Is(err, ErrCloudBootConsoleLimit) || found || got != (CloudBootObservation{}) {
			t.Errorf("limit %d returned %+v, found %t, error %v", limit, got, found, err)
		}
	}
	if _, found, err := ParseCloudBootConsole(output, int64(len(output))); err != nil || !found {
		t.Fatalf("an exact budget returned found %t, error %v", found, err)
	}
}
