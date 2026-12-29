//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// Which lines of a VM's console a later boot wrote.

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The lines a VM's later boot wrote are the ones past the last boot line of an earlier one; a console that holds no such
// line is the later boot's whole. Of two evidence sequences the last is the enrolled boot's.
func TestCloudConsoleKeepsEachBootsLinesApart(t *testing.T) {
	line := func(sidecarId Id) string {
		return "ur-cloud-v1 boot sidecar_id=" + hex.EncodeToString(sidecarId.Bytes()) + " safety=" + string(bytes.Repeat([]byte("7"), 60)) + "\r\n"
	}
	first, second := testConfigId("the first boot"), testConfigId("the second boot")
	settings := defaultGcpCloudEnclaveEvidenceSettings()
	evidence := func(answer string) string {
		framed, err := FrameCloudEnclaveEvidence([]byte(answer), settings)
		if err != nil {
			t.Fatal(err)
		}
		return string(framed)
	}
	before := evidence("the first answer") + line(first)
	console := []byte(before + "Linux version\n" + evidence("an answer that never enrolled") + evidence("the second answer") + line(second))
	if sidecarId, found := lastCloudBootSidecar([]byte(before)); !found || sidecarId != first {
		t.Fatalf("the last boot line names %v, %t", sidecarId, found)
	}
	later := cloudConsoleAfterBoot(console, first)
	if observed, found, err := ParseCloudBootConsole(later, testCloudConsoleMaxByteCount); err != nil || !found || observed.SidecarId != second {
		t.Fatalf("the later boot's line: %+v, %t, %v", observed, found, err)
	}
	if _, _, err := ParseCloudBootConsole(console, testCloudConsoleMaxByteCount); err != ErrCloudBootConsoleConflict {
		t.Fatalf("the whole console: %v", err)
	}
	if _, _, err := ParseCloudEnclaveEvidenceConsole(later, settings); err != ErrCloudEnclaveEvidenceRecord {
		t.Fatalf("two sequences read as one: %v", err)
	}
	if answer, found, err := ParseCloudEnclaveEvidenceConsole(lastCloudEnclaveEvidence(later), settings); err != nil || !found || string(answer) != "the second answer" {
		t.Fatalf("the last sequence: %q, %t, %v", answer, found, err)
	}
	if !bytes.Equal(cloudConsoleAfterBoot(console, testConfigId("no boot")), console) {
		t.Fatal("a console without the line was cut")
	}
	if _, found := lastCloudBootSidecar([]byte("Linux version\n" + line(first)[:40])); found {
		t.Fatal("a fragment named a sidecar")
	}
}

// The console bound the test reads under.
const testCloudConsoleMaxByteCount = 1024 * 1024
