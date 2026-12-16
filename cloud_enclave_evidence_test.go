//go:build !ios_extension && !sidecar_http && !sidecar_page

// Synthetic console snapshots. No evidence in these tests carries an admission claim.

package sidecar_test

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/heapprobe"
)

// Small parts put several independently encoded records into a short console snapshot.
func testCloudEnclaveEvidenceSettings() sidecar.CloudEnclaveEvidenceSettings {
	return sidecar.CloudEnclaveEvidenceSettings{
		ConsoleMaxByteCount:  1024,
		EvidenceMaxByteCount: 64,
		PartByteCount:        2,
	}
}

// A golden wire example exercises the URL alphabet, a short final part and fresh storage in both directions.
func TestCloudEnclaveEvidenceConsoleRoundTrip(t *testing.T) {
	settings := testCloudEnclaveEvidenceSettings()
	evidence := []byte{0xfb, 0xff, 'a', 'b', 0}
	const wire = "ur-cloud-v1 evidence 1/3 -_8\nur-cloud-v1 evidence 2/3 YWI\nur-cloud-v1 evidence 3/3 AA\n"
	framed, err := sidecar.FrameCloudEnclaveEvidence(evidence, settings)
	if err != nil || string(framed) != wire {
		t.Fatalf("framing the golden example returned %q, error %v", framed, err)
	}
	want := bytes.Clone(evidence)
	clear(evidence)
	if string(framed) != wire {
		t.Fatal("the guest frame aliases its input")
	}
	answer, found, err := sidecar.ParseCloudEnclaveEvidenceConsole(framed, settings)
	clear(framed)
	if err != nil || !found || !bytes.Equal(answer, want) || cap(answer) != len(answer) {
		t.Fatalf("golden answer returned %x, found %t, error %v", answer, found, err)
	}

	for _, width := range []int{1, 2, 3, 4, 8, 17, math.MaxInt} {
		settings.PartByteCount = width
		settings.ConsoleMaxByteCount = math.MaxInt
		settings.EvidenceMaxByteCount = math.MaxInt
		for length := 1; length <= 101; length++ {
			input := bytes.Repeat([]byte{byte(length)}, length)
			output, err := sidecar.FrameCloudEnclaveEvidence(input, settings)
			if err != nil {
				t.Fatalf("length %d, part width %d, frame error %v", length, width, err)
			}
			got, ok, err := sidecar.ParseCloudEnclaveEvidenceConsole(output, settings)
			if err != nil || !ok || !bytes.Equal(got, input) {
				t.Fatalf("length %d, part width %d, found %t, parse error %v", length, width, ok, err)
			}
		}
	}
}

// The first evidence line and boot identity use the boot parser's synthetic fixtures.
// Logs and boot records may interrupt a sequence without becoming part of its answer.
func TestCloudEnclaveEvidenceConsoleInterleaved(t *testing.T) {
	settings := testCloudEnclaveEvidenceSettings()
	settings.PartByteCount = 7
	boot := "ur-cloud-v1 boot sidecar_id=0123456789abcdef0123456789abcdef safety=" + strings.Repeat("0123456789", 6)
	output := "Starting services\nur-cloud-v1 evidence 1/2 Zml4dHVyZQ\r\n" + boot +
		"\nordinary log\nur-cloud-v1 evidence-reader active\nur-cloud-v1 evidence 2/2 IQ\r\nlog fragment"
	got, ok, err := sidecar.ParseCloudEnclaveEvidenceConsole([]byte(output), settings)
	if err != nil || !ok || string(got) != "fixture!" {
		t.Fatalf("interleaved answer returned %q, found %t, error %v", got, ok, err)
	}
}

// Every proper prefix, including a last line missing only its newline, withholds the entire answer.
func TestCloudEnclaveEvidenceConsoleIncomplete(t *testing.T) {
	settings := testCloudEnclaveEvidenceSettings()
	const wire = "ur-cloud-v1 evidence 1/2 YQ\nur-cloud-v1 evidence 2/2 Yg\r\n"
	check := func(output string) {
		t.Helper()
		got, ok, err := sidecar.ParseCloudEnclaveEvidenceConsole([]byte(output), settings)
		if err != nil || ok || got != nil {
			t.Fatalf("incomplete snapshot of length %d returned bytes %d, found %t, error %v", len(output), len(got), ok, err)
		}
	}
	check("ur-cloud-v1 boot ready\n")
	check(wire + "ur-cloud-v1 evidence 1/1 Wg")
	for end := range len(wire) {
		check(wire[:end])
	}
	got, ok, err := sidecar.ParseCloudEnclaveEvidenceConsole([]byte(wire), settings)
	if err != nil || !ok || string(got) != "ab" {
		t.Fatalf("fresh complete snapshot returned %q, found %t, error %v", got, ok, err)
	}
}

// No malformed complete record, duplicate or conflicting sequence may expose even a valid prefix.
func TestCloudEnclaveEvidenceConsoleRefusals(t *testing.T) {
	settings := testCloudEnclaveEvidenceSettings()
	const first = "ur-cloud-v1 evidence 1/2 YQ\n"
	const last = "ur-cloud-v1 evidence 2/2 Yg\n"
	const one = "ur-cloud-v1 evidence 1/1 YQ\n"
	inputs := []string{
		last, last + first, first + first + last, first + last + last, one + one, one + first + last,
		first + "ur-cloud-v1 evidence 2/3 Yg\n", first + "ur-cloud-v1 evidence 1/2 Wg\n" + last,
		one + "ur-cloud-v1 evidence\n", one + "ur-cloud-v1 evidence\t1/1 Wg\n",
		"ur-cloud-v1 evidence 1/3 YQ\nur-cloud-v1 evidence 3/3 Yg\n",
	}
	for _, fields := range []string{
		"0/1 YQ", "1/0 YQ", "2/1 YQ", "01/1 YQ", "1/01 YQ", "1/+1 YQ", "-1/1 YQ",
		"1 1 YQ", "/1 YQ", "1/ YQ", "1//1 YQ", "1/1", "1/1 ", " 1/1 YQ", "1/1  YQ",
		"1/1 YQ ", "1/1 A", "1/1 YQ==", "1/1 YR", "1/1 YWJ", "1/1 Y\rQ", "1/1 +/8", "1/1 A!",
		"1/18446744073709551616 YQ", strings.Repeat("9", 128) + "/1 YQ",
	} {
		inputs = append(inputs, "ur-cloud-v1 evidence "+fields+"\n")
	}
	for i, output := range inputs {
		got, ok, err := sidecar.ParseCloudEnclaveEvidenceConsole([]byte(output), settings)
		if !errors.Is(err, sidecar.ErrCloudEnclaveEvidenceRecord) || ok || got != nil {
			t.Errorf("malformed case %d returned bytes %d, found %t, error %v", i, len(got), ok, err)
		}
	}
}

// All budgets apply to both writing and reading, including unrelated console bytes and declared part counts.
func TestCloudEnclaveEvidenceConsoleLimits(t *testing.T) {
	settings := testCloudEnclaveEvidenceSettings()
	const wire = "ur-cloud-v1 evidence 1/2 YWI\nur-cloud-v1 evidence 2/2 Yw\n"
	settings.ConsoleMaxByteCount = len(wire)
	settings.EvidenceMaxByteCount = 3
	encode := func(limits sidecar.CloudEnclaveEvidenceSettings) {
		t.Helper()
		got, err := sidecar.FrameCloudEnclaveEvidence([]byte("abc"), limits)
		if !errors.Is(err, sidecar.ErrCloudEnclaveEvidenceLimit) || got != nil {
			t.Fatalf("frame over budget returned bytes %d, error %v", len(got), err)
		}
	}
	decode := func(output string, limits sidecar.CloudEnclaveEvidenceSettings) {
		t.Helper()
		got, found, err := sidecar.ParseCloudEnclaveEvidenceConsole([]byte(output), limits)
		if !errors.Is(err, sidecar.ErrCloudEnclaveEvidenceLimit) || found || got != nil {
			t.Fatalf("answer over budget returned bytes %d, found %t, error %v", len(got), found, err)
		}
	}
	if got, err := sidecar.FrameCloudEnclaveEvidence(nil, settings); !errors.Is(err, sidecar.ErrCloudEnclaveEvidenceRecord) || got != nil {
		t.Fatalf("empty answer returned bytes %d, error %v", len(got), err)
	}
	for _, bad := range []int{-1, 0} {
		for field := range 3 {
			limits := settings
			switch field {
			case 0:
				limits.ConsoleMaxByteCount = bad
			case 1:
				limits.EvidenceMaxByteCount = bad
			case 2:
				limits.PartByteCount = bad
			}
			encode(limits)
			decode("", limits)
		}
	}
	framed, err := sidecar.FrameCloudEnclaveEvidence([]byte("abc"), settings)
	if err != nil || string(framed) != wire || cap(framed) != len(wire) {
		t.Fatalf("exact frame budget returned %q, error %v", framed, err)
	}
	answer, found, err := sidecar.ParseCloudEnclaveEvidenceConsole(framed, settings)
	if err != nil || !found || string(answer) != "abc" {
		t.Fatalf("exact answer budget returned %q, found %t, error %v", answer, found, err)
	}
	decode("x"+wire, settings)
	decode("ur-cloud-v1 evidence 1/1000000000 YQ\n", settings)
	wide := settings
	wide.ConsoleMaxByteCount = math.MaxInt
	wide.EvidenceMaxByteCount = math.MaxInt
	wide.PartByteCount = math.MaxInt
	got, ready, err := sidecar.ParseCloudEnclaveEvidenceConsole([]byte("ur-cloud-v1 evidence 1/1000000 YQ\n"), wide)
	if err != nil || ready || got != nil {
		t.Fatalf("a large incomplete count returned bytes %d, found %t, error %v", len(got), ready, err)
	}
	limits := settings
	limits.ConsoleMaxByteCount--
	encode(limits)
	decode(wire, limits)
	limits = settings
	limits.EvidenceMaxByteCount--
	encode(limits)
	decode(wire, limits)
	limits = settings
	limits.PartByteCount--
	decode(wire, limits)
}

// Sample the simultaneous frame and answer in a stopped-world child over many times the working-set limit.
func TestCloudEnclaveEvidenceConsoleWorkingSet(t *testing.T) {
	const limit = 4 * 1024 * 1024
	settings := sidecar.CloudEnclaveEvidenceSettings{
		ConsoleMaxByteCount:  1024 * 1024,
		EvidenceMaxByteCount: 720 * 1024,
		PartByteCount:        768,
	}
	input := bytes.Repeat([]byte{0xa7}, settings.EvidenceMaxByteCount)
	heapprobe.Run(t, "cloud enclave evidence", func() {
		for i := range 32 {
			framed, err := sidecar.FrameCloudEnclaveEvidence(input, settings)
			if err != nil {
				t.Fatal(err)
			}
			got, found, err := sidecar.ParseCloudEnclaveEvidenceConsole(framed, settings)
			if err != nil || !found || !bytes.Equal(got, input) {
				t.Fatalf("iteration %d, found %t, error %v", i, found, err)
			}
			if i == 31 {
				heapprobe.Sample()
			}
			runtime.KeepAlive(framed)
			runtime.KeepAlive(got)
		}
	}, limit)
	runtime.KeepAlive(input)
}
