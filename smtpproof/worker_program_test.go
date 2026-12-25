//go:build !js && !smtpproof_part

package smtpproof

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// What ur.io's second program may need while it proves: a phone's browser gives a page little more than a few hundred
// MiB, and the page's own program is there too.
const testWorkerProgramMaxByteCount = 256 << 20

// ur.io's second program itself (cmd/smtpproofworker), built as the page gets it and run in Node, proves the real parts
// of a mail in each suite, and one that is as large as a DATA mail has. The edge's check takes each proof. It says no to
// what isn't a request and goes on with the next. It links nothing of the core. The log has each part's time and memory.
func TestProofWorkerProgramProvesRealParts(t *testing.T) {
	environment := append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	goCommand := func(args ...string) string {
		t.Helper()
		command := exec.Command("go", args...)
		command.Env, command.Stderr = environment, os.Stderr
		out, err := command.Output()
		if err != nil {
			t.Fatalf("go %s: %v", strings.Join(args, " "), err)
		}
		return strings.TrimSpace(string(out))
	}
	const program = "./cmd/smtpproofworker"
	if packages := strings.Fields(goCommand("list", "-deps", "-tags", "smtpproof_part", program)); slices.Contains(packages, "github.com/urnetwork/sidecar") {
		t.Error("the program links the core")
	}
	directory := t.TempDir()
	programPath := filepath.Join(directory, "program.wasm")
	goCommand("build", "-tags", "smtpproof_part", "-ldflags", "-s -w", "-o", programPath, program)
	wasmExecPath := filepath.Join(goCommand("env", "GOROOT"), "lib", "wasm", "wasm_exec.js")

	largeCapture := func(t *testing.T, leg *testTlsLeg) *testCapturedParts {
		settings := DefaultProverSettings()
		settings.ForceData = true
		line := strings.Repeat("a", 76) + "\r\n"
		return testCapture(t, leg, testMxDefaults(), settings, testJob(strings.Repeat(line, 2*settings.DataRecordByteCount/len(line)), "bob"))
	}
	legs := testTlsLegs()
	chacha := legs[slices.IndexFunc(legs, func(leg *testTlsLeg) bool { return leg.name == "tls13 chacha" })]
	type testLeg struct {
		name    string
		leg     *testTlsLeg
		capture func(t *testing.T, leg *testTlsLeg) *testCapturedParts
	}
	all := []*testLeg{{name: "a large DATA mail", leg: chacha, capture: largeCapture}}
	for _, leg := range legs {
		all = append(all, &testLeg{name: leg.name, leg: leg, capture: testBdatCapture})
	}
	for _, one := range all {
		t.Run(one.name, func(t *testing.T) {
			directory := t.TempDir()
			var requestPaths []string
			request := func(octets []byte) {
				path := filepath.Join(directory, fmt.Sprintf("request-%d", len(requestPaths)))
				if err := os.WriteFile(path, octets, 0o600); err != nil {
					t.Fatal(err)
				}
				requestPaths = append(requestPaths, path)
			}
			// no request at all, a statement longer than the request, and a statement that isn't one
			refused := [][]byte{{}, {0, 0, 1, 0, 1}, {0, 0, 0, 1, 1, 1}}
			for _, octets := range refused {
				request(octets)
			}
			var statements [][]byte
			for _, part := range testHandedParts(t, one.leg, one.capture(t, one.leg)) {
				statement, err := encodePartStatement(part.statement)
				if err != nil {
					t.Fatal(err)
				}
				witness, err := encodePartWitness(part.witness)
				if err != nil {
					t.Fatal(err)
				}
				statements = append(statements, statement)
				request(slices.Concat(binary.BigEndian.AppendUint32(nil, uint32(len(statement))), statement, witness))
			}
			command := exec.Command("node", append([]string{filepath.Join("testdata", "worker", "run.mjs"), wasmExecPath, programPath}, requestPaths...)...)
			command.Stderr = os.Stderr
			out, err := command.Output()
			if err != nil {
				t.Fatalf("the program in Node: %v", err)
			}
			lines := json.NewDecoder(bytes.NewReader(out))
			var proveTime time.Duration
			for i, path := range requestPaths {
				var ran struct {
					Milliseconds    float64 `json:"milliseconds"`
					MemoryByteCount int64   `json:"memoryByteCount"`
				}
				if err := lines.Decode(&ran); err != nil {
					t.Fatal(err)
				}
				answer, err := os.ReadFile(path + ".answer")
				if err != nil {
					t.Fatal(err)
				}
				if i < len(refused) {
					if !bytes.Equal(answer, []byte{0}) {
						t.Errorf("request %d was answered with %d octets", i, len(answer))
					}
					continue
				}
				statement := statements[i-len(refused)]
				if len(answer) < 2 || answer[0] != 1 {
					t.Fatalf("part %d: no proof", i-len(refused)+1)
				}
				settings := DefaultPartVerifySettings()
				witnessBits, _, _, err := partCost(context.Background(), settings, statement)
				if err != nil {
					t.Fatal(err)
				}
				if err := VerifyPartStatement(context.Background(), settings, statement, bytes.NewReader(answer[1:])); err != nil {
					t.Errorf("part %d: %v", i-len(refused)+1, err)
				}
				took := time.Duration(ran.Milliseconds * float64(time.Millisecond))
				proveTime += took
				t.Logf("part %d: %d witness bits, %d proof octets, proven in %v, %d MiB of memory", i-len(refused)+1, witnessBits, len(answer)-1, took.Round(time.Millisecond), ran.MemoryByteCount>>20)
				if testWorkerProgramMaxByteCount < ran.MemoryByteCount {
					t.Errorf("part %d: the program grew to %d octets", i-len(refused)+1, ran.MemoryByteCount)
				}
			}
			t.Logf("%d parts proven in %v", len(statements), proveTime.Round(time.Millisecond))
		})
	}
}
