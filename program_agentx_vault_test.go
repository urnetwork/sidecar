//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Pseudorandom text, so the compressed archive is as large as the expanded one.
func testAgentxVaultText(seed byte, size int) string {
	data := make([]byte, size)
	random := rand.NewChaCha8([32]byte{seed})
	random.Read(data)
	return base64.StdEncoding.EncodeToString(data)
}

// The first usable path of the .agentx entry (§29.8, PROG-M13-07; QD-641): an enrolled device on its native sealed
// store writes a program to its vault, reads the signed version back, exports it to a file through the bounded entry
// with a working set smaller than the program, and imports that file again. Every payload past the working set
// spills to sealed scratch, and the scratch is gone when each call returns.
func TestAgentxEnrolledDeviceRoundTripsAVaultProgramPastItsWorkingSet(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	device := world.device(true)
	const workingSet = 64 * 1024
	const canary = "synthetic archive spill canary"
	archiveHost := sidecar.EnrolledAgentxHostForTest(t, device.sidecarId, device.key.Seed(), world.clock, workingSet, canary)
	host := archiveHost.Host
	record, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(device.tap, func() sidecar.RecordAuthView { return world.auth.Tip() })
	if err := record.PrepareDirectWrites(ctx); err != nil {
		t.Fatal(err)
	}
	if err := record.DrainSpool(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := host.ProgramStore()
	if err != nil {
		t.Fatal(err)
	}

	// Three agents of about 128 KiB of instructions each: every one alone is past the working set.
	program := testVaultProgram()
	program.Agents[0].Spec.Instructions = canary + "\n" + testAgentxVaultText(1, 96*1024)
	for i, name := range []string{"drafter", "checker"} {
		program.Agents = append(program.Agents, sidecar.ProgramAgent{Spec: sidecar.HarnessAgentSpec{
			Name: name, Model: "example-model", Profile: sidecar.HarnessProfileLocal,
			Instructions: testAgentxVaultText(byte(2+i), 96*1024),
		}, Role: "Helper"})
		program.Edges = append(program.Edges, sidecar.ProgramEdge{From: "entry", To: name, Kind: sidecar.ProgramEdgeLaunches})
	}
	world.clock.Advance(time.Second)
	ref := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{ref}); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(ctx, program.Id)
	if err != nil || version.EntryId != ref.EntryId || len(version.Program.Agents) != 3 {
		t.Fatalf("read the signed definition back: %v", err)
	}

	path := filepath.Join(t.TempDir(), "program.agentx")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	created := world.clock.Now()
	err = archiveHost.Export(ctx, file, version.Program, created)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatalf("export: %v, %v", err, closeErr)
	}
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := sidecar.EncodeAgentxForTest(version.Program, created)
	if err != nil || !bytes.Equal(written, want) || len(written) <= 3*workingSet {
		t.Fatalf("the bounded export differs from the writer's archive (%d bytes): %v", len(written), err)
	}
	exportSpills := archiveHost.Spills()
	if exportSpills == 0 || archiveHost.PlaintextSpills() != 0 {
		t.Fatalf("the export spilled %d payloads, %d of them not sealed", exportSpills, archiveHost.PlaintextSpills())
	}
	archiveHost.RequireStagingRemoved(t)

	file, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	definition, digest, err := archiveHost.Import(ctx, file)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatalf("import: %v, %v", err, closeErr)
	}
	if archiveHost.Spills() <= exportSpills || archiveHost.PlaintextSpills() != 0 {
		t.Fatalf("the import spilled %d payloads, %d of them not sealed", archiveHost.Spills()-exportSpills, archiveHost.PlaintextSpills())
	}
	archiveHost.RequireStagingRemoved(t)
	if digest != sha256.Sum256(written) || definition.Id != program.Id || definition.Trusted || definition.Favorite ||
		len(definition.Agents) != 3 || !slices.Equal(definition.Edges, version.Program.Edges) {
		t.Fatal("the import did not answer the file's digest and an untrusted copy of the definition")
	}
	for i, agent := range definition.Agents {
		if agent.Spec.Instructions != version.Program.Agents[i].Spec.Instructions || agent.Spec.Name != version.Program.Agents[i].Spec.Name {
			t.Fatalf("agent %d's instructions changed through the archive", i)
		}
	}
	exported, err := sidecar.ProgramManifestSha256(version.Program)
	if err != nil {
		t.Fatal(err)
	}
	if imported, err := sidecar.ProgramManifestSha256(definition); err != nil || imported != exported {
		t.Fatalf("the imported manifest hash differs: %v", err)
	}
}
