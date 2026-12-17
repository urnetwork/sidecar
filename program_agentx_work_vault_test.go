//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The first usable path of a declared starting plan (UI-27/28 item 8, QD-1839): an enrolled device approves a vault
// version of a program that declares its entry agent's starting plan, reads the signed version back, exports it to a
// file through the bounded .agentx entry, and previews that file for review. The preview shows the same steps and the
// execution digest the vault version's standing approval covers, import reads the same untrusted declaration, and
// the plan, larger than the device's archive working set, reaches the staging only sealed.
func TestAgentxEnrolledDeviceExportsAndPreviewsADeclaredStartingPlan(t *testing.T) {
	ctx := t.Context()
	world := newTestRecordWorld(t)
	world.clock.Advance(time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC).Sub(world.clock.Now()))
	device := world.device(true)
	const workingSet = 1024
	const canary = "synthetic starting plan canary"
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

	// The person saves a prompt program, then approves a version that declares where its entry agent starts.
	program := testVaultProgram()
	root := testPutVaultProgram(t, store, program, nil, sidecar.RecordSourceObserved)
	plan := &sidecar.AgentWorkPlan{Goal: canary}
	for i := range 24 {
		step := sidecar.AgentWorkStep{
			Id: fmt.Sprintf("step-%02d", i), Title: fmt.Sprintf("Review part %d of the example ", i) + strings.Repeat("x", 60),
			State: sidecar.AgentWorkTodo,
		}
		if i == 0 {
			step.State, step.Count = sidecar.AgentWorkDoing, &sidecar.AgentWorkCount{Done: 1<<53 + 1, Total: 1<<53 + 7, Unit: "files"}
		}
		plan.Steps = append(plan.Steps, step)
	}
	program.DeclaredWork = plan
	world.clock.Advance(time.Second)
	approved := testPutVaultProgram(t, store, program, &root.EntryId, sidecar.RecordSourceApprover)
	if err := record.Land(ctx, []*sidecar.RecordEntryRef{root, approved}); err != nil {
		t.Fatal(err)
	}
	version, err := store.Get(ctx, program.Id)
	if err != nil || version.EntryId != approved.EntryId || !reflect.DeepEqual(version.Program.DeclaredWork, plan) {
		t.Fatalf("read the signed declaration back: %v", err)
	}
	approval, err := sidecar.ProgramManifestSha256(version.Program)
	if err != nil {
		t.Fatal(err)
	}
	undeclared := *version.Program
	undeclared.DeclaredWork = nil
	if legacy, err := sidecar.ProgramManifestSha256(&undeclared); err != nil || legacy == approval {
		t.Fatalf("the declaration is not a member of the execution manifest: %v", err)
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
	if err != nil || !bytes.Equal(written, want) {
		t.Fatalf("the bounded export differs from the writer's archive: %v", err)
	}
	exportSpills := archiveHost.Spills()
	if exportSpills == 0 || archiveHost.PlaintextSpills() != 0 {
		t.Fatalf("the export spilled %d payloads, %d of them not sealed", exportSpills, archiveHost.PlaintextSpills())
	}
	archiveHost.RequireStagingRemoved(t)

	// The review sheet's data: the untrusted definition, the declared steps and the digest an approval would cover.
	file, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	definition, steps, execution, err := archiveHost.Preview(ctx, file)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatalf("preview: %v, %v", err, closeErr)
	}
	previewSpills := archiveHost.Spills()
	if previewSpills <= exportSpills || archiveHost.PlaintextSpills() != 0 {
		t.Fatalf("the preview spilled %d payloads, %d of them not sealed", previewSpills-exportSpills, archiveHost.PlaintextSpills())
	}
	archiveHost.RequireStagingRemoved(t)
	if !reflect.DeepEqual(steps, plan) || execution == nil || *execution != approval {
		t.Fatal("the preview did not show the approved steps bound to the vault version's execution digest")
	}
	if definition.Trusted || definition.Favorite || definition.Id != program.Id || !reflect.DeepEqual(definition.DeclaredWork, plan) {
		t.Fatal("the preview did not answer an untrusted copy of the declaring definition")
	}

	// Import reads the same declaration into its untrusted definition under the same digest.
	file, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	imported, digest, err := archiveHost.Import(ctx, file)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatalf("import: %v, %v", err, closeErr)
	}
	archiveHost.RequireStagingRemoved(t)
	if digest != sha256.Sum256(written) || imported.Trusted || !reflect.DeepEqual(imported.DeclaredWork, plan) {
		t.Fatal("the import did not answer the file's digest and an untrusted copy of the declaration")
	}
	if hash, err := sidecar.ProgramManifestSha256(imported); err != nil || hash != approval {
		t.Fatalf("the imported execution digest differs from the approved version's: %v", err)
	}
}
