//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
)

func testAgentxStartingPlan() *AgentWorkPlan {
	return &AgentWorkPlan{
		Goal: "Check files",
		Steps: []AgentWorkStep{{
			Id: "scan", Title: "Scan files", State: "in_progress",
			Count: &AgentWorkCount{Done: 1<<53 + 1, Total: math.MaxInt64, Unit: "files"},
		}},
	}
}

func TestAgentxWorkWriterBindsTheReviewedPlan(t *testing.T) {
	program := testProgramDefinition()
	program.Trusted, program.Favorite = true, true
	prepared := testAgentxPreparedFixture(t)
	write := func() []byte {
		t.Helper()
		data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), prepared, nil)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	prior := write()
	legacy, err := readAgentxArchive(bytes.NewReader(prior), nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := testAgentxStartingPlan()
	program.DeclaredWork = plan
	data := write()
	if plan.Steps[0].State != "in_progress" {
		t.Fatal("the writer changed the caller's plan")
	}
	plan.Steps[0].State = AgentWorkDoing
	if !bytes.Equal(write(), data) {
		t.Fatal("equivalent states did not produce the same bytes")
	}
	plan.Steps[0].Count.Done -= 1
	changed := write()
	program.DeclaredWork = nil
	if !bytes.Equal(write(), prior) {
		t.Fatal("removing the declaration changed the legacy archive")
	}

	// Import reads the declaration into the untrusted definition, bound by the same execution digest as the preview.
	for _, test := range []struct {
		data []byte
		done int64
		hash string
	}{
		{data: data, done: 1<<53 + 1, hash: "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff"},
		{data: changed, done: 1 << 53, hash: "cd1ab0b0eab9cad012f0e6f5604501e42120b918f868b74cc12cb4df30234d19"},
	} {
		preview, err := readAgentxWorkPreview(bytes.NewReader(test.data), nil)
		if err != nil || preview == nil || preview.executionSha256 == nil ||
			hex.EncodeToString(preview.executionSha256[:]) != test.hash {
			t.Fatalf("starting plan lost its execution digest for %d: %v", test.done, err)
		}
		want := testAgentxStartingPlan()
		want.Steps[0].State = AgentWorkDoing
		want.Steps[0].Count.Done = test.done
		if !reflect.DeepEqual(preview.declaredWork, want) {
			t.Fatalf("starting plan changed for %d", test.done)
		}
		imported, err := readAgentxArchive(bytes.NewReader(test.data), nil)
		if err != nil || !reflect.DeepEqual(imported.definition.DeclaredWork, want) {
			t.Fatalf("import lost the starting plan for %d: %v", test.done, err)
		}
		if hash, err := ProgramManifestSha256(imported.definition); err != nil || hex.EncodeToString(hash[:]) != test.hash {
			t.Fatalf("the imported definition's manifest hash differs from the preview's for %d: %v", test.done, err)
		}
		archive := preview.archive
		if archive.sourceSha256 != sha256.Sum256(test.data) || archive.definition.Trusted || archive.definition.Favorite ||
			!reflect.DeepEqual(archive.memberSha256, legacy.memberSha256) || !bytes.Equal(archive.schedule, legacy.schedule) ||
			!reflect.DeepEqual(archive.historyByteCount, legacy.historyByteCount) {
			t.Fatal("the declaration changed the archive's inventory, provenance or trust")
		}
	}
}

func TestAgentxWorkWriterRejectsInvalidOrUnboundPlans(t *testing.T) {
	const canary = "synthetic-private-starting-plan"
	program := testProgramDefinition()
	program.DeclaredWork = &AgentWorkPlan{Goal: canary + "\n"}
	check := func(rule agentxRefusal) {
		t.Helper()
		data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), nil, nil)
		if data != nil || !errors.Is(err, rule) || strings.Contains(err.Error(), canary) {
			t.Fatalf("expected only %v, got %d bytes, %v", rule, len(data), err)
		}
	}
	check("archive declared work")
	// The format's bounds come from the program settings, not the live Work tool's.
	program.DeclaredWork = testAgentxStartingPlan()
	settings := DefaultProgramSettings()
	settings.DeclaredWorkStepMaxCount = 0
	data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), nil, settings)
	if data != nil || !errors.Is(err, agentxRefusal("archive declared work")) {
		t.Fatalf("a plan past the configured step bound: %d bytes, %v", len(data), err)
	}
	program.Agents[0].Spec.Budget = &HarnessBudget{RunNanoUsd: 1<<53 + 1}
	check("archive execution manifest")
}

func TestAgentxWorkStagedPreviewAndExactArchiveLimits(t *testing.T) {
	program := testProgramDefinition()
	program.DeclaredWork = &AgentWorkPlan{Goal: "Check <files> & folders", OpenEnded: true}
	prepared := &agentxPreparedMembers{}
	data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), prepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultProgramSettings()
	settings.CompressedMaxByteCount = int64(len(data))
	settings.ExpandedMaxByteCount = int64(len(testAgentxWrittenTar(t, data)))
	for _, rule := range []agentxRefusal{"", "compressed archive bytes", "expanded archive bytes"} {
		limits := *settings
		switch rule {
		case "compressed archive bytes":
			limits.CompressedMaxByteCount -= 1
		case "expanded archive bytes":
			limits.ExpandedMaxByteCount -= 1
		}
		writer, err := newAgentxStaging(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		writeErr := writer.write(t.Context(), &output, program, testAgentxWrittenTime(), prepared, &limits)
		reader, err := newAgentxStaging(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		preview, readErr := reader.preview(t.Context(), bytes.NewReader(data), &limits)
		if len(reader.payloads) != 0 || len(writer.payloads) != 0 {
			t.Fatal("staged payloads remained after return")
		}
		if rule != "" {
			if output.Len() != 0 || preview != nil || !errors.Is(writeErr, rule) || !errors.Is(readErr, rule) {
				t.Fatalf("archive limit %q returned %d bytes, %v, %v", rule, output.Len(), writeErr, readErr)
			}
			continue
		}
		if writeErr != nil || !bytes.Equal(output.Bytes(), data) || readErr != nil || preview == nil ||
			preview.declaredWork == nil || !preview.declaredWork.OpenEnded || len(preview.declaredWork.Steps) != 0 ||
			preview.declaredWork.Goal != program.DeclaredWork.Goal || preview.executionSha256 == nil {
			t.Fatalf("open-ended plan at exact limits: %v, %v", writeErr, readErr)
		}
	}
}

// A closed history source distinguishes a length check from a read of that source.
func TestAgentxWorkWriterPreflightsWithHistory(t *testing.T) {
	closed := testAgentxPreparedBlob(t, make([]byte, 512))
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	prepared := &agentxPreparedMembers{sessions: []agentxPreparedSession{{agent: "alpha", body: closed}}}
	program := testProgramDefinition()
	program.DeclaredWork = testAgentxStartingPlan()
	program.DeclaredWork.Steps[0].Note = strings.Repeat("x", 180)
	work, err := programWorkBytes(program, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Enough payload space for either one plus the definition. Together they
	// leave no room for the other definition text.
	settings := DefaultProgramSettings()
	settings.ExpandedMaxByteCount = 2*agentxTarBlockSize + 7*3*agentxTarBlockSize + int64(len(work)) + closed.Size()
	if _, _, err := agentxDefinitionAllowance(testProgramDefinition(), prepared, nil, settings); err != nil {
		t.Fatalf("history alone should fit the preflight: %v", err)
	}
	withoutHistory := *settings
	withoutHistory.ExpandedMaxByteCount -= 3 * agentxTarBlockSize
	if _, _, err := agentxDefinitionAllowance(testProgramDefinition(), &agentxPreparedMembers{}, work, &withoutHistory); err != nil {
		t.Fatalf("the declaration alone should fit the preflight: %v", err)
	}
	data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), prepared, settings)
	if data != nil || !errors.Is(err, agentxRefusal("expanded archive bytes")) {
		t.Fatalf("the starting plan and session exceed the aggregate allowance: %v", err)
	}
}
