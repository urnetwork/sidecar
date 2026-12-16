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
	prepared.declaredWork = plan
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
	prepared.declaredWork = nil
	if !bytes.Equal(write(), prior) {
		t.Fatal("removing the declaration changed the legacy archive")
	}

	// Only an explicit preview can read a declaration until import supports it.
	requireAgentxRefused(t, "work on ordinary import", data, nil, agentxRefusal("archive manifest"))
	for _, test := range []struct {
		data []byte
		done int64
		hash string
	}{
		{data, 1<<53 + 1, "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff"},
		{changed, 1 << 53, "cd1ab0b0eab9cad012f0e6f5604501e42120b918f868b74cc12cb4df30234d19"},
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
	prepared := &agentxPreparedMembers{declaredWork: &AgentWorkPlan{Goal: canary + "\n"}}
	check := func(rule agentxRefusal) {
		t.Helper()
		data, err := encodeAgentxPreparedDefinition(program, testAgentxWrittenTime(), prepared, nil)
		if data != nil || !errors.Is(err, rule) || strings.Contains(err.Error(), canary) {
			t.Fatalf("expected only %v, got %d bytes, %v", rule, len(data), err)
		}
	}
	check("archive declared work")
	prepared.declaredWork = testAgentxStartingPlan()
	program.Agents[0].Spec.Budget = &HarnessBudget{RunNanoUsd: 1<<53 + 1}
	check("archive execution manifest")
}

func TestAgentxWorkStagedPreviewAndExactArchiveLimits(t *testing.T) {
	program := testProgramDefinition()
	prepared := &agentxPreparedMembers{declaredWork: &AgentWorkPlan{Goal: "Check <files> & folders", OpenEnded: true}}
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
			preview.declaredWork.Goal != prepared.declaredWork.Goal || preview.executionSha256 == nil {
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
	prepared := &agentxPreparedMembers{
		declaredWork: testAgentxStartingPlan(),
		sessions:     []agentxPreparedSession{{agent: "alpha", body: closed}},
	}
	prepared.declaredWork.Steps[0].Note = strings.Repeat("x", 180)
	work, err := encodeProgramDeclaredWork(prepared.declaredWork, nil)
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
	data, err := encodeAgentxPreparedDefinition(testProgramDefinition(), testAgentxWrittenTime(), prepared, settings)
	if data != nil || !errors.Is(err, agentxRefusal("expanded archive bytes")) {
		t.Fatalf("the starting plan and session exceed the aggregate allowance: %v", err)
	}
}
