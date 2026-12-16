//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
)

// Force every nonempty member through the enrolled store, including the manifest's second reader.
func TestAgentxWorkPreviewSealedStaging(t *testing.T) {
	backend, store := testAgentxStageStore(t)
	program := testProgramDefinition()
	prepared := testAgentxPreparedFixture(t)
	prepared.declaredWork = testAgentxStartingPlan()
	created := testAgentxWrittenTime()
	data, err := encodeAgentxPreparedDefinition(program, created, prepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := readAgentxWorkPreview(bytes.NewReader(data), nil)
	if err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	writer := testNewAgentxStage(t, store, 0)
	if err := writer.write(t.Context(), &output, program, created, prepared, nil); err != nil || !bytes.Equal(output.Bytes(), data) {
		t.Fatalf("sealed staging changed the archive: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, writer)

	writes := backend.stageRenames
	reader := testNewAgentxStage(t, store, 0)
	got, err := reader.preview(t.Context(), &output, nil)
	if err != nil || !reflect.DeepEqual(got, want) || backend.stageRenames <= writes {
		t.Fatalf("sealed staging changed or bypassed the preview: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, reader)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	backend.beforeRemove = func(string) error {
		cancel()
		return nil
	}
	canceled := testNewAgentxStage(t, store, 0)
	if got, err := canceled.preview(ctx, bytes.NewReader(data), nil); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("preview was not withheld on cancellation during cleanup: %v", err)
	}
	testRequireAgentxStageCleaned(t, backend, canceled)
}
