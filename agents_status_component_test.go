//go:build !ios_extension && !sidecar_http && !js

// The native status publisher is available for an ordinarily started Sidecar.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Startup exposes one shared writer and its client, with the owner's timing,
// then joins the worker before Sidecar shutdown completes.
func TestSidecarAgentStatusStartsWithRegisteredClient(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.Clock = newHarnessTestClock()
	settings.Skill.StatusMinInterval = 3 * time.Second
	core, err := NewSidecar(t.Context(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	closeSidecar := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := core.CloseAndWait(ctx); err != nil {
			t.Errorf("close the ordinary Sidecar: %v", err)
		}
	}
	t.Cleanup(closeSidecar)

	client, err := core.AgentsClient()
	if err != nil || client == nil {
		t.Fatalf("open the registered agents client after startup: %v", err)
	}
	writer, err := core.AgentStatus()
	if err != nil || writer == nil {
		t.Fatalf("open the registered status publisher after startup: %v", err)
	}
	if writer.Settings() != client.settings || writer.clock != client.clock ||
		writer.Settings().StatusMinInterval != 3*time.Second || writer.clock != settings.Clock {
		t.Fatal("the status publisher and registered client lost the Sidecar's timing")
	}
	type access struct {
		writer *AgentStatusWriter
		err    error
	}
	const accessCount = 8
	results := make(chan access, accessCount)
	for range accessCount {
		go func() {
			status, err := core.AgentStatus()
			results <- access{writer: status, err: err}
		}()
	}
	for range accessCount {
		result := <-results
		if result.err != nil || result.writer != writer {
			t.Fatalf("concurrent lookup did not return the one status publisher: %v", result.err)
		}
	}

	closeSidecar()
	select {
	case <-writer.done:
	default:
		t.Fatal("the status publisher outlived Sidecar shutdown")
	}
	if _, err := core.AgentStatus(); !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("the closed Sidecar still exposed its status publisher: %v", err)
	}
}
