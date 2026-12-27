//go:build !sidecar_http && !ios_extension && !js

package sidecar_test

// A console's task kept on its own device (harness_console_task.go).

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The encrypted local preference survives a lost draft. A peer on the same network has its own task.
func TestHarnessConsoleTaskStaysOnItsDevice(t *testing.T) {
	world := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(world.Close)
	device := func(name string) *sidecar.Sidecar {
		settings := sidecar.DefaultSidecarSettings()
		settings.UserRoot = "picker.example"
		d, err := world.AddSidecarIn(name, sidecar.Id{0x42}, settings)
		if err != nil {
			t.Fatal(err)
		}
		return d.Sidecar()
	}
	first, second := device("first"), device("second")
	if first.HarnessConsoleTask() != "" {
		t.Fatal("new device has a saved task")
	}
	if err := first.SaveHarnessConsoleTask(sidecar.PickerResearch); err != nil {
		t.Fatal(err)
	}
	if err := first.SaveHarnessConsoleTask("prompt"); err == nil {
		t.Fatal("accepted a value outside the task list")
	}
	if first.HarnessConsoleTask() != sidecar.PickerResearch || second.HarnessConsoleTask() != "" {
		t.Fatal("the choice did not stay on the device")
	}
	store, err := first.LocalStore().Directory("console", "console")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create("task")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("research-extra")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if first.HarnessConsoleTask() != "" {
		t.Fatal("a malformed task must use the default")
	}
}
