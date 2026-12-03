//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What the clock files may call on each OS. Android answers a call that may set the clock with SIGSYS, which ends the
// app, so no file the root compiles there makes one, though most of what Linux compiles Android does too: GOOS=android
// takes _linux.go files unless their build line refuses it.

package sidecar_test

import (
	"go/build"
	"os"
	"slices"
	"strings"
	"testing"
)

// The root's Go files on goos with no tag set, tests left out.
func storageClockRootFiles(t *testing.T, goos string) []string {
	t.Helper()
	buildContext := build.Default
	buildContext.GOOS = goos
	buildContext.GOARCH = "arm64"
	buildContext.CgoEnabled = true
	buildContext.BuildTags = nil
	root, err := buildContext.ImportDir(".", build.ImportMode(0))
	if err != nil {
		t.Fatal(err)
	}
	return slices.Concat(root.GoFiles, root.CgoFiles)
}

func TestStorageClockMakesNoCallThatEndsAnAndroidApp(t *testing.T) {
	// x/sys/unix's calls that may set the clock, which Android's filter for apps traps
	calls := []string{"unix.Adjtimex", "unix.ClockAdjtime", "unix.ClockSettime", "unix.Settimeofday"}
	callsOf := func(name string) []string {
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		made := []string{}
		for _, call := range calls {
			if strings.Contains(string(source), call+"(") {
				made = append(made, call)
			}
		}
		return made
	}
	android := storageClockRootFiles(t, "android")
	for _, name := range android {
		if made := callsOf(name); len(made) != 0 {
			t.Errorf("%s, which Android compiles, calls %v", name, made)
		}
	}
	if !slices.Contains(android, "storage_clock_android.go") || slices.Contains(android, "storage_clock_linux.go") {
		t.Error("Android does not compile its own clock file alone")
	}
	// Linux's own file does ask, so the search above reads what it should
	linux := storageClockRootFiles(t, "linux")
	if !slices.Contains(linux, "storage_clock_linux.go") || slices.Contains(linux, "storage_clock_android.go") || !slices.Equal(callsOf("storage_clock_linux.go"), calls[:1]) {
		t.Error("Linux does not compile its own clock file alone, or that file asks for no synchronization state")
	}
}

// Every OS the root builds for has one clock file.
func TestStorageClockFilesCoverEveryOs(t *testing.T) {
	for _, goos := range []string{"linux", "android", "darwin", "ios", "windows", "freebsd", "js"} {
		names := []string{}
		for _, name := range storageClockRootFiles(t, goos) {
			if strings.HasPrefix(name, "storage_clock_") {
				names = append(names, name)
			}
		}
		if len(names) != 1 {
			t.Errorf("%s compiles %v, want one clock file", goos, names)
		}
	}
}
