// The toolchain an app carries, and how the driver calls it (DESIGN-COMPUTE.md §58.3, §58.4; CO-193, CO-194). It is
// what cmd/gotoolchain builds: Go's compiler and linker as one program, and the standard library as one archive for each
// package. The driver never opens it. It names the files a call needs, and the app's ToolRunner reads them where the app
// keeps them: beside ur on a desktop, among the app's own files on a phone, in the browser's cache on ur.io.

package goapp

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// One file of the toolchain, by its path under the toolchain's folder.
type ToolchainFile struct {
	File   string `json:"file"`
	Sha256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// A desktop's compiler and linker.
type NativeTool struct {
	Goos   string `json:"goos"`
	Goarch string `json:"goarch"`
	ToolchainFile
}

// One package of the prebuilt library.
type LibraryPackage struct {
	ImportPath string `json:"importPath"`
	ToolchainFile
	// how many of the archive's first bytes hold what a compile of an importing package reads; zero means all of them.
	// These bytes are an archive of their own
	ExportSize int64 `json:"exportSize"`
	// what the linker needs beside it, by import path
	Imports []string `json:"imports"`
}

// A GODEBUG setting whose default a Go release changed.
type GodebugDefault struct {
	Name string `json:"name"`
	// the minor version of Go 1 that changed it
	Changed int `json:"changed"`
	// its value before
	Old string `json:"old"`
}

// The contents of the toolchain's manifest.json, which cmd/gotoolchain writes.
type ToolchainManifest struct {
	FormatVersion int    `json:"formatVersion"`
	GoVersion     string `json:"goVersion"`
	// the same on every app that builds the same source to the same file
	Id          string        `json:"id"`
	WasmTool    ToolchainFile `json:"wasmTool"`
	NativeTools []NativeTool  `json:"nativeTools"`
	// this driver as a program of the web engine, for ur.io
	BuildTool *ToolchainFile    `json:"buildTool,omitempty"`
	Packages  []*LibraryPackage `json:"packages"`
	// of the source that the library's ur package was compiled from (sidecar.GoToolchainBridgeSum). Empty where a toolchain
	// has none, or was made before its list said so
	BridgeSum string           `json:"bridgeSum,omitempty"`
	Godebugs  []GodebugDefault `json:"godebugs"`
	// the build tags of the release's experiments
	ToolTags []string `json:"toolTags"`
}

// The Go release that cmd/gotoolchain makes the toolchain from, for an app to name before it has read a manifest. An app
// and its toolchain come in one release.
const ToolchainGoVersion = "go1.27.5"

// The manifest's format this driver reads.
const manifestFormatVersion = 1

// A toolchain's manifest, read. It is immutable and safe for concurrent use.
type Toolchain struct {
	Manifest *ToolchainManifest

	importPathPackages map[string]*LibraryPackage
	// the minor version of Go 1 it compiles
	goMinor int
}

func ReadToolchain(manifestJson []byte) (*Toolchain, error) {
	manifest := &ToolchainManifest{}
	if err := json.Unmarshal(manifestJson, manifest); err != nil {
		return nil, fmt.Errorf("the Go toolchain's manifest doesn't read: %w", err)
	}
	if manifest.FormatVersion != manifestFormatVersion {
		return nil, fmt.Errorf("the Go toolchain's manifest has format %d, and this app reads %d", manifest.FormatVersion, manifestFormatVersion)
	}
	goMinor, ok := goMinorVersion(strings.TrimPrefix(manifest.GoVersion, "go"))
	if !ok {
		return nil, fmt.Errorf("the Go toolchain's manifest names no Go version: %q", manifest.GoVersion)
	}
	toolchain := &Toolchain{Manifest: manifest, importPathPackages: map[string]*LibraryPackage{}, goMinor: goMinor}
	for _, libraryPackage := range manifest.Packages {
		toolchain.importPathPackages[libraryPackage.ImportPath] = libraryPackage
	}
	if toolchain.importPathPackages["runtime"] == nil {
		return nil, fmt.Errorf("the Go toolchain's library has no runtime")
	}
	return toolchain, nil
}

// One input file of a tool: its bytes, or a file of the toolchain.
type ToolFile struct {
	Content []byte
	// a path under the toolchain's folder, when Content is nil
	ToolchainFile string
	// how many of the toolchain file's first bytes the tool reads; zero means all of them. A runner may give it the whole
	// file
	Size int64
}

// One run of the compiler or the linker. Every path is relative with forward slashes, and the tool runs in the folder
// they are relative to, whose own name reaches neither its arguments nor its output.
type ToolCall struct {
	// the command first: compile or link
	Arguments []string
	PathFiles map[string]*ToolFile
	// what the tool writes. A runner makes the folders, and returns those that are there afterwards
	OutputPaths []string
}

type ToolResult struct {
	ExitCode    int
	Stdout      []byte
	Stderr      []byte
	PathOutputs map[string][]byte
}

// Runs the toolchain's program once, in a new process or a new wasm instance, since both tools keep state and end by
// exiting. The program gets no environment. An error means that it didn't run or was ended; a program that ran and
// found fault gives a result with its exit code. A runner is safe for concurrent use, and may run one call at a time.
type ToolRunner interface {
	RunTool(ctx context.Context, call *ToolCall) (*ToolResult, error)
}

// The archives a link needs beside the packages in importPaths: each with everything it imports, by import path in
// order.
func (self *Toolchain) closure(importPaths []string) ([]*LibraryPackage, error) {
	seenImportPaths := map[string]bool{}
	pendingImportPaths := slices.Clone(importPaths)
	closure := []*LibraryPackage{}
	for 0 < len(pendingImportPaths) {
		importPath := pendingImportPaths[len(pendingImportPaths)-1]
		pendingImportPaths = pendingImportPaths[:len(pendingImportPaths)-1]
		if seenImportPaths[importPath] || importPath == "unsafe" {
			continue
		}
		seenImportPaths[importPath] = true
		libraryPackage := self.importPathPackages[importPath]
		if libraryPackage == nil {
			return nil, fmt.Errorf("the Go toolchain's library has no %s", importPath)
		}
		closure = append(closure, libraryPackage)
		pendingImportPaths = append(pendingImportPaths, libraryPackage.Imports...)
	}
	slices.SortFunc(closure, func(a *LibraryPackage, b *LibraryPackage) int { return strings.Compare(a.ImportPath, b.ImportPath) })
	return closure, nil
}

// True for a path that names a package of the library, there or not: its first element has no dot, as in Go.
func isLibraryPath(importPath string) bool {
	first, _, _ := strings.Cut(importPath, "/")
	return !strings.Contains(first, ".")
}
