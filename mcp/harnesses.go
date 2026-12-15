//go:build !js && !ios && !android && !sdk_mobile_bind

// The harnesses, one descriptor each, which each harness registers from its own hook file's init: its hook adapter,
// the answer its hook prints before it reaches the daemon, its install, its name as a person reads it and the models
// it calls by itself. `ur hook <binary>` and the daemon read every registered harness, so a live conformance run can
// drive one, while `ur install` offers only the release's list, Ingest.InstallHarnesses, and refuses any other
// registered install as not in this release: a harness joins the list in the change that records its passing live
// conformance run (QD-1589). Runtime lookups only read the registry.

package mcp

import (
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
)

// One harness's descriptor.
type mcpHarness struct {
	// The harness as a person reads it, such as "Gemini CLI".
	name       string
	hook       HookAdapter
	hookAnswer func(*HookEvent) []byte
	// Its install, nil for a harness ur install does not write into.
	install harnessInstallAdapter
	// The models it calls by itself, as the install's mail line names them (S-REACH-4).
	ownModels string
	// What else the install says of the harness, one line, "" for nothing.
	installNote string
}

// The harnesses, keyed by their hook ids and populated during package initialization.
var mcpHarnesses = map[string]mcpHarness{}

// Registers one harness from its adapter's init, its install among the install adapters.
func registerMcpHarness(harness mcpHarness) {
	harnessId := harness.hook.Harness()
	if _, exists := mcpHarnesses[harnessId]; exists {
		panic("duplicate MCP harness " + harnessId)
	}
	mcpHarnesses[harnessId] = harness
	if harness.install != nil {
		harnessInstallAdapters[harnessId] = harness.install
	}
}

// The adapter of a harness `ur hook` names.
func HookAdapterFor(harness string) (HookAdapter, bool) {
	entry, ok := mcpHarnesses[harness]
	return entry.hook, ok
}

// The harnesses `ur hook` takes, sorted.
func HookHarnesses() []string {
	harnesses := make([]string, 0, len(mcpHarnesses))
	for harness := range mcpHarnesses {
		harnesses = append(harnesses, harness)
	}
	slices.Sort(harnesses)
	return harnesses
}

// The answer `ur hook` prints for a parsed event, if its harness provides one.
func HookAnswerFor(event *HookEvent) []byte {
	if event == nil {
		return nil
	}
	answer := mcpHarnesses[event.Harness].hookAnswer
	if answer == nil {
		return nil
	}
	return answer(event)
}

// A registered install this release does not offer: its live conformance has not passed.
var ErrHarnessUnreleased = errors.New("not in this release")

// The harness as a person reads it, the id where no harness of that id is registered.
func HarnessDisplayName(harness string) string {
	if entry, ok := mcpHarnesses[harness]; ok && entry.name != "" {
		return entry.name
	}
	return harness
}

// The harness's name as a person reads it and the models it calls by itself, for the install's mail line; "" and ""
// for a harness ur does not install into.
func HarnessOwnModels(harness string) (name string, provider string) {
	entry, ok := mcpHarnesses[harness]
	if !ok || entry.install == nil {
		return "", ""
	}
	return entry.name, entry.ownModels
}

// What else the install of harness says, one line ending in a newline, "" for nothing.
func HarnessInstallNote(harness string) string {
	return mcpHarnesses[harness].installNote
}

// Whether ingest's release offers harness to `ur install`: nil where it does; ErrHarnessUnknown for no registered
// install; ErrHarnessUnreleased, saying when it comes, for one Ingest.InstallHarnesses does not hold.
func HarnessReleased(harness string, ingest *sidecar.SidecarIngestSettings) error {
	if _, ok := harnessInstallAdapters[harness]; !ok {
		return fmt.Errorf("%w: %q", ErrHarnessUnknown, harness)
	}
	if ingest == nil || !slices.Contains(ingest.InstallHarnesses, harness) {
		return fmt.Errorf("%w: ur installs into %s from the first release after its conformance run against a pinned %s "+
			"release passes (owner decision 819); until then `ur hook %s` reads its events and nothing is written into its files",
			ErrHarnessUnreleased, HarnessDisplayName(harness), HarnessDisplayName(harness), harness)
	}
	return nil
}

// The registered installs ingest's release offers, sorted.
func HarnessNamesReleased(ingest *sidecar.SidecarIngestSettings) []string {
	names := []string{}
	for name := range harnessInstallAdapters {
		if HarnessReleased(name, ingest) == nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}
