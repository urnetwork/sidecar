//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The harnesses, one descriptor each, which each harness registers from its own hook file's init: its hook adapter,
// the answer its hook prints before it reaches the daemon, its install, its name as a person reads it, the models it
// calls by itself, its evidence event, whether it holds paths before an edit, how its payloads name a tool's input and
// output and its own version, its telemetry and gateway refusals, its fail-closed note and its OTLP name match (§16.7;
// owner decision 819 (b); HARNESS-818.md T31). `ur hook <binary>` and the daemon read every registered harness, so a
// live conformance run can drive one, while `ur install` offers only the release's list, Ingest.InstallHarnesses, and
// refuses any other registered install as not in this release: a harness joins the list in the change that records its
// passing live conformance run (QD-1589). Runtime lookups only read the registry, so no file outside a harness's own
// switches on its id.

package mcp

import (
	"errors"
	"fmt"
	"slices"
	"strings"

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
	// The models it calls by itself. The install names companies, not these: §2.8's words, its install's (harnessWords).
	ownModels string
	// What else the install says of the harness, one line, "" for nothing.
	installNote string
	// Its hook event that asks the person about a call of ur's tools, which may stand as harness evidence; "" for
	// none, so none of its prompts stands as approval until §16.6 names its event (harness-plan-evidence-events).
	evidenceEvent string
	// Whether its asking event stands by the ask `ur hook` printed for it (hookAnswer), whatever the harness's
	// permission mode, rather than as a PermissionRequest the harness raised under a prompting mode.
	evidenceByAnswer bool
	// Whether its hook names a tool call's paths before the call runs, so the restore point holds them before an edit
	// and a file event between its hooks is no call's of its.
	holdsPaths bool
	// A file's bytes before an edit, read back from its bytes after and the edit's payload, for a harness that holds
	// no paths; false where they cannot be. nil for none.
	restoreBefore func(after []byte, payload []byte) ([]byte, bool)
	// The payload field naming the harness's own version, which its context entries carry; "" for none.
	versionField string
	// A tool event's input and output from its payload; nil for tool_input and tool_response, each as it stands.
	toolInputOutput func(payload []byte) ([]byte, []byte)
	// Whether ur writes OpenTelemetry exporter settings into it (QD-822).
	exportsTelemetry bool
	// Why ur writes no exporter settings into it, as `ur install` says it; "" for one it writes them into.
	telemetryNone string
	// Why it takes no gateway settings from this build, the refusal's text; "" for one whose install renders them.
	gatewayRefusal string
	// What the fail-closed form does for it, as `ur install` and the status say it.
	failClosedNote string
	// The lowercase words any of which, in a telemetry resource's service.name, names it; none for no match.
	otlpNames []string
	// Whether every OTLP record naming it is passed over, its model calls coming from its own hook alone.
	otlpPassedOver bool
}

// The fail-closed note of a harness whose fail-closed form stops it while the daemon cannot take its events.
const harnessFailClosedStops = "fail-closed: the harness stops while the daemon cannot take its events"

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

// The harness's name as a person reads it and the models it calls by itself; "" and "" for a harness ur does not
// install into.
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

// The harness a telemetry resource's service.name names: the first registered one, in id order, any of whose OTLP
// words the name holds, case aside; "" for none.
func harnessOfOtlpName(serviceName string) string {
	name := strings.ToLower(serviceName)
	for _, harness := range HookHarnesses() {
		for _, word := range mcpHarnesses[harness].otlpNames {
			if strings.Contains(name, word) {
				return harness
			}
		}
	}
	return ""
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
