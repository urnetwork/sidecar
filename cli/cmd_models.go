// ur models (DESIGN-COMPUTE §6.3, §6.5, §15.1, §16.4; R-INFER-1, D-INFER-7; INFER-M11-08): the catalog, local model
// pulls and the person's models key from the terminal, over the daemon's model methods (the root's infer_daemon.go,
// registered here with every other control method), each on the call's network:
//
//	ur models [--local | --tee | --provider=<p> | --harness] [--json]
//	    the catalog for this device and policy by canonical name: each model's label, efforts, whether this device may
//	    use it and why not, a local model's file and whether it is pulled, and its provider's disclosure line from the
//	    newest verified policy, none where the policy has none; the local model §6.5's defaults recommend
//	ur models show <name>
//	    catalog details and where the model's harness strength came from
//	ur models pull <name>
//	    a local model and, on a desktop, its engine's files: progress by chunks done, resumed where a cut left it, and a
//	    chunk that fails its check every time stopping with download_corrupt naming it (CO-49); the pull runs in the
//	    daemon, so an interrupt stops the watching, not the pull
//	ur models remove <name>
//	    a local model's files, every state of them
//	ur models tiers [--json], ur models tiers accept, ur models tiers (on | off) <tier>
//	    who can read the person's work: the page of the privacy tiers, its acceptance and its switches
//	    (cmd_models_tiers.go)
//	ur models settings [--json]
//	    the person's models key (§16.4); in text, then where this device's remote model calls may leave from, each
//	    choice with what the company would see and why one is refused here (models.egresses, DESIGN-COMPUTE §30.8),
//	    or why the daemon cannot say yet; --json prints the key alone, as before
//	ur models set [--default=<name>] [--tee-only=<on|off>] [--sign-in-mail=<mode>] [--mcp-mail=<on|off>]
//	              [--search-engine=<auto|brave|parallel>] [--allow=<glob>...]
//	ur models set --harness=<h> --tier=<t> <name>
//	ur models set --egress=<choice> [--provider=<p>]
//	    a change to the models key: printed, then taken on a yes at /dev/tty, refused without a terminal and, by the
//	    daemon, to a caller with a harness process among its ancestors (DESIGN §5.8); a Confirm method, never MCP.
//	    --mcp-mail=off keeps mail and calendars from every MCP session (QD-1658)
//	    --search-engine names the one engine web searches may ask; auto is Brave, then Parallel where Brave can't take it,
//	    each only while its own privacy tier is on (ur models tiers)
//	    --alternate model=entry,entry names other providers of that model. model= removes that list
//	    --egress sets the default remote model route unless --provider names one provider (DESIGN-COMPUTE §30.8)
//
// Every name and label printed comes from a signed source, the release manifest for a local model and the newest
// verified policy for a remote one; a name only the broker's catalog carries prints between the untrusted-data markers,
// so a process a run binds reads it as data. Every string passes HarnessSanitizeLine before it reaches the terminal.
// The daemon builds the instance's one local engine and pull here, which every network it hosts shares
// (startUrLocalInference): ur-engine beside ur, confined (INFER-M11-05), over the instance's engine and models
// directories in <ur>/_local/<instance>, outside its state (InferDesktopLocalDirectory).

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// ur models's forms.
const urModelsUsage = "  ur models [--local | --tee | --provider=<p> | --harness] [--task=<type>] [--all] [--json] [--network=<net>]\n" +
	"  ur models show <name> [--task=<type>] [--json] [--network=<net>]\n" +
	"  ur models set --task=<type> --pick=<id> [--network=<net>]\n" +
	"  ur models pull <name> [--network=<net>]\n" +
	"  ur models remove <name> [--network=<net>]\n" +
	urModelTiersUsage + "\n" +
	"  ur models settings [--json] [--network=<net>]\n" +
	"  ur models set [--default=<name>] [--any-seller=<name>] [--residency=<rule>] [--tee-only=<on_off>] [--sign-in-mail=<mode>] [--mcp-mail=<on_off>] [--search-engine=<engine>] [--allow=<glob>...] [--alternate=<model_entries>] [--network=<net>]\n" +
	"  ur models set --harness=<h> --tier=<t> <name> [--network=<net>]\n" +
	"  ur models set --egress=<choice> [--provider=<p>] [--network=<net>]"

// A model set changes nothing.
var errUrModelsSetNothing = errors.New("ur models set changes nothing: name --default, --any-seller, --residency, --tee-only, --sign-in-mail, --mcp-mail, --search-engine, --allow, --alternate, --egress or a harness's tier")

// The daemon could not identify the network to show and use for an egress change.
var errUrModelsEgressNetwork = errors.New("the daemon did not identify the requested network for this model egress change")

// Registers ur models and the daemon's model and inference methods.
func init() {
	registerUrCommand(&urCommand{
		name:    "models",
		usage:   strings.Replace(urModelsUsage, " | --harness]", "]", 1),
		summary: "the models this device may use, local model pulls and the person's models key",
		run:     runUrModels,
	})
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urModelsMethods)
}

// What models.set answers a caller under a harness.
var errUrModelsSetUnderHarness = errors.New("only a person sets the models key, not a program that an agent started")

// Whether the call's process has a harness process of its network's runs among its ancestors; true where the daemon
// cannot name the caller or its network. A test replaces it.
var urModelsUnderHarness = func(ctx context.Context, call *sidecar.DaemonCall) bool {
	pid := urCallPid(call)
	if pid <= 0 || call.Sidecar == nil {
		return true
	}
	return call.Sidecar.HarnessAncestor(ctx, pid)
}

// The daemon's model and inference methods over its pull, on a target that hosts Sidecars.
func urModelsMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	network, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	args := &sidecar.DaemonInferArgs{}
	if local := network.localInference; local != nil {
		args.Pull, args.Pulls = local.pull, local.pulls
	}
	return urModelsGuardMethods(sidecar.DaemonInferMethods(args))
}

// methods with models.set refused under a harness before its handler runs, as the root's handler refuses it too; the
// rest as they are.
func urModelsGuardMethods(methods []*sidecar.DaemonMethod) []*sidecar.DaemonMethod {
	guarded := []*sidecar.DaemonMethod{}
	for _, method := range methods {
		if method.Name != sidecar.DaemonMethodModelsSet {
			guarded = append(guarded, method)
			continue
		}
		copied := *method
		handler := method.Handler
		copied.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			if urModelsUnderHarness(ctx, call) {
				return nil, errUrModelsSetUnderHarness
			}
			return handler(ctx, call)
		}
		guarded = append(guarded, &copied)
	}
	return guarded
}

// The instance's local engine, ur-engine's process client, and the pull every network's models.pull takes.
type urLocalInference struct {
	engine *sidecar.InferEngineProcess
	pull   *sidecar.InferPull
	pulls  *sidecar.InferPulls
	// the check of what a run read, over the same folders (local_check.go)
	check *urLocalCheck
}

// What a pull reaches the api or the engine's release through: a hosted network's transport, bound to its egress, the first
// the daemon hosts, since the downloads carry no credential of any network's (CO-49).
type urDaemonTransport struct {
	daemon *sidecar.Daemon
	of     func(hosted *sidecar.Sidecar) http.RoundTripper
}

// See http.RoundTripper.
func (self *urDaemonTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	for _, hosted := range self.daemon.Sidecars() {
		if transport := self.of(hosted.Sidecar); transport != nil {
			return transport.RoundTrip(request)
		}
	}
	if request.Body != nil {
		request.Body.Close()
	}
	return nil, errors.New("no network runs on this daemon to pull a model through")
}

// The file beside the engine's and the models' folders that notes for which ur or app ur-engine's trial went well.
const urEngineTriedName = "engine-tried"

// The file beside them that keeps how fast this computer reads its memory, which says whether it is too slow for a model.
const urEngineSpeedName = "engine-speed"

// The instance's local engine and pull over its engine and model files, kept outside stateDirectory in the instance's
// folder of <ur>/_local (InferDesktopLocalDirectory), which the daemon closes at its end; nil, logged, where they do not
// build, which leaves every network with no local engine.
func startUrLocalInference(ctx context.Context, stateDirectory string, settings *sidecar.SidecarSettings, daemon *sidecar.Daemon, log sidecar.Logger) *urLocalInference {
	inferSettings := settings.Infer
	if inferSettings == nil {
		inferSettings = sidecar.DefaultInferSettings()
	}
	local := &urLocalInference{}
	files := sidecar.InferDesktopLocalDirectory(stateDirectory)
	pull, err := sidecar.NewInferPull(&sidecar.InferPullArgs{
		ApiUrl:          settings.ApiUrl,
		Transport:       &urDaemonTransport{daemon: daemon, of: (*sidecar.Sidecar).InferDownloadTransport},
		EngineTransport: &urDaemonTransport{daemon: daemon, of: (*sidecar.Sidecar).InferEngineTransport},
		ModelDirectory:  sidecar.InferModelDirectory(files),
		EngineDirectory: sidecar.InferEngineDirectory(files),
		Device: func(ctx context.Context) (*sidecar.InferDeviceCapabilities, error) {
			// before a download, which no list has to come before
			local.engine.TryOnce(ctx)
			return local.engine.Capabilities(ctx)
		},
		Settings: inferSettings,
		Clock:    settings.Clock,
		Log:      log,
		// the files are every network's here, so each one's settings may be missing for a start without a network
		Installed: func() {
			for _, hosted := range daemon.Sidecars() {
				hosted.Sidecar.ReadSettingsAhead()
			}
		},
	})
	if err != nil {
		log.Warningf("[ur]no local model pulls here: %s", err)
		return nil
	}
	engine, err := sidecar.NewInferEngineProcess(&sidecar.InferEngineProcessArgs{
		HelperPath:      urHelperPath("ur-engine"),
		EngineDirectory: sidecar.InferEngineDirectory(files),
		ModelDirectory:  sidecar.InferModelDirectory(files),
		StateDirectory:  stateDirectory,
		Models:          pull,
		TriedPath:       filepath.Join(files, urEngineTriedName),
		SpeedPath:       filepath.Join(files, urEngineSpeedName),
		Settings:        inferSettings,
		Clock:           settings.Clock,
		Log:             log,
	})
	if err != nil {
		log.Warningf("[ur]no local engine runs here: %s", err)
		return nil
	}
	local.pull, local.engine = pull, engine
	local.pulls = sidecar.NewInferPulls(ctx, pull.Pull, inferSettings)
	local.check = startUrLocalCheck(stateDirectory, settings, inferSettings, daemon, local, log)
	return local
}

// Makes the instance's engine running's local engine, and its classifier the one that decides running's tainted
// actions.
func (self *urLocalInference) attach(running *sidecar.Sidecar, log sidecar.Logger) {
	if self == nil {
		return
	}
	if err := running.SetInferLocalEngine(self.engine); err != nil {
		log.Warningf("[ur]a network runs no local model: %s", err)
	}
	self.check.attach(running, log)
}

// Reports whether the daemon's models are still pulling.
func (self *urLocalInference) pulling() bool {
	return self != nil && self.pulls.Running()
}

// Drains the pulls while the daemon still holds the instance lock.
func (self *urLocalInference) closePulls() {
	if self != nil {
		self.pulls.Close()
	}
}

// Ends pulls and engine helpers, including during a failed startup.
func (self *urLocalInference) close() {
	if self != nil {
		self.closePulls()
		self.check.close()
		self.engine.Close()
	}
}

// Calls a control method of the daemon with no bound but ctx's, each notification it sends handed to notified: a
// pull's progress and a prompt's events, which run as long as they take. The dial is bounded as every call's is.
func urCallDaemonFollowing(ctx context.Context, cli *urCli, method string, params any, confirmed bool, result any,
	notified func(method string, params json.RawMessage)) error {
	dialCtx, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	client, err := cli.connectDaemon(dialCtx, cli.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.CallNotified(ctx, method, params, confirmed, result, notified)
}

// ur models: a subcommand where docopt matched one, else the list.
func runUrModels(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, _ := options.String("--network")
	jsonOut, _ := options.Bool("--json")
	switch {
	case urOptionBool(options, "pull"):
		name, _ := options.String("<name>")
		return runUrModelsPull(ctx, cli, network, name)
	case urOptionBool(options, "remove"):
		name, _ := options.String("<name>")
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsRemove, &sidecar.DaemonModelsRemoveParams{Network: network, Name: name}, false, nil); err != nil {
			return err
		}
		cli.printf("removed %s's files from this device\n", sidecar.HarnessSanitizeLine(name))
		return nil
	case urOptionBool(options, "tiers"):
		return runUrModelTiers(ctx, cli, network, options, jsonOut)
	case urOptionBool(options, "settings"):
		return runUrModelsSettings(ctx, cli, network, jsonOut)
	case urOptionBool(options, "set"):
		return runUrModelsSet(ctx, cli, network, options, cli.callDaemon)
	}
	params := &sidecar.DaemonModelsListParams{Network: network}
	params.Harness = urOptionBool(options, "--harness")
	params.Local = urOptionBool(options, "--local")
	params.Tee = urOptionBool(options, "--tee")
	params.Provider, _ = options.String("--provider")
	params.Task, _ = options.String("--task")
	params.All = urOptionBool(options, "--all") || urOptionBool(options, "show")
	params.Tuned = true
	// Keep the unqualified JSON catalog consumable by existing readers. Its
	// picker field adds Chat rankings without replacing entries or search.
	rawCatalog := jsonOut && params.Task == "" && !params.All
	if params.Task == "" && (params.All || (!params.Local && !params.Tee && !params.Harness && params.Provider == "")) {
		params.Task = string(sidecar.PickerChat)
	}
	if params.Task != "" && sidecar.PickerTask(params.Task).Label() == "" {
		return errors.New("unknown model task type")
	}
	listing := &sidecar.InferModelsListing{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsList, params, false, listing); err != nil {
		return err
	}
	if listing.Picker != nil && params.Task != "" && !rawCatalog {
		id := ""
		if urOptionBool(options, "show") {
			id, _ = options.String("<name>")
			if listing.Picker.Entry(id) == nil {
				for _, entry := range listing.Entries {
					if entry.Alias == id || slices.Contains(entry.Names, id) {
						id = entry.Name
						break
					}
				}
			}
		}
		if err := printUrPicker(cli, listing.Picker, id, jsonOut); err != nil || jsonOut {
			return err
		}
		if id == "" {
			for _, line := range append(urModelsUnderLines(listing), urModelsMissingLines(listing)...) {
				cli.printf("%s\n", line)
			}
			return nil
		}
		for _, entry := range listing.Entries {
			if entry.Name == id && entry.Tuned != nil {
				cli.printf("%s\n", urTunedLine(entry.Tuned))
			}
		}
		return nil
	}
	if urOptionBool(options, "show") {
		name, _ := options.String("<name>")
		for _, entry := range listing.Entries {
			if name != "" && (entry.Name == name || entry.Alias == name || slices.Contains(entry.Names, name)) {
				for _, line := range urModelsListingLines(&sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{entry}}) {
					cli.printf("%s\n", line)
				}
				return nil
			}
		}
		return sidecar.ErrInferModelUnknown
	}
	if jsonOut {
		for _, entry := range listing.Entries {
			if entry.Attached != nil {
				urWriteIds(&entry.Attached.DeviceId)
			}
		}
		encoded, err := json.Marshal(listing)
		if err != nil {
			return err
		}
		cli.stdout.Write(sidecar.HarnessJsonTerminalSafe(append(encoded, '\n')))
		return nil
	}
	for _, line := range urModelsListingLines(listing) {
		cli.printf("%s\n", line)
	}
	return nil
}

// A size in bytes as a person reads it.
func urModelsSize(byteCount int64) string {
	const gigabyte = 1000 * 1000 * 1000
	const megabyte = 1000 * 1000
	switch {
	case gigabyte <= byteCount:
		return fmt.Sprintf("%.2f GB", float64(byteCount)/gigabyte)
	case megabyte <= byteCount:
		return fmt.Sprintf("%.1f MB", float64(byteCount)/megabyte)
	}
	return fmt.Sprintf("%d bytes", byteCount)
}

// What each of a model's measured settings is called, as the site's page of tuning calls the ones that it shows.
var urHarnessSettingWords = map[string]string{
	"ask_and_continue":          "go on while a question waits",
	"batch_reminders":           "remind it to do steps together",
	"command_syntax":            "check a command's syntax first",
	"cost_stop_nano_usd":        "stop at a cost of",
	"deadline_clock":            "how it is told the time left",
	"deadline_delivery_ms":      "time kept to deliver",
	"deadline_drift_turns":      "turns before it hears that it is late",
	"deadline_effort":           "effort near a deadline",
	"deadline_estimate_percent": "correct its time estimates to",
	"deadline_reminders":        "remind it of the deadline",
	"deadline_wrap_percent":     "wrap up in the last",
	"effort":                    "effort",
	"fresh_retries":             "start retries afresh",
	"fresh_sessions":            "start long work afresh",
	"guards":                    "stop when it repeats itself",
	"job_foreground_ms":         "wait for a command up to",
	"jobs":                      "run long commands in the background",
	"memory":                    "use its memory",
	"no_progress_turns":         "stop after turns with no progress",
	"park_calls":                "go on while an answer waits",
	"parse_gates":               "refuse edits that break a file",
	"phase_steers":              "tell it what comes next before a deadline",
	"plan_reminders":            "remind it of its plan",
	"push_child_answers":        "hand it other agents' answers as they come",
	"question_cap":              "most questions",
	"refuse_later":              "refuse later work before the first result",
	"require_asks":              "ask for the threads that it forgot",
	"require_intent":            "ask it what it means to do first",
	"require_passes":            "ask for a plan first",
	"step_checks":               "check each step",
	"step_reviews":              "have each step reviewed",
	"summary_reminders":         "remind it to sum up",
	"taught_prompt":             "instructions about threads",
	"teacher_pack":              "worked examples",
	"tuned_prompt":              "instructions written for this model",
	"typed_tools":               "a smaller set of tools",
}

// What a setting is called. One with no words here shows its id, so that a new one is never hidden.
func urHarnessSettingName(name string) string {
	if words, ok := urHarnessSettingWords[name]; ok {
		return words
	}
	return name
}

// A signed row's measured choices in stable order, a switch turned off included. The model and recorded run share this
// rendering but read different signed rows. How fast its first words came is no choice, so only --json carries it.
func urHarnessSettingsLine(settings *sidecar.HarnessModelSettings) string {
	if settings == nil {
		return ""
	}
	encoded, err := json.Marshal(settings)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(encoded, &fields) != nil {
		return ""
	}
	delete(fields, "measured_on")
	delete(fields, "first_token_p95_ms")
	var choices []string
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		value := string(fields[name])
		switch {
		case value == "true":
			value = "on"
		case value == "false":
			value = "off"
		case name == "cost_stop_nano_usd":
			value = sidecar.ComputeMoneyText(int64(min(settings.CostStopNanoUsd, math.MaxInt64)))
		case name == "deadline_delivery_ms":
			value = (time.Duration(settings.DeadlineDeliveryMs) * time.Millisecond).String()
		case name == "job_foreground_ms":
			value = (time.Duration(settings.JobForegroundMs) * time.Millisecond).String()
		case strings.HasSuffix(name, "_percent"):
			value += "%"
		default:
			value = strings.Trim(value, `"`)
		}
		choices = append(choices, urHarnessSettingName(name)+": "+value)
	}
	if len(choices) == 0 {
		return ""
	}
	return sidecar.HarnessSanitizeLine("settings measured " + settings.MeasuredOn + ": " + strings.Join(choices, ", "))
}

// The listing as the terminal shows it: a line a model, its disclosure line indented under it, then why no local or
// remote model is offered, and the recommendation.
func urModelsListingLines(listing *sidecar.InferModelsListing) []string {
	lines := []string{}
	for _, entry := range listing.Entries {
		efforts := []string{}
		for _, effort := range entry.Efforts {
			efforts = append(efforts, string(effort))
		}
		parts := []string{
			sidecar.HarnessSanitizeLine(entry.Name),
			sidecar.HarnessSanitizeLine(string(entry.Label)),
			strings.Join(efforts, "|"),
		}
		if choice := entry.Attached; choice != nil {
			state := "open"
			if choice.Closed {
				state = "closed"
			}
			parts = []string{sidecar.HarnessSanitizeLine(choice.Display()), sidecar.HarnessSanitizeLine(strings.Join(efforts, "|")),
				sidecar.HarnessSanitizeLine(choice.Path), state}
		}
		if tier := urModelTierWords(entry.Tier); tier != "" {
			// after the name, as every pill stands
			parts = slices.Insert(parts, 1, tier)
		}
		if entry.Remote != nil && entry.Remote.ServingCodeUnmeasured {
			// AP's limit (§4.3, §4.5): the TEE's evidence covers the provider's base image, not the serving code
			// that reads a request
			parts = append(parts, "serving code measured: no")
		}
		if entry.Local != nil {
			state := "not pulled"
			switch entry.Local.State {
			case sidecar.InferPullFileWhole:
				state = "pulled"
			case sidecar.InferPullFilePart:
				state = "partly pulled"
			}
			parts = append(parts, urModelsSize(entry.Local.ByteCount)+", "+state)
		}
		if entry.Unavailable != "" {
			parts = append(parts, "unavailable: "+sidecar.HarnessSanitizeLine(entry.Unavailable))
		}
		if entry.Name == listing.Recommended {
			parts = append(parts, "recommended here")
		}
		lines = append(lines, strings.Join(parts, "  "))
		if entry.Kind == sidecar.InferCatalogKindLocal {
			lines = append(lines, "    Local · free · on this device")
		}
		// a plan's list is the company's own and unsigned, but its models' strengths are not the company's word: the signed
		// policy marks or measured them, and any other runs strong
		if (entry.Signed || entry.Kind == sidecar.InferCatalogKindPlan) && entry.HarnessStrength != "" {
			source := "not yet measured"
			switch {
			case entry.Measured && entry.MeasuredOn != "":
				source = "measured " + sidecar.HarnessSanitizeLine(entry.MeasuredOn)
			case entry.Measured:
				source = "measured"
			case entry.Frontier:
				source = "frontier-class, not yet measured"
			}
			lines = append(lines, fmt.Sprintf("    harness: %s (%s)", entry.HarnessStrength, source), "    "+urHarnessStrengthExplanation)
			if line := urHarnessSettingsLine(entry.HarnessSettings); line != "" {
				lines = append(lines, "    "+line)
			}
			if entry.Probe.Refuses() {
				lines = append(lines, "    "+sidecar.HarnessSanitizeLine("no harness runs: "+entry.Probe.Refusal()))
			}
		}
		if entry.Tuned != nil {
			lines = append(lines, "    "+urTunedLine(entry.Tuned))
		}
		if entry.Kind == sidecar.InferCatalogKindTee {
			lines = append(lines, "    "+sidecar.HarnessSanitizeLine(sidecar.InferCatalogHolderLine(entry.Label, entry.Remote)))
			for _, note := range entry.GpuNotes {
				lines = append(lines, "    "+sidecar.HarnessSanitizeLine(note.Text))
			}
		}
		if entry.DisclosureLine != "" {
			lines = append(lines, "    "+sidecar.HarnessSanitizeLine(entry.DisclosureLine))
		}
	}
	if len(listing.Entries) == 0 && listing.NoModel == nil {
		lines = append(lines, "no model is offered here")
	}
	lines = append(lines, urModelsUnderLines(listing)...)
	return append(lines, urModelsMissingLines(listing)...)
}

// Why listing offers no local or no remote model, whichever view shows the models it does offer.
func urModelsMissingLines(listing *sidecar.InferModelsListing) []string {
	lines := []string{}
	if listing.LocalUnavailable != "" {
		lines = append(lines, "no local model: "+sidecar.HarnessSanitizeLine(listing.LocalUnavailable))
	}
	if listing.RemoteUnavailable != "" && (listing.NoModel == nil || listing.NoModel.Why == sidecar.InferNoModelRules) {
		lines = append(lines, "no remote model: "+sidecar.HarnessSanitizeLine(listing.RemoteUnavailable))
	}
	return append(lines, urNoModelLines(listing.NoModel)...)
}

// What a person without a model reads: why, and the command for each way to one. None for nil.
func urNoModelLines(state *sidecar.InferNoModel) []string {
	if state == nil {
		return nil
	}
	why := "URnetwork offers no models of its own right now."
	switch {
	case state.Why == sidecar.InferNoModelRules && state.Rules == sidecar.InferNoModelRulesPerson:
		why = "Your own settings leave none of URnetwork's models: ur models settings"
	case state.Why == sidecar.InferNoModelRules:
		why = "Your network's rules leave none of URnetwork's models."
	case state.Why == sidecar.InferNoModelUnread:
		why = "URnetwork's models can't be read right now. Try again later."
	}
	lines := []string{"", why}
	if 0 < len(state.Ways) {
		lines = append(lines, "What you can use now:")
	}
	for _, way := range state.Ways {
		switch way.Way {
		case sidecar.InferNoModelWayDownload:
			lines = append(lines, "  A model on this device, "+urModelsSize(way.ByteCount)+": ur models pull "+sidecar.HarnessSanitizeLine(way.Model))
		case sidecar.InferNoModelWayPlans:
			lines = append(lines, "  Your own plan: ur plan connect chatgpt (or grok)", "  Your own provider's key: ur provider-key add <provider>")
		case sidecar.InferNoModelWayComputer:
			lines = append(lines, "  Another computer of yours: ur harness ls shows them")
		}
	}
	return lines
}

// What stands under the models: web search, which is a provider like any other, and the tiers that are off.
func urModelsUnderLines(listing *sidecar.InferModelsListing) []string {
	lines := []string{}
	for _, search := range listing.Search {
		parts := []string{"web search", sidecar.HarnessSanitizeLine(search.Name)}
		if tier := urModelTierWords(search.Tier); tier != "" {
			parts = append(parts, tier)
		}
		lines = append(lines, strings.Join(parts, "  "))
	}
	if line := urModelTiersOffLine(listing.TiersOff); line != "" {
		lines = append(lines, line)
	}
	return lines
}

// One progress line: the file in hand and how far it is.
func urModelsPullLine(reply *sidecar.DaemonModelsPullReply) string {
	progress := reply.Progress
	if progress == nil {
		return fmt.Sprintf("%s: starting", sidecar.HarnessSanitizeLine(reply.Name))
	}
	file := sidecar.HarnessSanitizeLine(progress.File)
	if progress.Phase == sidecar.InferPullPhaseEngine {
		return fmt.Sprintf("engine %s (%d of %d): %s of %s", file, progress.FileIndex, progress.FileCount,
			urModelsSize(progress.DoneByteCount), urModelsSize(progress.ByteCount))
	}
	return fmt.Sprintf("model %s: %d of %d chunks done, %s of %s", file, progress.DoneChunkCount,
		progress.ChunkCount, urModelsSize(progress.DoneByteCount), urModelsSize(progress.ByteCount))
}

// What a pull says where the api doesn't serve the model's file. The files come from nowhere else (owner, 1278), so
// there is nothing for the person to do but wait.
const urModelsAbsentText = "isn't available right now, try again later"

// What a failed pull says: its code, the chunk download_corrupt names, and why.
func urModelsPullError(pullErr *sidecar.InferPullError) error {
	if pullErr == nil {
		return errors.New("the pull failed")
	}
	where := ""
	if pullErr.Chunk != nil {
		if *pullErr.Chunk < 0 {
			where = " at the index"
		} else {
			where = fmt.Sprintf(" at chunk %d", *pullErr.Chunk)
		}
	}
	fix := ""
	switch pullErr.Code {
	case string(sidecar.InferDownloadErrorCorrupt):
		fix = "; what passed is kept, so ur models pull again resumes there"
	case string(sidecar.InferDownloadErrorUnavailable), string(sidecar.InferErrorCanceled):
		fix = "; ur models pull again resumes at the first chunk missing"
	case string(sidecar.InferDownloadErrorAbsent):
		return fmt.Errorf("%s: the model %s", pullErr.Code, urModelsAbsentText)
	}
	return fmt.Errorf("%s%s: %s%s", pullErr.Code, where, sidecar.HarnessSanitizeLine(pullErr.Message), fix)
}

// What a watch says that ended before its pull did. An interrupt leaves the pull to the daemon; a daemon that stopped
// took it along, and what passed is kept.
func urModelsPullCut(ctx context.Context, err error) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return &urExitError{code: urExitInterrupted, err: errors.New("no longer watching: the daemon goes on with the pull, and ur models pull again shows it")}
	case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
		return urModelsPullError(&sidecar.InferPullError{Code: string(sidecar.InferErrorCanceled), Message: "the daemon stopped"})
	}
	return err
}

// ur models pull: the daemon's pull of name followed to its end, a line at each chunk.
func runUrModelsPull(ctx context.Context, cli *urCli, network string, name string) error {
	params := &sidecar.DaemonModelsPullParams{Network: network, Name: name, Follow: true}
	reply := &sidecar.DaemonModelsPullReply{}
	err := urCallDaemonFollowing(ctx, cli, sidecar.DaemonMethodModelsPull, params, false, reply, func(method string, raw json.RawMessage) {
		if method != sidecar.DaemonNotifyModelsPullProgress {
			return
		}
		progress := &sidecar.DaemonModelsPullReply{}
		if json.Unmarshal(raw, progress) == nil {
			cli.printf("%s\n", urModelsPullLine(progress))
		}
	})
	if err != nil {
		return urModelsPullCut(ctx, err)
	}
	if reply.State != sidecar.DaemonModelsPullDone {
		return urModelsPullError(reply.Error)
	}
	cli.printf("%s is on this device\n", sidecar.HarnessSanitizeLine(name))
	return nil
}

// The models key's lines.
func urModelsSettingsLines(settings *sidecar.InferModelsSettings) []string {
	lines := []string{}
	if settings.Unreadable {
		lines = append(lines, "the models key does not read, so every model is refused, and mail and calendars kept from MCP sessions, until it is set again: "+
			sidecar.HarnessSanitizeLine(settings.Reason))
	}
	defaultModel := settings.Default
	if defaultModel == "" {
		defaultModel = "none"
	}
	lines = append(lines, "default: "+sidecar.HarnessSanitizeLine(defaultModel))
	for _, task := range sidecar.PickerTasks() {
		if id := settings.Picks[string(task)]; id != "" {
			lines = append(lines, task.Label()+" · "+sidecar.HarnessSanitizeLine(id))
		}
	}
	switch {
	case settings.Allow == nil:
		lines = append(lines, "allow: every model")
	case len(settings.Allow) == 0:
		lines = append(lines, "allow: no model")
	default:
		lines = append(lines, "allow: "+sidecar.HarnessSanitizeLine(strings.Join(settings.Allow, " ")))
	}
	if len(settings.AnySeller) > 0 {
		lines = append(lines, "Any verified seller for "+sidecar.HarnessSanitizeLine(strings.Join(settings.AnySeller, " ")))
	}
	if len(settings.Residency) > 0 {
		lines = append(lines, "Residency "+sidecar.HarnessSanitizeLine(string(settings.Residency)))
	}
	tiers := []string{}
	for _, tier := range settings.Tiers {
		if words := urModelTierWords(tier); words != "" && (settings.NetworkTiers == nil || slices.Contains(settings.NetworkTiers, tier)) {
			tiers = append(tiers, words)
		}
	}
	if 0 < len(tiers) {
		lines = append(lines, "privacy tiers on: "+strings.Join(tiers, ", "))
	}
	mcpMail := "off"
	if settings.McpMail {
		mcpMail = "on"
	}
	lines = append(lines, "sign_in_mail: "+sidecar.HarnessSanitizeLine(settings.SignInMail), "mcp_mail: "+mcpMail,
		"search_engine: "+urSearchEngineText(settings.SearchEngine, settings.SearchEnginesOff))
	for _, name := range slices.Sorted(maps.Keys(settings.Alternates)) {
		lines = append(lines, fmt.Sprintf("alternates %s: %s", sidecar.HarnessSanitizeLine(name), sidecar.HarnessSanitizeLine(strings.Join(settings.Alternates[name], ", "))))
	}
	for _, provider := range slices.Sorted(maps.Keys(settings.Egress)) {
		lines = append(lines, fmt.Sprintf("egress %s: %s", sidecar.HarnessSanitizeLine(provider),
			sidecar.HarnessSanitizeLine(string(settings.Egress[provider]))))
	}
	harnesses := []string{}
	for harness := range settings.Harness {
		harnesses = append(harnesses, harness)
	}
	slices.Sort(harnesses)
	for _, harness := range harnesses {
		tiers := []string{}
		for tier := range settings.Harness[harness] {
			tiers = append(tiers, tier)
		}
		slices.Sort(tiers)
		for _, tier := range tiers {
			lines = append(lines, fmt.Sprintf("harness %s %s: %s", sidecar.HarnessSanitizeLine(harness), sidecar.HarnessSanitizeLine(tier),
				sidecar.HarnessSanitizeLine(settings.Harness[harness][tier])))
		}
	}
	for _, warning := range settings.Warnings {
		lines = append(lines, "passed over: "+sidecar.HarnessSanitizeLine(warning))
	}
	return lines
}

// ur models settings.
func runUrModelsSettings(ctx context.Context, cli *urCli, network string, jsonOut bool) error {
	settings := &sidecar.InferModelsSettings{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsSettings, &sidecar.DaemonModelsParams{Network: network}, false, settings); err != nil {
		return err
	}
	if jsonOut {
		encoded, err := json.Marshal(settings)
		if err != nil {
			return err
		}
		cli.stdout.Write(sidecar.HarnessJsonTerminalSafe(append(encoded, '\n')))
		return nil
	}
	for _, line := range urModelsSettingsLines(settings) {
		cli.printf("%s\n", line)
	}
	// where calls may leave from is this device's policy's, a read beside the key's, so a refusal of it is a line
	egresses := &sidecar.DaemonModelsEgressesReply{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsEgresses, &sidecar.DaemonModelsParams{Network: network}, false, egresses); err != nil {
		cli.printf("egress choices: not known here: %s\n", sidecar.HarnessSanitizeLine(err.Error()))
		return nil
	}
	for _, line := range urModelsEgressChoiceLines(egresses.Choices) {
		cli.printf("%s\n", line)
	}
	return nil
}

// What the company would see, by a choice's kind of address (DESIGN-COMPUTE §30.8's table).
func urModelsEgressAddress(addressKind string) string {
	switch addressKind {
	case sidecar.ModelEgressAddressDevice:
		return "this device's address, through your VPN while it is on"
	case sidecar.ModelEgressAddressNetworkExit:
		return "an exit's address, the network choosing it"
	case sidecar.ModelEgressAddressEnclave:
		return "your enclave's address"
	}
	return sidecar.HarnessSanitizeLine(addressKind)
}

// A line a choice: what the company would see, and why one is refused here.
func urModelsEgressChoiceLines(choices []sidecar.ModelEgressChoice) []string {
	lines := []string{}
	for _, choice := range choices {
		line := fmt.Sprintf("egress choice %s: the company sees %s", sidecar.HarnessSanitizeLine(string(choice.Egress)),
			urModelsEgressAddress(choice.AddressKind))
		if choice.RefusedBy != "" {
			line += "; refused here: " + sidecar.HarnessSanitizeLine(choice.Refusal)
		}
		lines = append(lines, line)
	}
	return lines
}

// The change the set's options ask, refused where it changes nothing or an option does not read.
func urModelsSetParams(network string, options docopt.Opts) (*sidecar.DaemonModelsSetParams, error) {
	params := &sidecar.DaemonModelsSetParams{Network: network}
	task, _ := options.String("--task")
	id, _ := options.String("--pick")
	if task != "" || id != "" {
		pair, ok := sidecar.ParsePickerCombination(id)
		if !ok || sidecar.PickerTask(task).Label() == "" || (task == string(sidecar.PickerChat) && pair.Mentor != "") {
			return nil, errors.New("choose a valid model combination for the task")
		}
		params.Picks = map[string]string{task: id}
	}
	if value, err := options.String("--default"); err == nil && value != "" {
		params.Default = &value
	}
	if value, err := options.String("--residency"); err == nil && value != "" {
		switch value {
		case "anywhere", "custodian":
			params.Residency, _ = json.Marshal(value)
		default:
			params.Residency = json.RawMessage(value)
		}
		if err := params.Apply(&sidecar.HarnessModelsKey{}); err != nil {
			return nil, errors.New(`--residency takes anywhere, custodian or a country list such as {"allow":["EU/EEA","US"]} or {"deny":["US"]}`)
		}
	}
	if value, err := options.String("--any-seller"); err == nil && value != "" {
		model, err := sidecar.InferParseModelName(value, sidecar.DefaultInferSettings())
		if err != nil || model.Effort == "" || model.Provider == "local" {
			return nil, errors.New("--any-seller requires the full remote model name including effort")
		}
		params.AddSeller = value
	}
	if value, err := options.String("--tee-only"); err == nil && value != "" {
		on := false
		switch value {
		case "on":
			on = true
		case "off":
		default:
			return nil, errors.New("--tee-only is on or off")
		}
		params.TeeOnly = &on
	}
	if value, err := options.String("--sign-in-mail"); err == nil && value != "" {
		if value != string(sidecar.HarnessSignInMailWithhold) && value != string(sidecar.HarnessSignInMailAllow) {
			return nil, errors.New("--sign-in-mail is withhold or allow")
		}
		params.SignInMail = &value
	}
	if value, err := options.String("--mcp-mail"); err == nil && value != "" {
		on := false
		switch value {
		case "on":
			on = true
		case "off":
		default:
			return nil, errors.New("--mcp-mail is on or off")
		}
		params.McpMail = &on
	}
	if value, err := options.String("--search-engine"); err == nil && value != "" {
		if value != sidecar.WebSearchEngineAuto && !slices.Contains(sidecar.WebSearchEngines, value) {
			return nil, fmt.Errorf("--search-engine is auto, %s", strings.Join(sidecar.WebSearchEngines, " or "))
		}
		params.SearchEngine = &value
	}
	if globs, ok := options["--allow"].([]string); ok && 0 < len(globs) {
		allow := slices.Clone(globs)
		params.Allow = &allow
	}
	if value, err := options.String("--alternate"); err == nil {
		model, entries, found := strings.Cut(value, "=")
		if !found || model == "" {
			return nil, errors.New("--alternate takes model=entry[,entry...] or model= to remove the list")
		}
		names := []string{}
		if entries != "" {
			names = strings.Split(entries, ",")
			if slices.Contains(names, "") {
				return nil, errors.New("--alternate names an empty entry")
			}
		}
		params.Alternates = map[string][]string{model: names}
	}
	if harness, _ := options.String("--harness"); harness != "" {
		params.Harness = harness
		params.Tier, _ = options.String("--tier")
		params.Model, _ = options.String("<name>")
	}
	if choice, err := options.String("--egress"); err == nil {
		provider, err := options.String("--provider")
		if err != nil {
			provider = "default"
		}
		params.Egress = &sidecar.InferModelEgressChange{Provider: provider, Choice: sidecar.ModelEgress(choice)}
		if err := params.Egress.Check(); err != nil {
			return nil, err
		}
	}
	if params.Empty() {
		return nil, errUrModelsSetNothing
	}
	return params, nil
}

// A choice of search engine with what it means: whose the question becomes, and that it's nobody's where the privacy
// tier of the engine is off, as off names them.
func urSearchEngineText(engine string, off map[string]sidecar.ModelTier) string {
	if engine == "" || engine == sidecar.WebSearchEngineAuto {
		names, why := []string{}, []string{}
		for _, one := range sidecar.WebSearchEngines {
			if tier, isOff := off[one]; isOff {
				why = append(why, sidecar.WebSearchTierOffText(one, tier))
			} else {
				names = append(names, sidecar.WebSearchEngineName(one))
			}
		}
		switch {
		case len(names) == 0:
			return sidecar.WebSearchEngineAuto + " (no web search: " + strings.Join(why, ", ") + ")"
		case 0 < len(why):
			return sidecar.WebSearchEngineAuto + " (" + strings.Join(names, ", then ") + " only: " + strings.Join(why, ", ") + ")"
		}
		return sidecar.WebSearchEngineAuto + " (" + strings.Join(names, ", then ") + ")"
	}
	if tier, isOff := off[engine]; isOff {
		return engine + " (no web search: " + sidecar.WebSearchTierOffText(engine, tier) + ")"
	}
	return engine + " (" + sidecar.WebSearchEngineName(engine) + " only)"
}

// The change as the person reads it before saying yes: each field from what it is to what it would be.
func urModelsSetLines(now *sidecar.InferModelsSettings, params *sidecar.DaemonModelsSetParams) []string {
	lines := []string{}
	change := func(field string, from string, to string) {
		lines = append(lines, fmt.Sprintf("%s: %s -> %s", field, sidecar.HarnessSanitizeLine(from), sidecar.HarnessSanitizeLine(to)))
	}
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	for task, id := range params.Picks {
		change(sidecar.PickerTask(task).Label(), now.Picks[task], id)
	}
	if params.Default != nil {
		change("default", now.Default, *params.Default)
	}
	for _, name := range slices.Sorted(maps.Keys(params.Alternates)) {
		change("alternates "+sidecar.HarnessSanitizeLine(name), strings.Join(now.Alternates[name], ", "), strings.Join(params.Alternates[name], ", "))
	}
	if params.Residency != nil {
		from := string(now.Residency)
		if from == "" {
			from = `"anywhere"`
		}
		change("Where models may run", from, string(params.Residency))
	}
	if params.AddSeller != "" {
		change("Any verified seller for "+sidecar.HarnessSanitizeLine(params.AddSeller), onOff(slices.Contains(now.AnySeller, params.AddSeller)), "on")
	}
	if params.TeeOnly != nil {
		// the older word for the tier's switch, which ur models tiers has
		change("privacy tier "+urModelTierWords(sidecar.ModelTierNotPrivate), onOff(!now.TeeOnly), onOff(!*params.TeeOnly))
	}
	if params.SignInMail != nil {
		change("sign_in_mail", now.SignInMail, *params.SignInMail)
	}
	if params.McpMail != nil {
		change("mcp_mail", onOff(now.McpMail), onOff(*params.McpMail))
	}
	if params.SearchEngine != nil {
		change("search_engine", urSearchEngineText(now.SearchEngine, now.SearchEnginesOff), urSearchEngineText(*params.SearchEngine, now.SearchEnginesOff))
	}
	if params.Allow != nil {
		from := "every model"
		if now.Allow != nil {
			from = strings.Join(now.Allow, " ")
		}
		change("allow", from, strings.Join(*params.Allow, " "))
	}
	if params.Harness != "" {
		change("harness "+params.Harness+" "+params.Tier, now.Harness[params.Harness][params.Tier], params.Model)
	}
	if egress := params.Egress; egress != nil {
		from := string(now.Egress[egress.Provider])
		if from == "" {
			from = "unset"
		}
		change("egress "+sidecar.HarnessSanitizeLine(egress.Provider), from, string(egress.Choice))
	}
	return lines
}

// What the terminal asks once the change is shown: a pick, which the command takes alone, by its task type (§40.16).
func urModelsSetQuestion(params *sidecar.DaemonModelsSetParams) string {
	for task := range params.Picks {
		return "Pick this for " + sidecar.PickerTask(task).Label() + "?"
	}
	return "set the models key?"
}

// ur models set: the change printed, a yes taken on /dev/tty, then the Confirm method; refused without a terminal.
func runUrModelsSet(ctx context.Context, cli *urCli, network string, options docopt.Opts,
	callDaemon func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error) error {
	params, err := urModelsSetParams(network, options)
	if err != nil {
		return err
	}
	read := &sidecar.DaemonModelsSettingsParams{
		DaemonModelsParams: sidecar.DaemonModelsParams{Network: network},
		EgressPreview:      params.Egress != nil,
	}
	now := &sidecar.DaemonModelsEgressPreview{}
	if err := callDaemon(ctx, sidecar.DaemonMethodModelsSettings, read, false, now); err != nil {
		return err
	}
	if (params.Residency != nil || params.AddSeller != "") && !now.Placement {
		return errors.New("the daemon did not report a readable placement policy")
	}
	if engine := params.SearchEngine; engine != nil {
		if tier, isOff := now.SearchEnginesOff[*engine]; isOff {
			return fmt.Errorf("searches can't go to %s alone: %s. ur models tiers turns it on", sidecar.WebSearchEngineName(*engine), sidecar.WebSearchTierOffText(*engine, tier))
		}
	}
	if params.Egress != nil {
		if now.NetworkId == (sidecar.Id{}) {
			return errUrModelsEgressNetwork
		}
		if requestedId, err := sidecar.ParseId(network); err == nil && requestedId != now.NetworkId {
			return errUrModelsEgressNetwork
		}
		params.Network = now.NetworkId.String()
	}
	lines := urModelsSetLines(&now.InferModelsSettings, params)
	for task, id := range params.Picks {
		listing := &sidecar.InferModelsListing{}
		request := &sidecar.DaemonModelsListParams{Network: params.Network, InferModelsFilter: sidecar.InferModelsFilter{Task: task, All: true}}
		if err := callDaemon(ctx, sidecar.DaemonMethodModelsList, request, false, listing); err != nil {
			return err
		}
		if listing.Picker == nil {
			return sidecar.ErrInferPickRequired
		}
		row := listing.Picker.Entry(id)
		if row == nil || row.Disabled != "" {
			return sidecar.ErrInferPickRequired
		}
		lines = append(lines, urPickerDetail(row)...)
		params.AcknowledgePair = row.Acknowledge
	}
	tty, err := cli.openTty()
	if err != nil {
		return fmt.Errorf("nothing changed: %w: %w", errUrNoTty, err)
	}
	if params.Egress != nil {
		lines = append([]string{"network " + params.Network}, lines...)
	}
	_, err = fmt.Fprintln(tty, strings.Join(lines, "\n"))
	tty.Close()
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, urModelsSetQuestion(params))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	written := &sidecar.InferModelsSettings{}
	if err := callDaemon(ctx, sidecar.DaemonMethodModelsSet, params, true, written); err != nil {
		return err
	}
	if err := params.CheckPlacementReply(written); err != nil {
		return fmt.Errorf("the daemon did not confirm placement: %w", err)
	}
	for _, line := range urModelsSettingsLines(written) {
		cli.printf("%s\n", line)
	}
	return nil
}
