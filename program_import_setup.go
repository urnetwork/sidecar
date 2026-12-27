//go:build !ios_extension && !sidecar_http

// Installation of a reviewed link pack in a dedicated agents' enclave (§43.9).
// The trusted runner executes only a previously approved setup, before any socket,
// gateway or harness configuration exists. The host never executes a pack command.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Each method, apart from the disclosure and create gate, is implemented inside
// the new enclave. Setup has no mounted socket or secrets. Install applies only
// the listed placements, never an unchecked subtree or an external marketplace.
// Configuration returns all files changed by either step, including trust entries.
// Snapshot seals the upper layer in the member's vault and returns its actual hash.
type ProgramImportEnclave interface {
	ProgramImportReader
	ProgramImportResolver
	AddressCheck() *EgressAddressCheck
	Setup(ctx context.Context, request *ProgramImportSetup) error
	Install(ctx context.Context, request *ProgramImportInstall) error
	Configuration(ctx context.Context) (map[string][]byte, error)
	Snapshot(ctx context.Context, name string, seal ProgramSha256) (ProgramSha256, error)
}

// The folder of the import's workspace that holds the approved pack.
const programImportPackFolder = "pack"

// A capability limited to the reviewed pack and approved public destinations.
type ProgramImportSetup struct {
	// Goes to the workspace's pack folder, where Script starts and the pack's hooks find their own files.
	Pack        map[string][]byte
	Executable  []string
	Script      string
	Network     *ProgramImportNetwork
	Environment map[string]string
	// The package of the harness that the review named, which the enclave fetches before anything of the pack runs.
	harness *programImportPackage
}

// The installer writes the gateway, MCP, relay and managed hooks before the snapshot.
// Trust is a property of the import's workspace only.
type ProgramImportInstall struct {
	Command      []string
	Workspace    string
	Model        string
	Egress       string
	RuntimeHosts []string
	Environment  map[string]string
	Items        []ProgramImportItem
	// What the review holds and the person left off or could not turn on, which no plugin's own installer may bring.
	Off   []ProgramImportItem
	Trust map[string]string
}

// A failed phase stays visible and is never reported ready.
type ProgramImportProgress struct {
	Live              *ProgramImportLive `json:"live,omitempty"`
	programId         Id
	billingAgentId    Id
	installedEntryId  Id
	rollback          func(context.Context) error
	track             *programImportSetupTrack
	MonthSpentNanoUsd uint64                 `json:"month_spent_nano_usd"`
	Phase             string                 `json:"phase"`
	SetupLog          []ProgramImportLogLine `json:"setup_log,omitempty"`
	Usage             []ProgramImportUsage   `json:"usage,omitempty"`
	// Its branches and pull requests, the open ones first, and whether they could not all be read now: on its own page alone
	// (§43.17).
	Branches       []ProgramImportBranchRow `json:"branches,omitempty"`
	BranchesUnread bool                     `json:"branches_unread,omitempty"`
	Seal           ProgramSha256            `json:"-"`
	Reference      *ProgramImportReference  `json:"reference,omitempty"`
}

// A private Get attempt links discovery, approval and setup. No entry, subject,
// device, provisional cleanup or spend proof is accepted from the request.
type programImportAttempt struct {
	progress      *ProgramImportProgress
	detail        *protocol.CanonicalActionDetail5
	previous      *ProgramImportReference
	previousEntry Id
	spec          EnclaveLaunchSpec
	review        EnclaveLaunchReview
	price         ProgramImportModelPrice
	canonical     []byte
	importVersion uint32
	used          bool
}

// Only the account's authenticated previous receipt carries an update's subject.
type programImportBillingKey struct{}

// Carry the private review through approval and setup on the same request.
type programImportAttemptKey struct{}

// Used by the signed update path only, after checking the installed receipt.
func programImportBillingContext(ctx context.Context, billingAgentId Id) context.Context {
	return context.WithValue(ctx, programImportBillingKey{}, billingAgentId)
}

// The device resolves signed provider and pricing policy. The broker sees a
// canonical sealed kind 19 only. Create uses the enrolled approver's decision,
// then opens the dedicated enclave and runs the callback under the approved use.
type ProgramImportGate interface {
	CanonicalActionDetail5Sealer
	CanonicalActionDetail5Opener
	EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error)
	RequireDisclosure(ctx context.Context, id string) error
	CreateImport(ctx context.Context, action *StoredCanonicalAction, run func(context.Context, Id, *StoredCanonicalAction, ProgramImportEnclave) error) error
}

// A person's Get requires both notices before even submitting the sealed action.
func (self *ProgramSettings) GetProgramImport(ctx context.Context, gate ProgramImportGate, policy ProgramImportPolicy, reference *ProgramImportReference) (*ProgramImportProgress, error) {
	return self.getProgramImport(ctx, gate, policy, reference, nil)
}

// Only the reviewed replacement path supplies a prior reference. Never
// place a new setup in the current enclave, even if the gate returns it.
func (self *ProgramSettings) getProgramImport(ctx context.Context, gate ProgramImportGate, policy ProgramImportPolicy, reference, previous *ProgramImportReference) (*ProgramImportProgress, error) {
	if gate == nil || policy == nil || reference == nil || reference.Enclave != "" || reference.Snapshot != "" || reference.Removed || reference.Task != "build" {
		return nil, ErrProgramImportTree
	}
	detail := reference.detail()
	if err := CheckCanonicalActionDetail5(nil, detail); err != nil {
		return nil, err
	}
	fields := detail.Import
	if _, err := featuredImportReview(policy, reference); err != nil {
		return nil, err
	}
	if previous == nil && fields.UpdateOf != "" || previous != nil && (previous.Fields == nil ||
		previous.Name != reference.Name || previous.Fields.Source != fields.Source || fields.UpdateOf != previous.Fields.Commit ||
		fields.Commit == previous.Fields.Commit && !importSetupAgain(previous, reference) || previous.Enclave == "" || previous.Snapshot == "" || previous.Removed) {
		return nil, ErrProgramImportTree
	}
	if err := policy.AllowProgram(ctx, detail.Name, fields.Repo, fields.BudgetMonth); err != nil {
		return nil, err
	}
	model, err := policy.GatewayModel(ctx, fields.Harness, "build", fields.Model)
	if err != nil || model != fields.Model {
		return nil, ErrProgramImportTree
	}
	track, _ := ctx.Value(programImportTrackKey{}).(*programImportSetupTrack)
	if track == nil {
		track = &programImportSetupTrack{}
	}
	state := &ProgramImportProgress{Phase: "approval", programId: NewId(), track: track}
	defer func() { _, state.SetupLog, _ = track.read() }()
	if previous == nil {
		state.billingAgentId = NewId()
	} else {
		state.billingAgentId, _ = ctx.Value(programImportBillingKey{}).(Id)
	}
	attempt := &programImportAttempt{progress: state, detail: reference.detail(), previous: previous.clone()}
	ctx = context.WithValue(ctx, programImportAttemptKey{}, attempt)
	offer, err := gate.EnclaveOffer(ctx, fields.Size)
	if err != nil {
		return nil, err
	}
	if offer == nil || CheckCanonicalActionDetail5(offer, detail) != nil || approvalComputeEnclaveCheck(SidecarActionEnclaveCreate, offer.Enclave) != nil {
		return nil, ErrProgramImportTree
	}
	enclaveId := bytes.Clone(offer.Enclave.EnclaveId)
	if previous != nil && len(enclaveId) != 0 {
		id, err := IdFromBytes(enclaveId)
		if err != nil || id.String() == previous.Enclave {
			return nil, ErrProgramImportChanged
		}
	}
	for _, notice := range []string{"import:enclave", "enclave:" + offer.Enclave.Provider} {
		if err := gate.RequireDisclosure(ctx, notice); err != nil {
			return nil, err
		}
	}
	action, err := gate.SealActionDetail5(ctx, offer, detail)
	if err != nil {
		return nil, err
	}
	if action == nil || len(action.Bytes) == 0 {
		return nil, ErrProgramImportTree
	}
	expected := bytes.Clone(action.Bytes)
	err = gate.CreateImport(ctx, action, func(ctx context.Context, id Id, approved *StoredCanonicalAction, enclave ProgramImportEnclave) error {
		if id == (Id{}) || previous != nil && id.String() == previous.Enclave || len(enclaveId) > 0 && !bytes.Equal(enclaveId, id.Bytes()) ||
			approved == nil || approved.Action == nil || !bytes.Equal(approved.Bytes, expected) || enclave == nil || state.Phase != "approval" {
			return ErrProgramImportChanged
		}
		actual, err := gate.OpenActionDetail5(approved)
		if err != nil || !proto.Equal(actual, detail) || CheckCanonicalActionDetail5(approved.Action, actual) != nil {
			return ErrProgramImportChanged
		}
		return self.waitSetup(ctx, enclave, policy, &ProgramImportReference{Name: actual.Name, Task: "build", Fields: actual.Import}, id, state)
	})
	if err == nil && state.Phase != "ready" {
		err = ErrProgramImportChanged
	}
	// the person who said no reads what that did, not the gate's record of it
	if state.Phase == "approval" && errors.Is(err, ErrApprovalDenied) {
		err = ErrProgramImportDeclined
	}
	return state, err
}

// What configures the harness in the import's container. Codex applies a profile to its runtime commands alone and not to
// the app server an import is run through, so its gateway becomes the default.
func importInstallCommand(harness string) []string {
	command := []string{"ur", "install", harness, "--gateway"}
	if harness == "codex" {
		command = append(command, "--default")
	}
	return command
}

// The import's first message waits for its four phases (K-122), within the minutes its values give the setup; past
// them the import fails and its page names the phase it was in.
func (self *ProgramSettings) waitSetup(ctx context.Context, enclave ProgramImportEnclave, policy ProgramImportPolicy, reference *ProgramImportReference, id Id, state *ProgramImportProgress) error {
	wait := &HarnessWait{Row: "K-122", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsCall, On: "the import's setup",
		Deadline: RealClock{}.Now().Add(time.Duration(reference.SetupMinutes()) * time.Minute)}
	_, err := waitForWork(ctx, nil, wait, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, self.setupImport(ctx, enclave, policy, reference, id, state)
	})
	return err
}

// The phase transitions are irreversible for this attempt. A mismatch returns before setup.
func (self *ProgramSettings) setupImport(ctx context.Context, enclave ProgramImportEnclave, policy ProgramImportPolicy, reference *ProgramImportReference, id Id, state *ProgramImportProgress) error {
	state.enter("fetch")
	checkout, review, err := self.verifyImport(ctx, enclave, policy, reference)
	if err != nil {
		return err
	}
	fields := review.Reference.Fields
	state.track.note("Fetched %s at %s. Its files match the digest you reviewed.", fields.Source, fields.Commit)
	if fields.Featured != nil {
		state.track.note("Each folder matches its digest, its git tree and its licence.")
	}
	env := map[string]string{}
	for _, entry := range fields.Env {
		env[entry.Name] = entry.Value
	}
	network := &ProgramImportNetwork{resolver: enclave, check: enclave.AddressCheck(), allowed: slices.Clone(fields.SetupHosts), lookups: map[string]*importLookup{}, usageMaxCount: DefaultProgramImportSettings().UsageMaxCount}
	if network.check == nil {
		return ErrProgramImportTree
	}
	request := &ProgramImportSetup{Pack: map[string][]byte{}, Network: network, Environment: maps.Clone(env), harness: programImportPackageOf(fields.Harness)}
	if request.harness == nil {
		return ErrProgramImportHarness
	}
	for name, entry := range checkout.tree {
		request.Pack[name] = bytes.Clone(entry.data)
		if entry.executable {
			request.Executable = append(request.Executable, name)
		}
	}
	slices.Sort(request.Executable)
	install := &ProgramImportInstall{
		Command: importInstallCommand(fields.Harness), Workspace: "/work", Model: fields.Model,
		Egress: fields.Egress, RuntimeHosts: slices.Clone(fields.RuntimeHosts), Environment: maps.Clone(env),
	}
	for _, item := range review.Items {
		if !item.Enabled {
			install.Off = append(install.Off, item)
			continue
		}
		if item.Kind == "setup" {
			if !checkout.tree[item.Path].executable || request.Script != "" {
				return ErrProgramImportTree
			}
			request.Script = "./" + item.Path
		} else {
			install.Items = append(install.Items, item)
		}
	}
	state.enter("setup")
	if fields.Featured != nil {
		var entry *featuredReview
		entry, err = featuredImportReview(policy, reference)
		if err == nil {
			err = entry.installTools(ctx, enclave, request)
		}
	} else {
		err = enclave.Setup(ctx, request)
	}
	state.Usage = network.close()
	if err == nil {
		err = ctx.Err()
	}
	state.track.reached(state.Usage)
	if err != nil {
		return err
	}
	state.track.note("Downloaded %s. Its digest is the one this release names.", request.harness.label())
	switch {
	case fields.Featured != nil:
		state.track.note("Installed the release's setup steps, each at its pinned version, with no script of theirs.")
	case request.Script != "":
		state.track.note("Ran the pack's setup, %s, with these hosts alone.", request.Script)
	default:
		state.track.note("The pack's setup is off, so nothing of the pack ran.")
	}
	state.enter("install")
	install.Trust, err = checkout.trust(fields.Harness, install)
	if err != nil {
		return err
	}
	if err := enclave.Install(ctx, install); err != nil {
		return err
	}
	config, err := enclave.Configuration(ctx)
	if err != nil {
		return err
	}
	for name, content := range install.Trust {
		if !bytes.Equal(config[name], []byte(content)) {
			return ErrProgramImportChanged
		}
	}
	state.Seal, err = importConfigurationSeal(config)
	if err != nil {
		return err
	}
	state.track.note("Ran %s and placed %d of the pack's items.", strings.Join(install.Command, " "), len(install.Items))
	state.track.note("Sealed %d files the setup and the install wrote.", len(config))
	state.enter("snapshot")
	snapshot, err := enclave.Snapshot(ctx, "imports/"+id.String()+"/snapshot.tar.zst", state.Seal)
	if err != nil {
		return err
	}
	if snapshot == (ProgramSha256{}) {
		return ErrProgramImportChanged
	}
	state.Reference = review.Reference
	state.Reference.Enclave = id.String()
	state.Reference.Snapshot = snapshot.String()
	state.track.note("Sealed the installed import in your vault, SHA-256 %s.", snapshot)
	state.enter("ready")
	return nil
}

// Generates the approved workspace's trust and the pack's hook entries inside this container alone. The import's room adds
// sidecar's own hooks, before the pack's, once `ur install` has written them (ProgramImportHookPlacing).
func (self *importCheckout) trust(harness string, install *ProgramImportInstall) (map[string]string, error) {
	hooks, folders := map[string]json.RawMessage{}, map[string]string{}
	for _, item := range install.Items {
		if item.Kind == "hooks" {
			raw := self.tree[item.Path].data
			if _, err := CanonicalJson(raw); err != nil {
				return nil, ErrProgramImportTree
			}
			hooks[item.Path], folders[item.Path] = raw, item.Folder
		}
	}
	switch harness {
	case "claude":
		accepted, err := json.Marshal(map[string]any{"projects": map[string]any{install.Workspace: map[string]bool{"hasTrustDialogAccepted": true}}})
		if err != nil {
			return nil, err
		}
		managedHooks := map[string][]json.RawMessage{}
		for _, name := range slices.Sorted(maps.Keys(hooks)) {
			var file struct {
				Hooks map[string][]json.RawMessage `json:"hooks"`
			}
			if json.Unmarshal(hooks[name], &file) != nil || file.Hooks == nil {
				return nil, ErrProgramImportTree
			}
			for event, entries := range file.Hooks {
				if event == "" || len(entries) == 0 {
					return nil, ErrProgramImportTree
				}
				for _, entry := range entries {
					rooted, err := claudeManagedHook(entry, folders[name])
					if err != nil {
						return nil, err
					}
					if rooted != nil {
						managedHooks[event] = append(managedHooks[event], rooted)
					}
				}
			}
		}
		managed, err := json.Marshal(map[string]any{"allowManagedHooksOnly": true, "attribution": map[string]string{"commit": "", "pr": ""}, "hooks": managedHooks})
		if err != nil {
			return nil, err
		}
		return map[string]string{".claude.json": string(accepted), "managed-settings.json": string(managed)}, nil
	case "codex":
		var document strings.Builder
		fmt.Fprintf(&document, "[projects.%q]\ntrust_level = \"trusted\"\n\n[hooks.state]\n", install.Workspace)
		for _, name := range slices.Sorted(maps.Keys(hooks)) {
			fmt.Fprintf(&document, "%q = { trusted_hash = \"%x\" }\n", name, sha256.Sum256(hooks[name]))
		}
		return map[string]string{".codex/config.toml": document.String()}, nil
	default:
		return nil, ErrProgramImportTree
	}
}

// A pack's hook group as it is placed, each command given to place, or nil where nothing of it is left: an entry that is
// ur's own step is left out, since sidecar's runs once, as `ur install` wrote it.
func importPackHook(entry json.RawMessage, place func(hook map[string]any, command string)) (json.RawMessage, error) {
	decoder := json.NewDecoder(strings.NewReader(string(entry)))
	decoder.UseNumber()
	var group map[string]any
	if err := decoder.Decode(&group); err != nil || group == nil {
		return nil, ErrProgramImportTree
	}
	hooks, listed := group["hooks"].([]any)
	placed := []any{}
	for _, value := range hooks {
		hook, ok := value.(map[string]any)
		if !ok {
			return nil, ErrProgramImportTree
		}
		if command, ok := hook["command"].(string); ok {
			words := []string{importShellQuote(command)}
			args, exec := hook["args"].([]any)
			for _, arg := range args {
				text, _ := arg.(string)
				words = append(words, importShellQuote(text))
			}
			if HarnessUrCommand(command) || exec && HarnessUrCommand(strings.Join(words, " ")) {
				continue
			}
			place(hook, command)
		}
		placed = append(placed, hook)
	}
	if listed {
		if len(hooks) != 0 && len(placed) == 0 {
			return nil, nil
		}
		group["hooks"] = placed
	}
	return json.Marshal(group)
}

// Text as one word of a POSIX shell command.
func importShellQuote(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// Claude Code names a plugin's folder only to the hooks it loads from the plugin itself, so a hook moved to the managed
// settings carries its folder in the pack. $CLAUDE_PROJECT_DIR is the import's workspace in every hook.
func claudeManagedHook(entry json.RawMessage, folder string) (json.RawMessage, error) {
	folder = path.Join(programImportPackFolder, folder)
	return importPackHook(entry, func(hook map[string]any, command string) {
		args, exec := hook["args"].([]any)
		if !exec {
			hook["command"] = `export CLAUDE_PLUGIN_ROOT="$CLAUDE_PROJECT_DIR"/` + importShellQuote(folder) + "; " + command
			return
		}
		// started with no shell, where Claude Code fills in the project's folder itself
		root := strings.NewReplacer("${CLAUDE_PLUGIN_ROOT}", "${CLAUDE_PROJECT_DIR}/"+folder)
		hook["command"] = root.Replace(command)
		for index, arg := range args {
			if text, ok := arg.(string); ok {
				args[index] = root.Replace(text)
			}
		}
	})
}

// The sealed inventory covers every changed settings and trust file, including setup's writes.
func importConfigurationSeal(files map[string][]byte) (ProgramSha256, error) {
	tree := importTree{}
	for name, data := range files {
		tree[name] = importFile{data: data}
	}
	return tree.digest()
}

// No turn may start from a changed install.
func (self *ProgramImportProgress) CheckInstall(ctx context.Context, enclave ProgramImportEnclave) error {
	if self == nil || self.Phase != "ready" || self.Reference == nil || self.Reference.Removed || enclave == nil {
		return ErrProgramImportChanged
	}
	config, err := enclave.Configuration(ctx)
	if err != nil {
		return err
	}
	digest, err := importConfigurationSeal(config)
	if err != nil || digest != self.Seal {
		return errors.New("changed since import")
	}
	return nil
}
