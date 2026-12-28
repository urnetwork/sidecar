//go:build !ios_extension && !sidecar_http

// A review binds only an import reference and the values the person chose. No pack
// bytes, private repo data, model requests or gateway credentials enter the review.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The sealed program reference. Enclaves, snapshots and device state never travel in a share.
type ProgramImportReference struct {
	Name     string                 `json:"name"`
	Task     string                 `json:"task"`
	Fields   *protocol.ImportFields `json:"values"`
	Enclave  string                 `json:"enclave,omitempty"`
	Snapshot string                 `json:"snapshot,omitempty"`
	Removed  bool                   `json:"removed,omitempty"`
}

// A bounded, read-only set of choices from the person's review.
type ProgramImportOptions struct {
	Name         string            `json:"name,omitempty"`
	Harness      string            `json:"harness,omitempty"`
	Model        string            `json:"model,omitempty"`
	Size         string            `json:"size,omitempty"`
	SetupHosts   []string          `json:"setup_hosts,omitempty"`
	Egress       string            `json:"egress,omitempty"`
	RuntimeHosts []string          `json:"runtime_hosts,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	Repo         string            `json:"repo,omitempty"`
	Items        map[string]bool   `json:"items,omitempty"`
	IdleStop     uint32            `json:"idle_stop,omitempty"`
	SetupMinutes uint32            `json:"setup_minutes,omitempty"`
	BudgetMonth  uint64            `json:"budget_month,omitempty"`
}

// Display rows are rebuilt from the pinned source on receipt and during setup.
type ProgramPackReview struct {
	Offer     *ProgramImportOffer     `json:"offer,omitempty"`
	Reference *ProgramImportReference `json:"reference"`
	Items     []ProgramImportItem     `json:"items"`
	Hosts     map[string]string       `json:"setup_host_reasons"`
	Notices   []string                `json:"notices"`
}

// The minutes its setup has for all four phases together (K-122). An import signed before its values had them keeps the
// unspecified ones, and its signed values stay as they are.
func (self *ProgramImportReference) SetupMinutes() uint32 {
	return cmp.Or(self.Fields.GetSetupMinutes(), DefaultProgramImportSettings().SetupMinutes)
}

// Carries a private, fully typed representation to kind 19. No field is duplicated in the clear.
func (self *ProgramImportReference) detail() *protocol.CanonicalActionDetail5 {
	if self == nil || self.Fields == nil {
		return nil
	}
	return &protocol.CanonicalActionDetail5{Name: self.Name, Role: approvalComputeDetailRoleAgents, Harness: self.Fields.Harness, Import: proto.Clone(self.Fields).(*protocol.ImportFields)}
}

// Produces a standalone, immutable, shareable reference after dropping the sender's device fields.
func (self *ProgramImportReference) share() (*ProgramImportReference, error) {
	detail := self.detail()
	if CheckCanonicalActionDetail5(nil, detail) != nil || self.Task != "build" || self.Removed || detail.Import.Featured != nil {
		return nil, ErrProgramImportTree
	}
	detail.Import.UpdateOf = ""
	return &ProgramImportReference{Name: detail.Name, Task: self.Task, Fields: detail.Import}, nil
}

// The broker's policy and installed image are supplied by the member, never by a pack.
type ProgramImportPolicy interface {
	GatewayModel(ctx context.Context, harness, task, model string) (string, error)
	AllowProgram(ctx context.Context, name, repo string, budget uint64) error
	ImageSkills(ctx context.Context) []string
}

// A telemetry or update check the release recognizes. No key means no known off switch.
type ProgramImportSwitch struct {
	Description string
	Key         string
	Value       string
}

// Optional signed release rules. A pack itself cannot nominate a variable or claim an exemption.
type ProgramImportPresets interface {
	ImportSwitches(ctx context.Context, source string, digest ProgramSha256) []ProgramImportSwitch
}

// Public names become a single lower-case label with no path, fragment or suffix from a URL.
func (self *ProgramImportSettings) importName(name string) string {
	var result strings.Builder
	for _, ch := range strings.ToLower(name) {
		if result.Len() >= self.NameMaxByteCount {
			break
		}
		switch {
		case ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9':
			result.WriteRune(ch)
		case result.Len() > 0 && !strings.HasSuffix(result.String(), "-"):
			result.WriteByte('-')
		}
	}
	return strings.TrimSuffix(result.String(), "-")
}

// A link's own name, or where a featured skill has it, that name with the first number free of one.
func (self *ProgramImportSettings) freeImportName(source string) string {
	name := self.importName(source)
	if !featuredNameReserved(name) {
		return name
	}
	for number := 2; ; number++ {
		suffix := fmt.Sprintf("-%d", number)
		numbered := strings.TrimSuffix(name[:min(len(name), max(self.NameMaxByteCount-len(suffix), 0))], "-") + suffix
		if !featuredNameReserved(numbered) {
			return numbered
		}
	}
}

// A variable no import may set (§43.13).
var ErrProgramImportEnv = errors.New("An import can't set this variable: a name holds only capitals, digits and underscores, is none that ur or the harness sets, and is no base URL, key, token, secret, proxy or loader variable; a value holds at most 256 bytes")

// Names the variable only where the name can hold nothing but a name; its value is never repeated.
func importEnvRefusal(name string) error {
	if len(name) == 0 || len(name) > DefaultProgramImportSettings().EnvMaxByteCount || strings.IndexFunc(name, func(ch rune) bool {
		return ch != '_' && (ch < '0' || ch > '9') && (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z')
	}) >= 0 {
		return ErrProgramImportEnv
	}
	return fmt.Errorf("%w: %s", ErrProgramImportEnv, name)
}

// The ordinary default and selected repository hosts are visible even if all setup scripts are off.
func (self *importCheckout) setupHosts() map[string]string {
	result := maps.Clone(self.hosts)
	for _, script := range []string{"setup", "setup.sh", "install.sh"} {
		file, ok := self.tree[script]
		if !ok || !file.executable {
			continue
		}
		for marker, host := range map[string]string{
			"npm": "registry.npmjs.org", "bun": "bun.sh", "cargo": "crates.io", "pip": "pypi.org", "playwright": "cdn.playwright.dev", "go install": "proxy.golang.org",
		} {
			if bytes.Contains(file.data, []byte(marker)) {
				result[host] = script + " uses " + marker
			}
		}
	}
	return result
}

// Resolves a public source and returns data only. Neither the model nor a shell runs.
func (self *ProgramSettings) DetectProgramImport(ctx context.Context, reader ProgramImportReader, policy ProgramImportPolicy, input string, options ProgramImportOptions) (*ProgramPackReview, error) {
	source, err := parseImportSource(input)
	if err != nil {
		return nil, err
	}
	checkout, err := self.fetchImport(ctx, reader, source, "")
	if err != nil {
		return nil, err
	}
	return checkout.review(ctx, source, policy, options)
}

// Chooses a known harness, checks the member's gateway and ceilings, then binds all enabled folders.
func (self *importCheckout) review(ctx context.Context, source *importSource, policy ProgramImportPolicy, options ProgramImportOptions) (*ProgramPackReview, error) {
	return self.reviewEntry(ctx, source, policy, options, nil)
}

// A featured review can only narrow to the skill folders in the pinned
// release. Ordinary links keep their choices and cannot use a reserved name.
func (self *importCheckout) reviewEntry(ctx context.Context, source *importSource, policy ProgramImportPolicy, options ProgramImportOptions, entry *featuredReview) (*ProgramPackReview, error) {
	if policy == nil {
		return nil, ErrProgramImportTree
	}
	settings := DefaultProgramImportSettings()
	found, err := self.detect(policy.ImageSkills(ctx))
	if err != nil {
		return nil, err
	}
	if entry != nil {
		if err := entry.configure(found, self, &options); err != nil {
			return nil, err
		}
	}
	harness := cmp.Or(options.Harness, found.harness)
	if err := importHarnessCheck(harness); err != nil {
		return nil, err
	}
	if err := found.selectItems(harness, options.Items); err != nil {
		return nil, err
	}
	model, err := policy.GatewayModel(ctx, harness, "build", options.Model)
	if err != nil {
		return nil, err
	}
	fields := &protocol.ImportFields{
		Source: source.address, Ref: source.ref, Commit: self.commit, TreeSha256: bytes.Clone(self.digest[:]), Formats: found.formats,
		Harness: harness, Model: model, Size: cmp.Or(options.Size, "cpu-2"), Egress: cmp.Or(options.Egress, "default"),
		RuntimeHosts: slices.Clone(options.RuntimeHosts), Repo: cmp.Or(options.Repo, "ask"),
		IdleStop: cmp.Or(options.IdleStop, settings.IdleMinutes), BudgetMonth: cmp.Or(options.BudgetMonth, settings.MonthNanoUsd),
		SetupMinutes: cmp.Or(options.SetupMinutes, settings.SetupMinutes),
	}
	name := options.Name
	if name == "" {
		name = settings.freeImportName(source.name)
	}
	review := &ProgramPackReview{Reference: &ProgramImportReference{Name: name, Task: "build", Fields: fields}, Items: found.items, Hosts: self.setupHosts(),
		Notices: importHarnessNotice(harness, model)}
	if entry == nil {
		near, err := featuredNameReview(name)
		if err != nil {
			return nil, err
		}
		if near != "" {
			review.Notices = append(review.Notices, "This isn't the featured "+near+": it comes from "+source.label()+".")
		}
	} else {
		fields.Featured, err = entry.reference()
		if err != nil {
			return nil, err
		}
		review.Hosts = maps.Clone(self.hosts)
		for _, host := range entry.Pin.Hosts {
			review.Hosts[host] = "reviewed package source"
		}
	}
	if entry == nil {
		pulled, err := linkWithdrawal(policy, source.address, self.commit)
		if err != nil {
			return nil, err
		}
		if pulled != nil {
			review.Notices = append(review.Notices, pulled.Line()+" "+pulled.Advice)
		}
	}
	if options.SetupHosts != nil {
		hosts := map[string]string{}
		for _, host := range options.SetupHosts {
			if _, exists := hosts[host]; exists {
				return nil, ErrProgramImportTree
			}
			hosts[host] = cmp.Or(review.Hosts[host], "person's choice")
		}
		review.Hosts = hosts
	}
	fields.SetupHosts = slices.Sorted(maps.Keys(review.Hosts))
	slices.Sort(fields.RuntimeHosts)
	env := map[string]string{"DO_NOT_TRACK": "1", "DISABLE_TELEMETRY": "1"}
	if presets, ok := policy.(ProgramImportPresets); ok {
		for _, preset := range presets.ImportSwitches(ctx, source.address, self.digest) {
			if preset.Key == "" {
				review.Notices = append(review.Notices, preset.Description+". No known way to turn this off.")
				continue
			}
			existing, known := env[preset.Key]
			if !settings.validEnv(preset.Key, preset.Value) || known && existing != preset.Value {
				return nil, ErrProgramImportTree
			}
			env[preset.Key] = preset.Value
			review.Notices = append(review.Notices, preset.Description+" disabled by "+preset.Key+"="+preset.Value+".")
		}
	}
	for _, key := range slices.Sorted(maps.Keys(options.Env)) {
		value := options.Env[key]
		if expected, required := env[key]; required && expected != value || !settings.validEnv(key, value) {
			return nil, importEnvRefusal(key)
		}
		env[key] = value
	}
	for _, key := range slices.Sorted(maps.Keys(env)) {
		fields.Env = append(fields.Env, &protocol.ImportEnv{Name: key, Value: env[key]})
	}
	folders := map[string]bool{}
	for _, item := range found.items {
		if item.Enabled {
			fields.On = append(fields.On, item.Path)
			folders[item.Folder] = true
		} else {
			fields.Off = append(fields.Off, item.Path)
		}
	}
	slices.Sort(fields.On)
	slices.Sort(fields.Off)
	if len(folders) == 0 {
		folders["."] = true
	}
	for _, folder := range slices.Sorted(maps.Keys(folders)) {
		identifier := self.tree.licence(folder)
		fields.Licences = append(fields.Licences, &protocol.ImportLicence{Path: folder, Spdx: identifier})
		if identifier == "none" {
			review.Notices = append(review.Notices, folder+": No licence: the author hasn't given others the right to use or copy this code. Import only if you have their permission.")
		} else if terms := self.tree.licenceTerms(folder, source.label()); terms != "" {
			review.Notices = append(review.Notices, terms)
		}
	}
	if program := programImportPackageOf(harness); program != nil {
		review.Notices = append(review.Notices, program.notice())
	}
	if fields.Egress != "none" {
		review.Notices = append(review.Notices, "The network's internet can still carry telemetry or update checks without a known switch.")
	}
	review.Notices = append(review.Notices, importReach(fields.Egress))
	if entry != nil {
		if len(fields.Licences) != len(entry.Pin.Folders) {
			return nil, errFeaturedInvalid
		}
		if err := entry.verifyCheckout(self, fields); err != nil {
			return nil, err
		}
	}
	if err := CheckCanonicalActionDetail5(nil, review.Reference.detail()); err != nil {
		return nil, err
	}
	if err := policy.AllowProgram(ctx, name, fields.Repo, fields.BudgetMonth); err != nil {
		return nil, err
	}
	return review, nil
}

// Reconstructs the choices from the sealed data instead of trusting a sharer's item labels.
func (self *ProgramImportReference) options() ProgramImportOptions {
	fields := self.Fields
	result := ProgramImportOptions{Name: self.Name, Harness: fields.Harness, Model: fields.Model, Size: fields.Size, SetupHosts: append([]string{}, fields.SetupHosts...), Egress: fields.Egress, RuntimeHosts: slices.Clone(fields.RuntimeHosts), Repo: fields.Repo, IdleStop: fields.IdleStop, SetupMinutes: fields.SetupMinutes, BudgetMonth: fields.BudgetMonth, Items: map[string]bool{}, Env: map[string]string{}}
	for _, item := range fields.On {
		result.Items[item] = true
	}
	for _, item := range fields.Off {
		result.Items[item] = false
	}
	for _, entry := range fields.Env {
		result.Env[entry.Name] = entry.Value
	}
	return result
}

// A recipient gets their own verified review. Its source, choices and digest must match the sender's.
func (self *ProgramSettings) ReviewSharedImport(ctx context.Context, reader ProgramImportReader, policy ProgramImportPolicy, reference *ProgramImportReference) (*ProgramPackReview, error) {
	shared, err := reference.share()
	if err != nil || reference.Enclave != "" || reference.Snapshot != "" || reference.Fields.UpdateOf != "" {
		return nil, ErrProgramImportShared
	}
	checkout, review, err := self.verifyImport(ctx, reader, policy, shared)
	if unreached := importUnreached(err); unreached != nil {
		return nil, unreached
	}
	if err != nil || checkout == nil {
		return nil, ErrProgramImportShared
	}
	return review, nil
}

// Fetches the exact reviewed commit and rechecks every digest and licence before placing anything.
func (self *ProgramSettings) verifyImport(ctx context.Context, reader ProgramImportReader, policy ProgramImportPolicy, reference *ProgramImportReference) (*importCheckout, *ProgramPackReview, error) {
	if CheckCanonicalActionDetail5(nil, reference.detail()) != nil || reference.Task != "build" || reference.Removed {
		return nil, nil, ErrProgramImportChanged
	}
	entry, err := featuredImportReview(policy, reference)
	if err != nil {
		return nil, nil, err
	}
	source, err := parseImportSource(reference.Fields.Source)
	if err != nil {
		return nil, nil, ErrProgramImportChanged
	}
	source.ref = reference.Fields.Ref
	checkout, err := self.fetchImport(ctx, reader, source, reference.Fields.Commit)
	if unreached := importUnreached(err); unreached != nil {
		return nil, nil, unreached
	}
	if err != nil || !bytes.Equal(reference.Fields.TreeSha256, checkout.digest[:]) {
		return nil, nil, ErrProgramImportChanged
	}
	review, err := checkout.reviewEntry(ctx, source, policy, reference.options(), entry)
	if err != nil {
		return nil, nil, err
	}
	review.Reference.Fields.UpdateOf = reference.Fields.UpdateOf
	if reference.Fields.SetupMinutes == 0 {
		// signed before the values had a setup's minutes: it is checked as it was signed
		review.Reference.Fields.SetupMinutes = 0
	}
	if !proto.Equal(reference.detail(), review.Reference.detail()) {
		return nil, nil, ErrProgramImportChanged
	}
	return checkout, review, nil
}

// The .agentx format uses a lowercase hex digest. The sealed canonical action
// carries exactly the same bytes in its typed protobuf field.
type importManifestValues struct {
	*protocol.ImportFields
	Tree *ProgramSha256 `json:"tree_sha256"`
}

// An exported file cannot contain the sender's enclave or snapshot identifiers.
type importManifestReference struct {
	Name   string                `json:"name"`
	Task   string                `json:"task"`
	Values *importManifestValues `json:"values"`
}

// The only document in an unsigned import.
type importManifest struct {
	Kind   string                   `json:"kind"`
	Import *importManifestReference `json:"import"`
}

// Rebuilds the typed sealed detail from the exact exported tree bytes.
func readImportManifest(raw []byte) (*ProgramImportReference, error) {
	var manifest importManifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.Kind != "import" || manifest.Import == nil {
		return nil, ErrProgramImportTree
	}
	entry := manifest.Import
	values := entry.Values
	if values == nil || values.ImportFields == nil || values.Tree == nil {
		return nil, ErrProgramImportTree
	}
	values.ImportFields.TreeSha256 = bytes.Clone(values.Tree[:])
	return &ProgramImportReference{Name: entry.Name, Task: entry.Task, Fields: values.ImportFields}, nil
}

// Exports exactly one canonical reference. A sender's runtime, approval and session history stay behind.
func (self *ProgramImportReference) shareManifest() ([]byte, error) {
	shared, err := self.share()
	if err != nil {
		return nil, err
	}
	digest := ProgramSha256(shared.Fields.TreeSha256)
	values := &importManifestValues{ImportFields: shared.Fields, Tree: &digest}
	raw, err := json.Marshal(&importManifest{Kind: "import", Import: &importManifestReference{Name: shared.Name, Task: shared.Task, Values: values}})
	if err != nil {
		return nil, ErrProgramImportTree
	}
	canonical, err := CanonicalJson(raw)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	decoded, err := readImportManifest(canonical)
	if err != nil || !proto.Equal(decoded.detail(), shared.detail()) {
		return nil, ErrProgramImportTree
	}
	return canonical, nil
}

// The only member in an unsigned imported pack is its manifest.
func (self *ProgramSettings) ExportImportReference(reference *ProgramImportReference) ([]byte, error) {
	raw, err := reference.shareManifest()
	if err != nil {
		return nil, err
	}
	writer := agentxDefinitionWriter{settings: self, skill: DefaultSkillSettings(), remaining: self.ExpandedMaxByteCount}
	member, err := writer.member("agentx.json", bytes.NewReader(raw), int64(len(raw)))
	if err != nil || self.EntryMaxCount < 1 {
		return nil, ErrProgramImportTree
	}
	return writeAgentxMembers([]agentxWrittenMember{member}, self)
}

// No graph, history, supplementary bytes or unknown fields can travel with a shared reference.
func (self *ProgramSettings) ReadImportReference(data []byte) (*ProgramImportReference, error) {
	members, _, err := readAgentxStagedMembersAndDigest(bytes.NewReader(data), self, nil)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	return readImportReferenceMembers(members)
}

// Verify the original manifest bytes before releasing bounded staging.
// A graph, directory, history or other extra member invalidates a reference.
func readImportReferenceMembers(members map[string]agentxMember) (*ProgramImportReference, error) {
	if len(members) != 1 || members["agentx.json"].kind != agentxManifestMember {
		return nil, ErrProgramImportTree
	}
	raw, err := members["agentx.json"].contents()
	if err != nil {
		return nil, ErrProgramImportTree
	}
	reference, err := readImportManifest(raw)
	if err != nil {
		return nil, err
	}
	canonical, err := reference.shareManifest()
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, ErrProgramImportTree
	}
	return reference, nil
}
