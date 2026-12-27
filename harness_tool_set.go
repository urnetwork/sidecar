//go:build !ios_extension && !sidecar_http

// The tool budget (DESIGN-COMPUTE §7.4, §6.3, R-CCTX-6): a request's tool schemas and the skill take at most a share
// of the model's window, the catalog's ToolBudget for the model, or HarnessSettings.ToolBudgetFraction of its window
// where the catalog gives none. An agent whose spec names no tools gets its profile's whole set where it fits, else
// the small set (HarnessSettings.SmallToolNames), each where a tool of the name serves the profile; a spec or an
// agent_launch that names more than the budget holds, or a tool its profile does not serve (bash in local among them),
// is refused before the agent starts.
//
// Tokens are estimated as Pi does, bytes over HarnessSettings.TokenEstimateByteCount, over each tool's name,
// description and schema, the sidecar skill's text, and once each, the text of a skill the tools come with (§28.4).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"
)

var (
	// The named tools and the skill take more of the model's window than the tool budget holds.
	ErrHarnessToolBudget         = errors.New("the tools and the skill pass the model's tool budget")
	errHarnessToolOutsideCeiling = errors.New("the tool is outside this agent's tool list")
	errHarnessToolUnavailable    = errors.New("the tool is currently unavailable")
	errHarnessToolNameMismatch   = errors.New("the tool declaration does not match its registration name")
	errHarnessToolTextInvalid    = errors.New("the tool catalog contains invalid UTF-8")
	errHarnessToolSkillReserved  = errors.New("the tool skill uses a reserved system section")
	errHarnessToolSkillConflict  = errors.New("the tool skills have different text for the same system section")
	errHarnessToolLoadMode       = errors.New("tool loading requires a weak selection with tool support")
	errHarnessToolLoadSnapshot   = errors.New("tool loading requires the preceding declaration snapshot")
)

// The tokens text takes, estimated as Pi does: its bytes over settings' TokenEstimateByteCount, rounded up.
func harnessEstimateTokens(settings *HarnessSettings, byteCount int) int64 {
	perToken := settings.TokenEstimateByteCount
	if perToken < 1 {
		perToken = 1
	}
	return int64((byteCount + perToken - 1) / perToken)
}

// The tokens one tool's declaration takes in a request: its name, description and schema.
func harnessToolTokens(settings *HarnessSettings, tool HarnessTool) int64 {
	set := harnessToolSet{noJobs: !settings.jobsEnabled()}
	return harnessEstimateTokens(settings, len(tool.Name())+len(tool.Description())+len(set.schema(tool)))
}

// The tool budget of a model: the catalog's where it gives one, else ToolBudgetFraction of its window; 0 where there
// is no window to take it from.
func harnessToolBudget(settings *HarnessSettings, entry *InferCatalogEntry) int64 {
	if entry == nil {
		return 0
	}
	if 0 < entry.ToolBudget {
		return entry.ToolBudget
	}
	if settings.ToolBudgetFraction <= 0 || entry.ContextWindow <= 0 {
		return 0
	}
	return int64(float64(entry.ContextWindow) * settings.ToolBudgetFraction)
}

// One agent's tools, in the order a request declares them.
type harnessToolSet struct {
	// The admitted model or host disabled jobs, including the background parameter.
	noJobs bool
	names  []string
	tools  []HarnessTool
	specs  []*HarnessToolSpec
	// the skills the tools come with, each once, in the order their first tool is declared
	skills []*HarnessToolSkill
	// Declarations captured by a strict proposal. A strong set keeps live tool references.
	declarations []HarnessPiTool
	coreSkill    string
	// whether the profile's whole set did not fit and the small set was taken
	small bool
}

// Which tools a selection requires. An empty ceiling allows all tools in the profile. A selection that is not weak
// leaves out the tools only a weak agent declares.
type harnessToolSelection struct {
	ceiling           []string
	requireRegistered bool
	requireAvailable  bool
	deferDeclarations bool
	weak              bool
	// The set a load adds to, whose tools of the agent's own (HarnessToolSpec.OfAgent) the registry does not have. Nil
	// for a first selection.
	held *harnessToolSet
}

// Builds a fresh ordered set from the current registry, with the live cost for strong selection.
func selectHarnessTools(ctx context.Context, settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile,
	names []string, skillText string, selection harnessToolSelection) (*harnessToolSet, int64, error) {
	set := &harnessToolSet{noJobs: !settings.jobsEnabled()}
	tokens := harnessEstimateTokens(settings, len(skillText))
	seen := map[string]bool{}
	skills := map[string]bool{}
	for _, name := range names {
		name = registry.frontEnd(name, profile, selection.ceiling)
		if seen[name] {
			continue
		}
		seen[name] = true
		if set.noJobs && harnessJobControl(name) {
			if selection.requireAvailable {
				return nil, 0, fmt.Errorf("%w: %s", ErrHarnessToolOff, name)
			}
			continue
		}
		if selection.held != nil {
			if tool, spec, ok := selection.held.tool(name); ok && spec != nil && spec.OfAgent {
				set.add(name, tool, spec)
				if !selection.deferDeclarations {
					tokens += harnessToolTokens(settings, tool)
				}
				continue
			}
		}
		if len(selection.ceiling) > 0 && !slices.Contains(selection.ceiling, name) {
			return nil, 0, fmt.Errorf("%w: %q", errHarnessToolOutsideCeiling, name)
		}
		tool, spec, ok := registry.Tool(name, profile)
		if !ok {
			if selection.requireRegistered {
				return nil, 0, fmt.Errorf("%w: %s is not served in %s", ErrHarnessToolOutsideProfile, name, profile)
			}
			continue
		}
		if _, explicit := tool.(harnessMailGate); explicit && !slices.Contains(selection.ceiling, name) {
			if selection.requireRegistered {
				return nil, 0, errHarnessToolOutsideCeiling
			}
			continue
		}
		if spec.WeakOnly && !selection.weak {
			// strong never declares a weak-only tool, even one its ceiling names: the ceiling serves both strengths
			continue
		}
		if available, conditional := tool.(HarnessToolAvailable); conditional && !available.Available(ctx) {
			if selection.requireAvailable {
				return nil, 0, fmt.Errorf("%w: %q", errHarnessToolUnavailable, name)
			}
			// Strong selection leaves tools out while their feature is unavailable.
			continue
		}
		set.names = append(set.names, name)
		set.tools = append(set.tools, tool)
		set.specs = append(set.specs, spec)
		if selection.deferDeclarations {
			continue
		}
		tokens += harnessToolTokens(settings, tool)
		if spec.Skill != nil && !skills[spec.Skill.Name] {
			skills[spec.Skill.Name] = true
			set.skills = append(set.skills, spec.Skill)
			tokens += harnessEstimateTokens(settings, len(spec.Skill.Text))
		}
	}
	return set, tokens, nil
}

// Requires the full tool set and its skills to fit the model's tool budget.
func harnessToolSetWithinBudget(set *harnessToolSet, tokens, budget int64) (*harnessToolSet, error) {
	if budget < tokens {
		return nil, fmt.Errorf("%w: %d tokens for a budget of %d", ErrHarnessToolBudget, tokens, budget)
	}
	return set, nil
}

// The tools an agent in profile gets (§7.4): named, each served by profile and together with the skill within
// budget, else refused; or, naming none, the profile's whole set where it fits, else the small set.
func newHarnessToolSet(settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile, named []string, skillText string, budget int64) (*harnessToolSet, error) {
	ctx := context.Background()
	if 0 < len(named) {
		set, tokens, err := selectHarnessTools(ctx, settings, registry, profile, named, skillText, harnessToolSelection{ceiling: named, requireRegistered: true})
		if err != nil {
			return nil, err
		}
		return harnessToolSetWithinBudget(set, tokens, budget)
	}
	whole, tokens, _ := selectHarnessTools(ctx, settings, registry, profile, registry.Names(profile), skillText, harnessToolSelection{})
	if tokens <= budget {
		return whole, nil
	}
	small, _, _ := selectHarnessTools(ctx, settings, registry, profile, settings.SmallToolNames, skillText, harnessToolSelection{})
	small.small = true
	return small, nil
}

// Adds a tool and the skill it comes with, each once.
func (self *harnessToolSet) add(name string, tool HarnessTool, spec *HarnessToolSpec) {
	if slices.Contains(self.names, name) {
		return
	}
	self.names = append(self.names, name)
	self.tools = append(self.tools, tool)
	self.specs = append(self.specs, spec)
	if spec != nil && spec.Skill != nil && !slices.ContainsFunc(self.skills, func(skill *HarnessToolSkill) bool {
		return skill.Name == spec.Skill.Name
	}) {
		self.skills = append(self.skills, spec.Skill)
	}
}

// The tokens the set's declarations, the skills they come with and skillText take, as newHarnessToolSet counts them.
func (self *harnessToolSet) tokens(settings *HarnessSettings, skillText string) int64 {
	tokens := harnessEstimateTokens(settings, len(skillText))
	for _, tool := range self.tools {
		tokens += harnessToolTokens(settings, tool)
	}
	for _, skill := range self.skills {
		tokens += harnessEstimateTokens(settings, len(skill.Text))
	}
	return tokens
}

// The set's tools, then other's not among them, in order: a later system message can add a tool but never takes one
// back, so a change in strength declares both. Small only where both are.
func (self *harnessToolSet) union(other *harnessToolSet) *harnessToolSet {
	set := &harnessToolSet{noJobs: self.noJobs, small: self.small && other.small}
	for _, from := range []*harnessToolSet{self, other} {
		for i, name := range from.names {
			set.add(name, from.tools[i], from.specs[i])
		}
	}
	return set
}

// The set's tools that ceiling names, in the set's order, with the skills they come with: what a run whose head lists
// more, a launched child's (harness_cache_affinity.go), may call.
func (self *harnessToolSet) within(ceiling []string) *harnessToolSet {
	set := &harnessToolSet{noJobs: self.noJobs, small: self.small}
	for i, name := range self.names {
		if slices.Contains(ceiling, name) {
			set.add(name, self.tools[i], self.specs[i])
		}
	}
	return set
}

// Captures and counts owned declarations on a freshly selected proposal. Already captured declarations and skills
// stay fixed, while the executable tools and specs come from the current selection.
func (self *harnessToolSet) captureDeclarations(settings *HarnessSettings, previous *harnessToolSet, coreSkill string) (int64, error) {
	self.declarations = make([]HarnessPiTool, 0, len(self.names))
	var tokens int64
	skills := map[string]string{}
	addSkill := func(skill *HarnessToolSkill) error {
		if skill == nil {
			return nil
		}
		captured := *skill
		if !utf8.ValidString(captured.Name) || !utf8.ValidString(captured.Text) {
			return fmt.Errorf("%w: tool skill %q", errHarnessToolTextInvalid, captured.Name)
		}
		if captured.Name == sessionHarnessSectionFirst || captured.Name == sessionHarnessSectionLast ||
			captured.Name == harnessPersonInstructionsSection {
			return fmt.Errorf("%w: %q", errHarnessToolSkillReserved, captured.Name)
		}
		if text, seen := skills[captured.Name]; seen {
			if text != captured.Text {
				return fmt.Errorf("%w: %q", errHarnessToolSkillConflict, captured.Name)
			}
			return nil
		}
		skills[captured.Name] = captured.Text
		self.skills = append(self.skills, &captured)
		tokens += harnessEstimateTokens(settings, len(captured.Text))
		return nil
	}
	if previous.declarations != nil {
		coreSkill = previous.coreSkill
		for _, skill := range previous.skills {
			if err := addSkill(skill); err != nil {
				return 0, err
			}
		}
	}
	if !utf8.ValidString(coreSkill) {
		return 0, fmt.Errorf("%w: core skill", errHarnessToolTextInvalid)
	}
	self.coreSkill = coreSkill
	tokens += harnessEstimateTokens(settings, len(coreSkill))
	for index, name := range self.names {
		tool, spec := self.tools[index], self.specs[index]
		if spec.Name != name || tool.Name() != name {
			return 0, fmt.Errorf("%w: %q", errHarnessToolNameMismatch, name)
		}
		if !utf8.ValidString(name) {
			return 0, fmt.Errorf("%w: tool name %q", errHarnessToolTextInvalid, name)
		}
		var declaration HarnessPiTool
		// An additive load keeps the prior names as an ordered prefix.
		if index < len(previous.declarations) {
			declaration = previous.declarations[index]
			if declaration.Name != name {
				return 0, fmt.Errorf("%w: %q", errHarnessToolNameMismatch, name)
			}
			declaration.Parameters = bytes.Clone(declaration.Parameters)
		} else {
			schema := self.schema(tool)
			if schema == nil {
				// A nil RawMessage in a Pi declaration is recorded as JSON null.
				schema = []byte("null")
			}
			canonical, err := CanonicalJson(schema)
			if err != nil {
				return 0, fmt.Errorf("the tool %q has an invalid schema: %w", name, err)
			}
			declaration = HarnessPiTool{Name: name, Description: tool.Description(), Parameters: canonical}
			if err := addSkill(spec.Skill); err != nil {
				return 0, err
			}
		}
		if !utf8.ValidString(declaration.Description) {
			return 0, fmt.Errorf("%w: description of %q", errHarnessToolTextInvalid, name)
		}
		self.declarations = append(self.declarations, declaration)
		tokens += harnessEstimateTokens(settings, len(declaration.Name)+len(declaration.Description)+len(declaration.Parameters))
	}
	return tokens, nil
}

// Prepares an additive catalog using the original spec's tool ceiling and the current profile, registry and budget.
// The first capture from live tools is provisional. The turn loop owns proving, journaling and activating it.
func (self *harnessToolSet) prepareLoad(ctx context.Context, settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile,
	ceiling, requested []string, skillText string, budget int64) (*harnessToolSet, error) {
	selection := harnessToolSelection{ceiling: ceiling, requireRegistered: true, requireAvailable: true, deferDeclarations: true, weak: true, held: self}
	names := slices.Concat(self.names, requested)
	set, _, err := selectHarnessTools(ctx, settings, registry, profile, names, skillText, selection)
	if err != nil {
		return nil, err
	}
	tokens, err := set.captureDeclarations(settings, self, skillText)
	if err != nil {
		return nil, err
	}
	return harnessToolSetWithinBudget(set, tokens, budget)
}

// A proposed additive change. An empty tools list means there is no system patch to journal.
type harnessToolLoadPatch struct {
	profile   HarnessProfile
	ceiling   []string
	selection InferCatalogResolution
	roles     []harnessLoadRole
	next      *harnessToolSet
	sections  []*HarnessPiSection
	tools     []*HarnessPiTool
}

// Prepares one request against the last accepted proposal. The caller owns the verified selection, the original
// ceiling and the binding of the preceding snapshot to the active system entries. No dispatch or journal changes here.
func (self *harnessToolSet) prepareLoadPatch(ctx context.Context, settings *HarnessSettings, registry *HarnessToolRegistry, profile HarnessProfile,
	ceiling, requested []string, selection *InferCatalogResolution, strength HarnessStrength) (*harnessToolLoadPatch, error) {
	if selection == nil || selection.Entry == nil || strength != HarnessStrengthWeak || !selection.Entry.Tools {
		return nil, errHarnessToolLoadMode
	}
	if self == nil || self.declarations == nil || len(self.names) != len(self.declarations) {
		return nil, errHarnessToolLoadSnapshot
	}
	patch := &harnessToolLoadPatch{profile: profile, ceiling: slices.Clone(ceiling), selection: *selection}
	patch.selection.Entry = selection.Entry.clone()
	next, err := self.prepareLoad(ctx, settings, registry, profile, patch.ceiling, requested, self.coreSkill, harnessToolBudget(settings, patch.selection.Entry))
	if err != nil {
		return nil, err
	}
	if len(next.declarations) < len(self.declarations) || len(next.skills) < len(self.skills) {
		return nil, errHarnessToolLoadSnapshot
	}
	patch.next = next
	for i, tool := range next.tools {
		patch.roles = append(patch.roles, harnessLoadRoleOf(tool, next.specs[i]))
	}
	// The strict proposal retains the old declarations and unique skill sections as ordered prefixes.
	for _, skill := range next.skills[len(self.skills):] {
		patch.sections = append(patch.sections, &HarnessPiSection{Name: skill.Name, Text: skill.Text})
	}
	for _, declaration := range next.declarations[len(self.declarations):] {
		declaration.Parameters = bytes.Clone(declaration.Parameters)
		patch.tools = append(patch.tools, &declaration)
	}
	return patch, nil
}

// The tool named name in the set, and its registration.
func (self *harnessToolSet) tool(name string) (HarnessTool, *HarnessToolSpec, bool) {
	for i, setName := range self.names {
		if setName == name {
			return self.tools[i], self.specs[i], true
		}
	}
	return nil, nil, false
}
