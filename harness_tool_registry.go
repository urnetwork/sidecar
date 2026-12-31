//go:build !ios_extension && !sidecar_http

// The tools' registration seam (DESIGN-COMPUTE §7.5, D-HARN-2, HARN-M11-03): every area registers its Harness tools
// from an init function in its own file, as registerMcpTools does, so no shared file grows a row per tool: GIT's git,
// SRCH's web_search, FETCH's web_fetch, SKILL's agent_*, MAILCAL's mail and calendar, CONN's connections, ENC's
// enclave_*, SSH's ssh_exec, LSTN's listeners_list, INFER's models_list, BAL's compute_*, and the Harness's own.
//
// A registration names the tool, the profiles it serves (§7.5's local and enclave columns), whether it is built in
// (only a built-in may mark keep: false, §24.9), the system section it comes with, if any, and a constructor taking
// the Harness, which builds the tool once per Harness, or answers ErrHarnessToolOff where its feature is off on that
// host. A second registration of a name panics at start. The local profile is §7.5's local column: no bash, no host
// path and no process (CO-6, IC-7); the enclave profile its enclave column, wired by HARN-M14-05.
//
// HarnessToolRegistry is one Harness's tools, built from the registrations at the registry's first read and never while
// the Harness constructs: a Sidecar's Harness is one compute component, a component reaches another only at use
// (compute_sidecar.go), and the constructors of web_fetch, listeners_list, harness_list and web_search each reach one.
// Built with the Harness, the first three would be missing on every Sidecar. Safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
)

// What a tool's constructor answers where its feature is off on the Harness's host, as the release's support switch
// leaves the support tools out (§28.21): the tool is left out quietly, as a failing constructor is not.
var ErrHarnessToolOff = errors.New("the tool's feature is off on this host")

// A system section a tool comes with (§20.9's list of the area skills, skill_read's): its name and text, which the
// system message of an agent whose tools hold any of its tools lists after the sidecar skill's, once, and which the
// tool budget counts once.
type HarnessToolSkill struct {
	Name string
	Text string
}

// A built tool whose section depends on its Harness, as skill_read's list of the Harness's skill set does: the registry
// takes its section in place of the registration's Skill.
type harnessToolSkillSource interface {
	toolSkill() *HarnessToolSkill
}

// A tool profile (§7.5).
type HarnessProfile string

const (
	// A person's device: the bundled tools and a temp workspace only (R-HARN-4, CO-6).
	HarnessProfileLocal HarnessProfile = "local"
	// An enclave: full Debian tools in the agents' container (R-HARN-5, CO-5).
	HarnessProfileEnclave HarnessProfile = "enclave"
)

// The name the opt-in workspace search is exposed under (harness_tool_rg.go), on every leg that has a Harness, since a
// helper's rules name it where the tool itself does not build.
const HarnessToolRg = "rg"

// One tool's registration.
type HarnessToolSpec struct {
	Name string
	// The profiles it serves, one or both.
	Profiles []HarnessProfile
	// Whether it is built into sidecar, the only kind whose keep: false details are honored (§24.9).
	BuiltIn bool
	// The section it comes with, nil for none; the tools of one section share one. A built tool may name its own
	// (harnessToolSkillSource).
	Skill *HarnessToolSkill
	// Whether only a weak agent declares it (§7.4's tools_load and context_edit): a strong set leaves it out, whether
	// the spec names it or the profile's whole set is taken.
	WeakOnly bool
	// Whether it is a command of ur alone, in a script or by the ur tool. No agent declares it, so none pays for its
	// description in every request.
	CommandOnly bool
	// Whether one agent's own configuration gave it the tool, as its pairing gives mentor_ask: no registry serves it and
	// no ceiling names it, so a load keeps it as that agent holds it.
	OfAgent bool
	// Builds the tool for one Harness. An error leaves the tool out of that Harness, logged.
	New func(harness *Harness) (HarnessTool, error)
	// Sees each answer of the tool with its call, nil outside this package's tests, which hold them to the one form that
	// every tool writes things in (DESIGN-COMPUTE §31.5).
	observe func(call *HarnessCall, args []byte, result *HarnessToolResult)
}

// Every registration, by name, written only during the package's init.
var harnessToolSpecs = map[string]*HarnessToolSpec{}

// Native network-bound search upgrades the default local file tools.
// A replay or caller-provided registry keeps its original schemas.
var harnessNetworkSearchSpecs map[string]*HarnessToolSpec

// Registers a tool from an init function in its area's own file. A name registered twice, an empty name, no profile,
// a profile this build does not know or a nil constructor is a build error, which panics at start.
func RegisterHarnessTool(spec *HarnessToolSpec) {
	if err := harnessToolSpecValid(spec); err != nil {
		panic(err.Error())
	}
	if _, registered := harnessToolSpecs[spec.Name]; registered {
		panic(fmt.Sprintf("harness tool %q registered twice", spec.Name))
	}
	harnessToolSpecs[spec.Name] = spec
}

// Why spec cannot register, or nil.
func harnessToolSpecValid(spec *HarnessToolSpec) error {
	if spec == nil || spec.Name == "" || spec.New == nil || len(spec.Profiles) == 0 {
		return fmt.Errorf("harness tool %v registered without a name, a profile or a constructor", spec)
	}
	for _, profile := range spec.Profiles {
		if profile != HarnessProfileLocal && profile != HarnessProfileEnclave {
			return fmt.Errorf("harness tool %q registered for profile %q", spec.Name, profile)
		}
	}
	return nil
}

// One built tool and its registration.
type harnessRegisteredTool struct {
	spec *HarnessToolSpec
	tool HarnessTool
}

// One Harness's tools.
type HarnessToolRegistry struct {
	// builds nameTools at the first read; nil where a test gave the tools themselves
	build     func() map[string]*harnessRegisteredTool
	buildOnce sync.Once
	// read through tools alone
	nameTools map[string]*harnessRegisteredTool
}

// The registry of specs for harness, its tools built at its first read (the file header).
func newHarnessToolRegistry(harness *Harness, specs map[string]*HarnessToolSpec) *HarnessToolRegistry {
	specs = maps.Clone(specs)
	return &HarnessToolRegistry{build: func() map[string]*harnessRegisteredTool {
		return buildHarnessTools(harness, specs)
	}}
}

// The registry's tools by name, built by the first caller while any other waits.
func (self *HarnessToolRegistry) tools() map[string]*harnessRegisteredTool {
	self.buildOnce.Do(func() {
		if self.build != nil {
			self.nameTools = self.build()
		}
	})
	return self.nameTools
}

// The tools of specs built for harness: each constructed once, one whose constructor fails left out and logged, and one
// whose feature is off left out quietly.
func buildHarnessTools(harness *Harness, specs map[string]*HarnessToolSpec) map[string]*harnessRegisteredTool {
	nameTools := map[string]*harnessRegisteredTool{}
	for name, spec := range specs {
		tool, err := spec.New(harness)
		if errors.Is(err, ErrHarnessToolOff) {
			continue
		}
		if err != nil || tool == nil {
			if harness != nil && harness.log != nil {
				harness.log.Warningf("[harness]tool %s is left out: %v", name, err)
			}
			continue
		}
		if source, ok := tool.(harnessToolSkillSource); ok {
			built := *spec
			built.Skill = source.toolSkill()
			spec = &built
		}
		nameTools[name] = &harnessRegisteredTool{spec: spec, tool: tool}
	}
	return nameTools
}

// The tool named name and its registration, where it serves profile; false otherwise, a tool registered for the other
// profile alone among them.
func (self *HarnessToolRegistry) Tool(name string, profile HarnessProfile) (HarnessTool, *HarnessToolSpec, bool) {
	registered, ok := self.tools()[name]
	if !ok || !slices.Contains(registered.spec.Profiles, profile) {
		return nil, nil, false
	}
	return registered.tool, registered.spec, true
}

// The tool a run is given for name. A run has one front end for its repositories: where the person chose jj (git_front.go)
// it stands in git's place, unless the names the run may use hold git alone.
func (self *HarnessToolRegistry) frontEnd(name string, profile HarnessProfile, ceiling []string) string {
	if name != HarnessToolGit || self == nil || 0 < len(ceiling) && !slices.Contains(ceiling, HarnessToolJj) {
		return name
	}
	if _, _, ok := self.Tool(HarnessToolJj, profile); !ok {
		return name
	}
	return HarnessToolJj
}

// The profile's normal tools, sorted. Explicit-only sends are absent, and so is what is a command of ur alone.
func (self *HarnessToolRegistry) Names(profile HarnessProfile) []string {
	names := []string{}
	for name, registered := range self.tools() {
		if _, explicit := registered.tool.(harnessMailGate); explicit || registered.spec.CommandOnly {
			continue
		}
		if slices.Contains(registered.spec.Profiles, profile) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}
