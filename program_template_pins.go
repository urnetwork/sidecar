//go:build !ios_extension && !sidecar_http

// The artifacts a release pins for its templates' checks (§41.21). A version's cut
// records each one in its archive's install/manifest.json, so the release's own
// signature covers it. A repository or an imported program can never add a pin, and a
// tool with none is named to the person and never run.
package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// Where an archive carries its pins, beside the files it installs.
const templateToolManifest = "manifest.json"

// What a pinned artifact is: one executable, or an archive that holds the commands.
const (
	ProgramTemplateToolFile  = "file"
	ProgramTemplateToolTarGz = "tar.gz"
	ProgramTemplateToolZip   = "zip"
)

// One artifact of one check's tool, for one platform. Sha256 covers every byte the
// address answers, before anything reads or unpacks them.
type ProgramTemplateTool struct {
	Tool     string `json:"tool"`
	Version  string `json:"version"`
	Platform string `json:"platform"`
	Url      string `json:"url"`
	Sha256   string `json:"sha256"`
	Format   string `json:"format"`
	// Each command by name, with its path in the archive. A single executable has one
	// command and no path.
	Commands map[string]string `json:"commands"`

	// The enclave's own tool, with what it needs, in place of an address (program_template_native_image.go). No archive
	// can say so: these cross no encoding.
	image *templateTool
	needs []*ProgramTemplateTool
}

// A tool and its version as a check, a preview and the pins name it.
func templateToolKey(tool, version string) string {
	return tool + "@" + version
}

// The pinned digest, false for one that is no lowercase SHA-256 or is all zeros.
func (self *ProgramTemplateTool) digest() (ProgramSha256, bool) {
	digest, ok := agentxSha256(self.Sha256)
	return digest, ok && hex.EncodeToString(digest[:]) == self.Sha256 && digest != ProgramSha256{}
}

// An artifact names a public https address, its platform and the commands it brings.
func (self *ProgramTemplateTool) valid() bool {
	if _, ok := self.digest(); !ok || !programPlainText(self.Tool, false) || !programPlainText(self.Version, false) || self.Tool == "" || self.Version == "" {
		return false
	}
	system, machine, ok := strings.Cut(self.Platform, "/")
	if !ok || system == "" || !templatePath(system) || !templatePath(machine) || strings.Contains(machine, "/") {
		return false
	}
	address, err := url.Parse(self.Url)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil || address.Fragment != "" || address.String() != self.Url {
		return false
	}
	if len(self.Commands) == 0 || self.Format == ProgramTemplateToolFile && len(self.Commands) != 1 {
		return false
	}
	for name, file := range self.Commands {
		if !templatePath(name) || strings.ContainsAny(name, "/ ") {
			return false
		}
		switch self.Format {
		case ProgramTemplateToolFile:
			if file != "" {
				return false
			}
		case ProgramTemplateToolTarGz, ProgramTemplateToolZip:
			if !templatePath(file) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Each pin belongs to one of this version's own checks, once for a platform.
func (self *ProgramTemplate) toolsValid() bool {
	seen := map[string]bool{}
	for _, tool := range self.Tools {
		key := templateToolKey(tool.Tool, tool.Version) + " " + tool.Platform
		if !tool.valid() || seen[key] || !slices.ContainsFunc(self.Checks, func(check ProgramTemplateCheck) bool {
			return check.Tool == tool.Tool && check.Version == tool.Version
		}) {
			return false
		}
		seen[key] = true
	}
	return true
}

// Own the commands of each copied pin.
func cloneTemplateTools(tools []ProgramTemplateTool) []ProgramTemplateTool {
	copied := slices.Clone(tools)
	for i, tool := range tools {
		copied[i].Commands = maps.Clone(tool.Commands)
	}
	return copied
}

// The artifacts for one platform, by tool and version, from every template given. Two
// that name one tool and version with different bytes prove neither, so both go.
func templateTools(platform string, templates ...*ProgramTemplate) map[string]*ProgramTemplateTool {
	tools := map[string]*ProgramTemplateTool{}
	refused := map[string]bool{}
	for _, template := range templates {
		if template == nil || !template.toolsValid() {
			continue
		}
		for i := range template.Tools {
			tool := &template.Tools[i]
			key := templateToolKey(tool.Tool, tool.Version)
			if tool.Platform != platform {
				continue
			}
			if old := tools[key]; old != nil && old.Sha256 != tool.Sha256 {
				refused[key] = true
			}
			tools[key] = tool
		}
	}
	for key := range refused {
		delete(tools, key)
	}
	return tools
}

// The pins this build's release carries for one platform: what its enclaves hold, and
// before that what an archive pins itself. A template's run also takes the CI gate's
// suite, so the pins of every template in the release count.
func releaseTemplateTools(platform string) map[string]*ProgramTemplateTool {
	templates := []*ProgramTemplate{}
	for _, program := range readTemplateRelease(templateReleaseFiles()) {
		templates = append(templates, program.Template)
	}
	tools := imageTemplateTools(platform)
	maps.Copy(tools, templateTools(platform, templates...))
	return tools
}

// The digests a check's preview and its runner compare.
func templateToolPins(tools map[string]*ProgramTemplateTool) map[string]ProgramSha256 {
	pins := map[string]ProgramSha256{}
	for key, tool := range tools {
		if digest, ok := tool.digest(); ok {
			pins[key] = digest
		}
	}
	return pins
}

// An installed version keeps the pins its person approved, also after a later release
// moves or drops them (§41.22). Its own checks take those before this release's.
func (self *ProgramTemplateRepository) withInstalledPins(installed *ProgramTemplate, platform string) *ProgramTemplateRepository {
	pins := templateToolPins(templateTools(platform, installed))
	if len(pins) == 0 {
		return self
	}
	copied := *self
	release := self.ReleaseTool
	copied.ReleaseTool = func(tool, version string) (ProgramSha256, bool) {
		if digest, ok := pins[templateToolKey(tool, version)]; ok {
			return digest, true
		}
		if release == nil {
			return ProgramSha256{}, false
		}
		return release(tool, version)
	}
	return &copied
}

// The pins as an archive carries them, nil for a version whose cut recorded none.
func (self *ProgramTemplate) toolManifest() ([]byte, error) {
	if len(self.Tools) == 0 {
		return nil, nil
	}
	return programCanonicalJson(self.Tools)
}

// Reads the pins an archive carries. Only the exact bytes a cut writes are taken.
func readTemplateToolManifest(data []byte) ([]ProgramTemplateTool, error) {
	var tools []ProgramTemplateTool
	if json.Unmarshal(data, &tools) != nil || len(tools) == 0 {
		return nil, agentxRefusal("archive tool manifest")
	}
	encoded, err := programCanonicalJson(tools)
	if err != nil || string(encoded) != string(data) {
		return nil, agentxRefusal("archive tool manifest")
	}
	return tools, nil
}
