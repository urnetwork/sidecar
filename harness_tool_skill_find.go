//go:build !ios_extension && !sidecar_http

// skill_find in the Harness (DESIGN-COMPUTE §60.4): an agent finds a skill by what its work needs, and opens one by its
// name. The person's own skills, the release's and, where the run has it on, SkillHub's library on this device are
// searched together. skill_read goes on reading the release's own by name (harness_tool_skill.go).
//
// The library's skills are text by others that passed the release's scanners. By the owner's decision (Q-SKL-7) a run
// that opened one goes on as after one of ours, so they taint nothing. A result says whose a skill is. One of the
// person's own that a tainted run wrote, or another's device, taints the run that opens it (skill_library.go).

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	jsonv2 "encoding/json/v2"
)

const HarnessToolSkillFind = "skill_find"

const harnessSkillFindSchema = `{"type":"object","properties":{` +
	`"needed":{"type":"string","description":"what the work needs, in a few words, to find skills for it"},` +
	`"name":{"type":"string","description":"a skill's name, to open it"},` +
	`"file":{"type":"string","description":"one of the skill's other files, to open that instead"}},` +
	`"additionalProperties":false}`

const harnessSkillFindDescription = "Find a skill: a short guide by people who have done such work before. Give needed to get the three that fit best, " +
	"then name to read one. Worth a look before work with a tool, format or service you don't know well."

// Neither a need nor a name, or both.
var ErrSkillFindArguments = errors.New("skill_find takes needed, or name with an optional file")

// Registers skill_find.
func init() {
	RegisterHarnessTool(HarnessSkillFindSpec())
}

// The skill_find tool, for local and enclave runs; it is off where the network has no skills.
func HarnessSkillFindSpec() *HarnessToolSpec {
	return &HarnessToolSpec{
		Name:     HarnessToolSkillFind,
		Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil {
				return nil, ErrHarnessRunInvalid
			}
			network, ok := harness.network.(harnessSkillsNetwork)
			if !ok {
				return nil, ErrHarnessToolOff
			}
			return &harnessSkillFindTool{network: network}, nil
		},
	}
}

// The network of a Harness that has a person's skills.
type harnessSkillsNetwork interface {
	skills() (*Skills, error)
}

// The network's skills.
func (self *harnessSidecarNetwork) skills() (*Skills, error) { return self.sidecar.Skills() }

// Whether a path is of one of the person's own skills, asked with no context of a call.
func (self *harnessSidecarNetwork) skillsOwnPath(repoId Id, path string) bool {
	return self.sidecar.skillsOwnPath(context.Background(), repoId, path)
}

// The tool that finds skills for what the work needs, and opens one by its name.
type harnessSkillFindTool struct {
	network harnessSkillsNetwork
}

// The name of the tool.
func (*harnessSkillFindTool) Name() string { return HarnessToolSkillFind }

// What the model reads about the tool.
func (*harnessSkillFindTool) Description() string { return harnessSkillFindDescription }

// The arguments the tool takes.
func (*harnessSkillFindTool) Schema() []byte { return []byte(harnessSkillFindSchema) }

// Its calls may run beside others.
func (*harnessSkillFindTool) Mode() string { return HarnessToolParallel }

// The read tier.
func (*harnessSkillFindTool) Tier() string { return HarnessToolTierRead }

var _ HarnessToolAvailable = (*harnessSkillFindTool)(nil)

// Offered where this device can search skills: one that has no host for them would refuse every call.
func (self *harnessSkillFindTool) Available(context.Context) bool {
	skills, err := self.network.skills()
	if err != nil {
		return false
	}
	_, err = skills.Host()
	return !errors.Is(err, ErrSkillsUnavailable)
}

// What skill_find takes, in the Harness and over MCP.
type SkillFindArgs struct {
	Needed string `json:"needed,omitempty" jsonschema:"what the work needs, in a few words, to find skills for it"`
	Name   string `json:"name,omitempty" jsonschema:"a skill's name, to open it"`
	File   string `json:"file,omitempty" jsonschema:"one of the skill's other files, to open that instead"`
}

// Finds or opens for a run, and answers in words for a model. The caller taints the run before it gives an untrusted
// text on, and fences the text.
func (self *Skills) Answer(ctx context.Context, runId Id, args *SkillFindArgs) (text string, untrusted bool, err error) {
	switch {
	case (args.Needed == "") == (args.Name == ""), args.File != "" && args.Name == "":
		return "", false, ErrSkillFindArguments
	case args.Needed != "":
		found, err := self.Find(ctx, runId, args.Needed, self.settings.FindCount)
		if err != nil {
			return "", false, err
		}
		return SkillsFoundText(found), false, nil
	}
	opened, err := self.Open(ctx, runId, args.Name, args.File)
	if err != nil {
		return "", false, err
	}
	return opened.Text(), opened.Untrusted, nil
}

// The skills found, each with whose it is.
func SkillsFoundText(found []*SkillFound) string {
	if len(found) == 0 {
		return "No skill fits. Go on without one."
	}
	lines := []string{}
	for _, skill := range found {
		if skill.Untrusted {
			lines = append(lines, fmt.Sprintf("- %s (%s)", harnessSkillNameText(skill.Name), skill.From()))
			continue
		}
		lines = append(lines, fmt.Sprintf("- %s: %s (%s)", skill.Name, skill.Description, skill.From()))
	}
	return strings.Join(append(lines, `Read one with its name if it fits the work. Leave them if none does.`), "\n")
}

// The name of a skill that nobody vouches for, without what a name has no need of: it is all of it that a search gives.
func harnessSkillNameText(name string) string {
	kept := strings.Map(func(c rune) rune {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.' {
			return c
		}
		return -1
	}, name)
	return kept[:min(len(kept), harnessSkillNameByteCount)]
}

// As long as the longest names of SkillHub's.
const harnessSkillNameByteCount = 64

// Whose a skill is, in words.
func (self *SkillFound) From() string {
	switch {
	case self.Untrusted:
		return "your person's own, written by a session that had read text from outside, so opening it marks this one too"
	case self.Origin == SkillOriginRelease:
		return "ours"
	case self.Origin == SkillOriginOwn:
		return "your person's own"
	}
	return fmt.Sprintf("SkillHub, by %s, %s, not read by URnetwork", strings.TrimPrefix(strings.TrimPrefix(self.Repository, "https://"), "github.com/"), self.License)
}

// The file as a model reads it, with the names of the skill's others.
func (self *SkillContent) Text() string {
	if !utf8.Valid(self.Content) {
		return fmt.Sprintf("%s of %s is no text (%d bytes).", self.File, self.Name, len(self.Content))
	}
	text := string(self.Content)
	if self.File != skillFileName || len(self.Files) == 0 {
		return text
	}
	return fmt.Sprintf("%s\n\nThe skill's other files, which open with name and file: %s", strings.TrimRight(text, "\n"), strings.Join(self.Files, ", "))
}

// Answers from the network's skills for the call's run; what isn't trusted comes back fenced, and the call taints the
// run.
func (self *harnessSkillFindTool) Execute(ctx context.Context, _ string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, ErrHarnessRunInvalid
	}
	in := &SkillFindArgs{}
	if err := jsonv2.Unmarshal(args, in, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, ErrSkillFindArguments
	}
	skills, err := self.network.skills()
	if err != nil {
		return nil, err
	}
	text, untrusted, err := skills.Answer(ctx, call.Run().Id(), in)
	if err != nil {
		return nil, err
	}
	if untrusted {
		// the call taints the run before this returns (harness_tool.go)
		return &HarnessToolResult{Text: HarnessUntrustedBegin + "\n" + harnessUntrustedBreakMarkers(text) + "\n" + HarnessUntrustedEnd, Trust: HarnessToolUntrusted}, nil
	}
	return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}, nil
}
