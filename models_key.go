//go:build !ios_extension && !sidecar_http

// The person's `models` key (DESIGN-COMPUTE §16.4; D-CACL-3, D-CACL-4; CACL-M11-01), in the member's harness config
// (MemberHarnessConfig), which acts from M11 and only narrows what the network grants:
//
//	default       a canonical name (§6.3, INFER's parser), the model a run takes where it names none
//	allow         globs within canonical names, `*` matching any run inside a name and never read as a label; absent
//	              is every model (Q-CACL-3's (a)), [] is none
//	tiers         the privacy tiers that may be used, of enterprise, light and not_private; absent is every one (§59.5)
//	tee_only      what tiers replaced, read as Not private off; nothing writes it on any more
//	sign_in_mail  withhold, the default, or allow (§23.4)
//	mcp_mail      true, the default, or false: whether MCP sessions read mail and calendars, which the daemon refuses
//	              every MCP session's mail_list, mail_read, calendar_list and ur://mail while it is false (QD-1658,
//	              S-REACH-4; mcp/tools_mail_switch.go)
//	search_engine the one engine the person's web searches may ask, brave or parallel; absent, or auto, is the signed
//	              list's order (decision 1498). An engine this build doesn't know reads, and no search asks another
//	harness       codex's tier model; claude's tiers opus, sonnet and haiku: each a canonical name (§8.8)
//	egress        default and per-provider choices for remote calls (§30.8)
//	agents        <label>.default: an agent's default model, its label an agent label (SidecarAgentLabelSettings)
//
// Only the person writes it, by their own act (`ur models set` on /dev/tty, `Models().SetSettings` in an app's UI;
// Q-CACL-3), through MemberHarnessConfig.Update, and no tool or MCP call does (DESIGN §16.6). A write changes only the
// fields that changed, each spliced where it stands, so the rest of the key and the file keep their bytes.
//
// A read is lenient where a later release may write more: a field, harness or tier this build does not know is passed
// over and named in the read's warnings, as unknown keys are (DESIGN §16.7). A field this build knows holding a value
// it refuses makes the key unreadable: a config_unreadable gap, and the gate refuses every model under rule allow, the
// closed reading, since the defaults would widen what the person set. A write is strict: it takes nothing this build
// does not know.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/connect"
)

// The key's name in the harness config's object.
const harnessModelsKeyName = "models"

// The models key's fields (§16.4).
const (
	harnessModelsFieldDefault    = "default"
	harnessModelsFieldPicks      = "picks"
	harnessModelsFieldAlternates = "alternates"
	harnessModelsFieldAllow      = "allow"
	harnessModelsFieldTiers      = "tiers"
	harnessModelsFieldTeeOnly    = "tee_only"
	harnessModelsFieldResidency  = "residency"
	harnessModelsFieldAnySeller  = "any_seller"
	harnessModelsFieldSignInMail = "sign_in_mail"
	harnessModelsFieldMcpMail    = "mcp_mail"
	harnessModelsFieldSearch     = "search_engine"
	harnessModelsFieldHarness    = "harness"
	harnessModelsFieldAgents     = "agents"
	harnessModelsFieldEgress     = "egress"
)

// The harnesses and their tiers, as §16.4 and §8.8 name them.
const (
	HarnessModelsCodex      = "codex"
	HarnessModelsClaudeCode = "claude"

	HarnessModelsTierModel  = "model"
	HarnessModelsTierOpus   = "opus"
	HarnessModelsTierSonnet = "sonnet"
	HarnessModelsTierHaiku  = "haiku"
)

// Each harness's tiers.
var harnessModelsTiers = map[string][]string{
	HarnessModelsCodex:      {HarnessModelsTierModel},
	HarnessModelsClaudeCode: {HarnessModelsTierOpus, HarnessModelsTierSonnet, HarnessModelsTierHaiku},
}

// What sign_in_mail may say (§23.4).
type HarnessSignInMail string

const (
	// The default: sign-in mail's codes and links go to no model, on the device or off it (QD-1630).
	HarnessSignInMailWithhold HarnessSignInMail = "withhold"
	// They go to every model.
	HarnessSignInMailAllow HarnessSignInMail = "allow"
)

// A models key with a value this build refuses: a name outside §6.3's grammar, a glob past its bounds, an unknown
// sign_in_mail, tier or field where the key must be exact, or one of the wrong JSON type.
var ErrModelsKeyInvalid = errors.New("models key invalid")

// One agent's entry under agents.
type HarnessModelsAgent struct {
	// The agent's default model, a canonical name; empty for none.
	Default string
}

// The person's models key (§16.4). The zero value is the defaults: every model and tier, sign_in_mail withhold,
// mcp_mail on.
type HarnessModelsKey struct {
	// Canonical worker or paired ids selected explicitly, by task type.
	Picks map[string]string
	// The default model, a canonical name; empty for none.
	Default string
	// Other providers the person chose, in order, by canonical model name (§34.9).
	Alternates map[string][]string
	// The globs every model a call runs must match one of; nil is every model, empty is none.
	Allow []string
	// The privacy tiers that are on; nil is every one. Read through TiersOn, which holds TeeOnly too.
	Tiers []ModelTier
	// The setting Tiers replaced: Not private is off.
	TeeOnly bool
	// This member's additional restriction on where work may run.
	Residency ComputeResidency
	// Exact names of the TEE models open to another equivalent seller.
	AnySeller []string
	// withhold or allow; empty reads as withhold.
	SignInMail HarnessSignInMail
	// Whether MCP sessions may read mail and calendars (QD-1658); nil reads as true, the default.
	McpMail *bool
	// The one engine web searches may ask, one of WebSearchEngines; empty for the signed list's order.
	SearchEngine string
	// Each harness's tiers, harness to tier to canonical name; nil for none.
	Harness map[string]map[string]string
	// Each agent's entry, by its label; nil for none.
	Agents map[string]*HarnessModelsAgent
	// Default and per-provider remote model egress choices. Nil leaves each path's default.
	Egress map[string]ModelEgress
}

// sign_in_mail as it acts: withhold unless allow.
func (self *HarnessModelsKey) SignInMailMode() HarnessSignInMail {
	if self.SignInMail == HarnessSignInMailAllow {
		return HarnessSignInMailAllow
	}
	return HarnessSignInMailWithhold
}

// mcp_mail as it acts: on unless the person turned it off.
func (self *HarnessModelsKey) McpMailOn() bool {
	return self.McpMail == nil || *self.McpMail
}

// The tiers that are on, in the pills' order. Not private is on only where both settings say so.
func (self *HarnessModelsKey) TiersOn() []ModelTier {
	if self == nil {
		return ModelTiersAll()
	}
	var older []ModelTier
	if self.TeeOnly {
		older = []ModelTier{ModelTierEnterprise, ModelTierLight}
	}
	return modelTiersOnOf(self.Tiers, older)
}

// A copy sharing nothing.
func (self *HarnessModelsKey) Clone() *HarnessModelsKey {
	clone := *self
	clone.Tiers = slices.Clone(self.Tiers)
	clone.Picks = maps.Clone(self.Picks)
	clone.AnySeller = slices.Clone(self.AnySeller)
	clone.Egress = maps.Clone(self.Egress)
	clone.Alternates = maps.Clone(self.Alternates)
	for model, names := range self.Alternates {
		clone.Alternates[model] = slices.Clone(names)
	}
	if self.McpMail != nil {
		on := *self.McpMail
		clone.McpMail = &on
	}
	if self.Allow != nil {
		clone.Allow = slices.Clone(self.Allow)
	}
	if self.Harness != nil {
		clone.Harness = map[string]map[string]string{}
		for harness, tiers := range self.Harness {
			clone.Harness[harness] = maps.Clone(tiers)
		}
	}
	if self.Agents != nil {
		clone.Agents = map[string]*HarnessModelsAgent{}
		for label, agent := range self.Agents {
			agentClone := *agent
			clone.Agents[label] = &agentClone
		}
	}
	return &clone
}

// The key as this device read it.
type HarnessModelsKeyRead struct {
	// The key: the defaults where the file or the key is absent, and where the key does not read.
	Key *HarnessModelsKey
	// The key does not read: the gate refuses every model, the closed reading, and Gap is config_unreadable.
	Unreadable bool
	// The key is Unreadable only until the person confirms it: Key holds the strictest of what was read, for them to
	// change or keep, and an older version nobody read may allow less.
	ToConfirm bool
	// Only how calls leave this device waits for the answer, so a model on it runs.
	LocalRuns bool
	// config_unreadable where the file or the key does not read.
	Gap string
	// Why it does not read, naming no value of it.
	Reason string
	// The fields, harnesses and tiers this build does not know, passed over (DESIGN §16.7's ignored with a warning).
	Warnings []string
	// The file's read.
	Config *MemberHarnessConfigRead
}

// What a models key's values are checked against.
type harnessModelsLimits struct {
	settings *ModelsKeySettings
	infer    *InferSettings
	// refuse what this build does not know, rather than pass it over with a warning
	strict bool
}

// The key value raw holds, checked: strict refuses a field, harness or tier this build does not know, which a lenient
// read passes over and names in its warnings. ErrModelsKeyInvalid, wrapped, names what failed and never a value.
func ParseHarnessModelsKey(raw json.RawMessage, strict bool, settings *ModelsKeySettings, infer *InferSettings) (*HarnessModelsKey, []string, error) {
	limits := &harnessModelsLimits{settings: settings, infer: infer, strict: strict}
	object, err := parseHarnessJsonObject(raw, 0, len(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrModelsKeyInvalid, err)
	}
	key := &HarnessModelsKey{}
	warnings := []string{}
	value := func(member harnessJsonMember) []byte {
		return raw[member.valueStart:member.valueEnd]
	}
	for _, member := range object.members {
		switch member.key {
		case harnessModelsFieldPicks:
			if err := harnessModelsDecode(value(member), &key.Picks, "picks"); err != nil {
				return nil, nil, err
			}
			if err := limits.checkPicks(key.Picks); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldDefault:
			if key.Default, err = limits.name(value(member), "default"); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldAlternates:
			if key.Alternates, err = limits.alternates(value(member)); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldAllow:
			if key.Allow, err = limits.allow(value(member)); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldAnySeller:
			if err := harnessModelsDecode(value(member), &key.AnySeller, "any_seller"); err != nil || key.AnySeller == nil || limits.checkAnySeller(key.AnySeller) != nil {
				return nil, nil, fmt.Errorf("%w: invalid any_seller", ErrModelsKeyInvalid)
			}
		case harnessModelsFieldResidency:
			if key.Residency, err = readComputeResidency(value(member)); err != nil {
				return nil, nil, fmt.Errorf("%w: invalid residency", ErrModelsKeyInvalid)
			}
		case harnessModelsFieldTiers:
			if key.Tiers, err = limits.tiers(value(member), &warnings); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldTeeOnly:
			if err := harnessModelsDecode(value(member), &key.TeeOnly, "tee_only"); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldSignInMail:
			var mode string
			if err := harnessModelsDecode(value(member), &mode, "sign_in_mail"); err != nil {
				return nil, nil, err
			}
			key.SignInMail = HarnessSignInMail(mode)
			if key.SignInMail != HarnessSignInMailWithhold && key.SignInMail != HarnessSignInMailAllow {
				return nil, nil, fmt.Errorf("%w: sign_in_mail is withhold or allow", ErrModelsKeyInvalid)
			}
		case harnessModelsFieldMcpMail:
			on := false
			if err := harnessModelsDecode(value(member), &on, "mcp_mail"); err != nil {
				return nil, nil, err
			}
			key.McpMail = &on
		case harnessModelsFieldSearch:
			if err := harnessModelsDecode(value(member), &key.SearchEngine, "search_engine"); err != nil {
				return nil, nil, err
			}
			if key.SearchEngine == WebSearchEngineAuto {
				key.SearchEngine = ""
			} else if !inferValidProvider(key.SearchEngine) || strict && !slices.Contains(WebSearchEngines, key.SearchEngine) {
				return nil, nil, fmt.Errorf("%w: search_engine is auto, %s", ErrModelsKeyInvalid, strings.Join(WebSearchEngines, " or "))
			}
		case harnessModelsFieldHarness:
			if key.Harness, err = limits.harness(value(member), &warnings); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldAgents:
			if key.Agents, err = limits.agents(value(member), &warnings); err != nil {
				return nil, nil, err
			}
		case harnessModelsFieldEgress:
			if key.Egress, err = readModelEgress(value(member), settings); err != nil {
				return nil, nil, err
			}
		default:
			if strict {
				return nil, nil, fmt.Errorf("%w: an unknown field", ErrModelsKeyInvalid)
			}
			warnings = append(warnings, fmt.Sprintf("models.%s is not known to this build", member.key))
		}
	}
	if len(key.TiersOn()) == 0 {
		return nil, nil, fmt.Errorf("%w: every tier is off", ErrModelsKeyInvalid)
	}
	return key, warnings, nil
}

// The tiers a list has on. A word this build doesn't know turns nothing on, and a list with none it knows is refused,
// which leaves the whole key unread: the closed reading.
func (self *harnessModelsLimits) tiers(value []byte, warnings *[]string) ([]ModelTier, error) {
	words := []ModelTier{}
	if err := harnessModelsDecode(value, &words, "tiers"); err != nil {
		return nil, err
	}
	tiers := []ModelTier{}
	for i, tier := range words {
		switch {
		case slices.Contains(words[:i], tier):
			return nil, fmt.Errorf("%w: tiers names a tier twice", ErrModelsKeyInvalid)
		case tier.Valid():
			tiers = append(tiers, tier)
		case self.strict:
			return nil, fmt.Errorf("%w: tiers names an unknown tier", ErrModelsKeyInvalid)
		default:
			*warnings = append(*warnings, "a tier of models.tiers is not known to this build")
		}
	}
	if len(tiers) == 0 {
		return nil, fmt.Errorf("%w: tiers leaves none on", ErrModelsKeyInvalid)
	}
	return tiers, nil
}

// value decoded into target, or ErrModelsKeyInvalid naming field.
func harnessModelsDecode(value []byte, target any, field string) error {
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, target) != nil {
		return fmt.Errorf("%w: %s holds the wrong type", ErrModelsKeyInvalid, field)
	}
	return nil
}

// A canonical name, held to §6.3's grammar by INFER's parser.
func (self *harnessModelsLimits) name(value []byte, field string) (string, error) {
	var name string
	if err := harnessModelsDecode(value, &name, field); err != nil {
		return "", err
	}
	if err := self.checkName(name, field); err != nil {
		return "", err
	}
	return name, nil
}

// Whether name is a canonical name or an alias, by §6.3's grammar.
func (self *harnessModelsLimits) checkName(name string, field string) error {
	if _, err := InferParseModelName(name, self.infer); err != nil {
		return fmt.Errorf("%w: %s is no canonical name: %w", ErrModelsKeyInvalid, field, err)
	}
	return nil
}

// A pick is scoped to a known task and names only recognized canonical model names.
func (self *harnessModelsLimits) checkPicks(picks map[string]string) error {
	for name, id := range picks {
		task := PickerTask(name)
		pair, ok := ParsePickerCombination(id)
		if !ok || task.Label() == "" || (task == PickerChat && pair.Mentor != "") {
			return fmt.Errorf("%w: invalid task or combination", ErrModelsKeyInvalid)
		}
		if err := self.checkName(pair.Worker, "picks"); err != nil {
			return err
		}
		if pair.Mentor != "" {
			if err := self.checkName(pair.Mentor, "picks"); err != nil {
				return err
			}
		}
	}
	return nil
}

// allow's globs, each checked.
func (self *harnessModelsLimits) allow(value []byte) ([]string, error) {
	globs := []string{}
	if err := harnessModelsDecode(value, &globs, "allow"); err != nil {
		return nil, err
	}
	if err := self.checkAllow(globs); err != nil {
		return nil, err
	}
	return globs, nil
}

// Whether globs are allow's: at most AllowMaxCount, each a glob within a canonical name.
func (self *harnessModelsLimits) checkAllow(globs []string) error {
	if self.settings.AllowMaxCount < len(globs) {
		return fmt.Errorf("%w: allow holds more than %d globs", ErrModelsKeyInvalid, self.settings.AllowMaxCount)
	}
	for i, glob := range globs {
		if err := self.checkGlob(glob); err != nil {
			return fmt.Errorf("%w: allow[%d]: %w", ErrModelsKeyInvalid, i, err)
		}
	}
	return nil
}

// A glob within a canonical name: no longer than a name, of a name's characters [a-z0-9.-] and `*`, at most
// AllowGlobWildcardMaxCount stars; with none it is a name, held to §6.3's grammar.
func (self *harnessModelsLimits) checkGlob(glob string) error {
	if glob == "" || self.infer.NameMaxByteCount < len(glob) {
		return fmt.Errorf("a glob of 1 to %d bytes", self.infer.NameMaxByteCount)
	}
	if aclAttachedProvider(glob) || glob == "harness:*" && self.settings.AllowGlobWildcardMaxCount > 0 {
		return nil
	}
	wildcardCount := 0
	for i := 0; i < len(glob); i += 1 {
		c := glob[i]
		switch {
		case c == '*':
			wildcardCount += 1
		case !inferNameByte(c):
			return errors.New("a character outside [a-z0-9.-*]")
		}
	}
	if self.settings.AllowGlobWildcardMaxCount < wildcardCount {
		return fmt.Errorf("more than %d *", self.settings.AllowGlobWildcardMaxCount)
	}
	if wildcardCount == 0 {
		if _, err := InferParseModelName(glob, self.infer); err != nil {
			return err
		}
	}
	return nil
}

// harness's tiers, each a canonical name; a harness or tier this build does not know is refused where strict, else
// passed over with a warning.
func (self *harnessModelsLimits) harness(value []byte, warnings *[]string) (map[string]map[string]string, error) {
	object, err := parseHarnessJsonObject(value, 0, len(value))
	if err != nil {
		return nil, fmt.Errorf("%w: harness: %v", ErrModelsKeyInvalid, err)
	}
	harnesses := map[string]map[string]string{}
	for _, harnessMember := range object.members {
		tierNames, known := harnessModelsTiers[harnessMember.key]
		if !known {
			if self.strict {
				return nil, fmt.Errorf("%w: harness names an unknown harness", ErrModelsKeyInvalid)
			}
			*warnings = append(*warnings, fmt.Sprintf("models.harness.%s is not known to this build", harnessMember.key))
			continue
		}
		tierValue := value[harnessMember.valueStart:harnessMember.valueEnd]
		tierObject, err := parseHarnessJsonObject(tierValue, 0, len(tierValue))
		if err != nil {
			return nil, fmt.Errorf("%w: harness.%s: %v", ErrModelsKeyInvalid, harnessMember.key, err)
		}
		tiers := map[string]string{}
		for _, tierMember := range tierObject.members {
			if !slices.Contains(tierNames, tierMember.key) {
				if self.strict {
					return nil, fmt.Errorf("%w: harness.%s names an unknown tier", ErrModelsKeyInvalid, harnessMember.key)
				}
				*warnings = append(*warnings, fmt.Sprintf("models.harness.%s.%s is not known to this build", harnessMember.key, tierMember.key))
				continue
			}
			field := "harness." + harnessMember.key + "." + tierMember.key
			if tiers[tierMember.key], err = self.name(tierValue[tierMember.valueStart:tierMember.valueEnd], field); err != nil {
				return nil, err
			}
		}
		harnesses[harnessMember.key] = tiers
	}
	return harnesses, nil
}

// agents' entries, at most AgentMaxCount, each label an agent label and each default a canonical name.
func (self *harnessModelsLimits) agents(value []byte, warnings *[]string) (map[string]*HarnessModelsAgent, error) {
	object, err := parseHarnessJsonObject(value, 0, len(value))
	if err != nil {
		return nil, fmt.Errorf("%w: agents: %v", ErrModelsKeyInvalid, err)
	}
	if self.settings.AgentMaxCount < len(object.members) {
		return nil, fmt.Errorf("%w: agents holds more than %d", ErrModelsKeyInvalid, self.settings.AgentMaxCount)
	}
	agents := map[string]*HarnessModelsAgent{}
	for _, agentMember := range object.members {
		if err := self.settings.AgentLabel.Check(agentMember.key); err != nil {
			return nil, fmt.Errorf("%w: agents: %w", ErrModelsKeyInvalid, err)
		}
		agentValue := value[agentMember.valueStart:agentMember.valueEnd]
		agentObject, err := parseHarnessJsonObject(agentValue, 0, len(agentValue))
		if err != nil {
			return nil, fmt.Errorf("%w: an agent's entry: %v", ErrModelsKeyInvalid, err)
		}
		agent := &HarnessModelsAgent{}
		for _, field := range agentObject.members {
			if field.key != harnessModelsFieldDefault {
				if self.strict {
					return nil, fmt.Errorf("%w: an agent's entry names an unknown field", ErrModelsKeyInvalid)
				}
				*warnings = append(*warnings, fmt.Sprintf("models.agents.%s.%s is not known to this build", agentMember.key, field.key))
				continue
			}
			if agent.Default, err = self.name(agentValue[field.valueStart:field.valueEnd], "an agent's default"); err != nil {
				return nil, err
			}
		}
		agents[agentMember.key] = agent
	}
	return agents, nil
}

// Whether key is one a write takes: every value checked as a strict parse checks it.
func checkHarnessModelsKey(key *HarnessModelsKey, settings *ModelsKeySettings, infer *InferSettings) error {
	limits := &harnessModelsLimits{settings: settings, infer: infer, strict: true}
	if key == nil {
		return fmt.Errorf("%w: no key", ErrModelsKeyInvalid)
	}
	if err := limits.checkPicks(key.Picks); err != nil {
		return err
	}
	if err := limits.checkAlternates(key.Alternates); err != nil {
		return err
	}
	if key.Default != "" {
		if err := limits.checkName(key.Default, "default"); err != nil {
			return err
		}
	}
	if key.Allow != nil {
		if err := limits.checkAllow(key.Allow); err != nil {
			return err
		}
	}
	if err := limits.checkAnySeller(key.AnySeller); err != nil {
		return err
	}
	if _, err := ParseComputeResidencyProjection(string(key.Residency)); err != nil {
		return ErrModelsKeyInvalid
	}
	switch key.SignInMail {
	case "", HarnessSignInMailWithhold, HarnessSignInMailAllow:
	default:
		return fmt.Errorf("%w: sign_in_mail is withhold or allow", ErrModelsKeyInvalid)
	}
	for harness, tiers := range key.Harness {
		tierNames, known := harnessModelsTiers[harness]
		if !known {
			return fmt.Errorf("%w: harness names an unknown harness", ErrModelsKeyInvalid)
		}
		for tier, name := range tiers {
			if !slices.Contains(tierNames, tier) {
				return fmt.Errorf("%w: harness.%s names an unknown tier", ErrModelsKeyInvalid, harness)
			}
			if err := limits.checkName(name, "harness."+harness+"."+tier); err != nil {
				return err
			}
		}
	}
	if err := checkModelEgressCount(len(key.Egress), settings); err != nil {
		return err
	}
	for provider, choice := range key.Egress {
		if err := checkModelEgressEntry(provider, choice, settings); err != nil {
			return err
		}
	}
	if settings.AgentMaxCount < len(key.Agents) {
		return fmt.Errorf("%w: agents holds more than %d", ErrModelsKeyInvalid, settings.AgentMaxCount)
	}
	for label, agent := range key.Agents {
		if err := settings.AgentLabel.Check(label); err != nil {
			return fmt.Errorf("%w: agents: %w", ErrModelsKeyInvalid, err)
		}
		if agent == nil {
			return fmt.Errorf("%w: an agent with no entry", ErrModelsKeyInvalid)
		}
		if agent.Default != "" {
			if err := limits.checkName(agent.Default, "an agent's default"); err != nil {
				return err
			}
		}
	}
	return nil
}

// A value's JSON, compact.
func harnessModelsJson(value any) json.RawMessage {
	encoded, err := json.Marshal(value)
	if err != nil {
		// a string, a bool or a list of strings always encodes
		panic(err)
	}
	return encoded
}

// The key as one JSON object, its fields in §16.4's order and each map's keys sorted, unset fields left out: what a
// write puts where the file holds no models key it can keep, or one that does not read.
func harnessModelsKeyJson(key *HarnessModelsKey) json.RawMessage {
	members := [][]byte{}
	add := func(field string, value json.RawMessage) {
		members = append(members, append(append(harnessJsonKey(field), ':'), value...))
	}
	if key.Default != "" {
		add(harnessModelsFieldDefault, harnessModelsJson(key.Default))
	}
	if len(key.Picks) > 0 {
		add(harnessModelsFieldPicks, harnessModelsJson(key.Picks))
	}
	if 0 < len(key.Alternates) {
		add(harnessModelsFieldAlternates, harnessModelsJson(key.Alternates))
	}
	if key.Allow != nil {
		add(harnessModelsFieldAllow, harnessModelsJson(key.Allow))
	}
	if key.Tiers != nil {
		add(harnessModelsFieldTiers, harnessModelsJson(key.Tiers))
	}
	if key.TeeOnly || key.Tiers == nil {
		add(harnessModelsFieldTeeOnly, harnessModelsJson(key.TeeOnly))
	}
	if len(key.AnySeller) > 0 {
		add(harnessModelsFieldAnySeller, harnessModelsJson(key.AnySeller))
	}
	if key.Residency != "" {
		add(harnessModelsFieldResidency, []byte(key.Residency))
	}
	if key.SignInMail != "" {
		add(harnessModelsFieldSignInMail, harnessModelsJson(string(key.SignInMail)))
	}
	if key.McpMail != nil {
		add(harnessModelsFieldMcpMail, harnessModelsJson(*key.McpMail))
	}
	if key.SearchEngine != "" {
		add(harnessModelsFieldSearch, harnessModelsJson(key.SearchEngine))
	}
	if len(key.Egress) != 0 {
		add(harnessModelsFieldEgress, harnessModelsJson(key.Egress))
	}
	if key.Harness != nil {
		add(harnessModelsFieldHarness, harnessModelsJson(key.Harness))
	}
	if key.Agents != nil {
		agents := map[string]map[string]string{}
		for label, agent := range key.Agents {
			entry := map[string]string{}
			if agent.Default != "" {
				entry[harnessModelsFieldDefault] = agent.Default
			}
			agents[label] = entry
		}
		add(harnessModelsFieldAgents, harnessModelsJson(agents))
	}
	return append(append([]byte("{"), bytes.Join(members, []byte(","))...), '}')
}

// The edits that take the file's models key from was to now, field by field, so a field that did not change keeps
// its bytes, and so does every field, harness, tier and agent entry this build does not know. Each edit's path starts
// at models.
func harnessModelsKeyEdits(was *HarnessModelsKey, now *HarnessModelsKey) []*MemberHarnessConfigEdit {
	edits := []*MemberHarnessConfigEdit{}
	set := func(value json.RawMessage, path ...string) {
		edits = append(edits, &MemberHarnessConfigEdit{Path: append([]string{harnessModelsKeyName}, path...), Value: value})
	}
	if !maps.Equal(was.Picks, now.Picks) {
		if len(now.Picks) == 0 {
			set(nil, harnessModelsFieldPicks)
		} else {
			set(harnessModelsJson(now.Picks), harnessModelsFieldPicks)
		}
	}
	if was.Default != now.Default {
		if now.Default == "" {
			set(nil, harnessModelsFieldDefault)
		} else {
			set(harnessModelsJson(now.Default), harnessModelsFieldDefault)
		}
	}
	if (was.Allow == nil) != (now.Allow == nil) || !slices.Equal(was.Allow, now.Allow) {
		if now.Allow == nil {
			set(nil, harnessModelsFieldAllow)
		} else {
			set(harnessModelsJson(now.Allow), harnessModelsFieldAllow)
		}
	}
	if !maps.EqualFunc(was.Alternates, now.Alternates, slices.Equal[[]string]) {
		if len(now.Alternates) == 0 {
			set(nil, harnessModelsFieldAlternates)
		} else {
			set(harnessModelsJson(now.Alternates), harnessModelsFieldAlternates)
		}
	}
	if !slices.Equal(was.AnySeller, now.AnySeller) {
		if len(now.AnySeller) == 0 {
			set(nil, harnessModelsFieldAnySeller)
		} else {
			set(harnessModelsJson(now.AnySeller), harnessModelsFieldAnySeller)
		}
	}
	if was.Residency != now.Residency {
		if now.Residency == "" {
			set(nil, harnessModelsFieldResidency)
		} else {
			set([]byte(now.Residency), harnessModelsFieldResidency)
		}
	}
	if (was.Tiers == nil) != (now.Tiers == nil) || !slices.Equal(was.Tiers, now.Tiers) {
		if now.Tiers == nil {
			set(nil, harnessModelsFieldTiers)
		} else {
			set(harnessModelsJson(now.Tiers), harnessModelsFieldTiers)
		}
	}
	if was.TeeOnly != now.TeeOnly {
		set(harnessModelsJson(now.TeeOnly), harnessModelsFieldTeeOnly)
	}
	if was.SignInMail != now.SignInMail {
		if now.SignInMail == "" {
			set(nil, harnessModelsFieldSignInMail)
		} else {
			set(harnessModelsJson(string(now.SignInMail)), harnessModelsFieldSignInMail)
		}
	}
	if (was.McpMail == nil) != (now.McpMail == nil) || (was.McpMail != nil && *was.McpMail != *now.McpMail) {
		if now.McpMail == nil {
			set(nil, harnessModelsFieldMcpMail)
		} else {
			set(harnessModelsJson(*now.McpMail), harnessModelsFieldMcpMail)
		}
	}
	if was.SearchEngine != now.SearchEngine {
		if now.SearchEngine == "" {
			set(nil, harnessModelsFieldSearch)
		} else {
			set(harnessModelsJson(now.SearchEngine), harnessModelsFieldSearch)
		}
	}
	if !maps.Equal(was.Egress, now.Egress) {
		if len(now.Egress) == 0 {
			set(nil, harnessModelsFieldEgress)
		} else {
			for _, provider := range slices.Sorted(maps.Keys(was.Egress)) {
				if _, kept := now.Egress[provider]; !kept {
					set(nil, harnessModelsFieldEgress, provider)
				}
			}
			for _, provider := range slices.Sorted(maps.Keys(now.Egress)) {
				if was.Egress[provider] != now.Egress[provider] {
					set(harnessModelsJson(now.Egress[provider]), harnessModelsFieldEgress, provider)
				}
			}
		}
	}
	harnesses := slices.Sorted(maps.Keys(harnessModelsTiers))
	for _, harness := range harnesses {
		for _, tier := range harnessModelsTiers[harness] {
			before, after := was.Harness[harness][tier], now.Harness[harness][tier]
			switch {
			case before == after:
			case after == "":
				set(nil, harnessModelsFieldHarness, harness, tier)
			default:
				set(harnessModelsJson(after), harnessModelsFieldHarness, harness, tier)
			}
		}
	}
	labels := slices.Sorted(maps.Keys(was.Agents))
	for _, label := range slices.Sorted(maps.Keys(now.Agents)) {
		if _, held := was.Agents[label]; !held {
			labels = append(labels, label)
		}
	}
	slices.Sort(labels)
	for _, label := range labels {
		before, after := was.Agents[label], now.Agents[label]
		switch {
		case after == nil:
			set(nil, harnessModelsFieldAgents, label)
		case before == nil:
			entry := map[string]string{}
			if after.Default != "" {
				entry[harnessModelsFieldDefault] = after.Default
			}
			set(harnessModelsJson(entry), harnessModelsFieldAgents, label)
		case before.Default != after.Default && after.Default == "":
			set(nil, harnessModelsFieldAgents, label, harnessModelsFieldDefault)
		case before.Default != after.Default:
			set(harnessModelsJson(after.Default), harnessModelsFieldAgents, label, harnessModelsFieldDefault)
		}
	}
	return edits
}

// The models key a read of the file holds: the defaults where the file reads as the defaults or holds no models key,
// unreadable where the file or the key does not read.
func readHarnessModelsKey(config *MemberHarnessConfigRead, settings *ModelsKeySettings, infer *InferSettings) *HarnessModelsKeyRead {
	read := &HarnessModelsKeyRead{Key: &HarnessModelsKey{}, Config: config, Warnings: []string{}}
	if config.Source == MemberHarnessConfigSourceUnreadable {
		read.Unreadable, read.Gap, read.Reason = true, config.Gap, config.Reason
		return read
	}
	if config.isAsked(harnessModelsKeyName) {
		read.Unreadable, read.ToConfirm, read.Gap = true, true, MemberHarnessConfigGapUnreadable
		read.Reason = "your model settings were last changed on a device you removed, and older changes weren't all read: check them and confirm them"
		if read.LocalRuns = !slices.ContainsFunc(config.Unconfirmed, func(entry *MemberHarnessConfigUnconfirmed) bool {
			path := strings.Split(entry.Name, ".")
			return entry.Ask && isPathWithin(path, []string{harnessModelsKeyName}) && !isPathWithin(path, []string{harnessModelsKeyName, harnessModelsFieldEgress})
		}); read.LocalRuns {
			read.Reason = "a device you removed had set another way for model calls to leave your devices: say which one you want"
		}
	}
	raw, held := config.Key(harnessModelsKeyName)
	if !held {
		return read
	}
	key, warnings, err := ParseHarnessModelsKey(raw, false, settings, infer)
	if err != nil {
		read.Unreadable, read.Gap, read.Reason = true, MemberHarnessConfigGapUnreadable, err.Error()
		return read
	}
	read.Key, read.Warnings = key, warnings
	return read
}

// The models component's name, under which it registers.
const sidecarModelsComponentName = "models"

// A Sidecar's models component: the member's harness config store over the Sidecar's network, built at each use from
// the newest verified state and the evs client then attached, since both change over the Sidecar's life.
type sidecarModels struct {
	sidecar  *Sidecar
	settings *ModelsKeySettings
	infer    *InferSettings
	// the store, which keeps only which versions it alarmed on across calls
	store *MemberHarnessConfig
	// That the vault's store was silent lately, which a start's steps share (models_member_held.go).
	silence *storeSilence
	// The same member's enclave settings, with a separate alarm record.
	enclaves *EnclaveSettingsStore
	// one filing of the member's vault at a time
	vaultLock sync.Mutex
}

// Registers the component, from this file (compute_sidecar.go).
func init() {
	registerComputeComponent(sidecarModelsComponentName, newSidecarModels, nil)
}

// The component for sidecar, refusing a Sidecar with no identity: its store reads as its sidecar.
func newSidecarModels(sidecar *Sidecar) (*sidecarModels, error) {
	settings := sidecar.settings.ModelsKey
	if settings == nil {
		settings = DefaultModelsKeySettings()
	}
	infer := sidecar.settings.Infer
	if infer == nil {
		infer = DefaultInferSettings()
	}
	self := &sidecarModels{sidecar: sidecar, settings: settings, infer: infer, silence: &storeSilence{}}
	store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
		Self: func() (Id, error) {
			identity := sidecar.Identity()
			if identity == nil {
				return Id{}, ErrSidecarNoIdentity
			}
			return identity.SidecarId, nil
		},
		Authority: self.authority,
		Covered:   self.coveredAuthority,
		Vault: func(repoId Id) MemberHarnessConfigVault {
			client := sidecar.EvsClient()
			if client == nil {
				return nil
			}
			return client.Repo(repoId)
		},
		// the store asks for it on a change the person confirmed, and for nothing else
		FileVault: func(ctx context.Context) error {
			return self.fileVault(ctx, self.confirmedStatements())
		},
		Alarm: func(alarm *RecordAlarm) {
			logId := alarm.LogId
			sidecar.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
		},
		Lifetime: sidecar.ctx,
		Clock:    sidecar.clock,
		Settings: settings,
		held: &memberHarnessConfigHeld{
			clock: clockOrReal(sidecar.clock),
			store: func() (SidecarStore, error) {
				return sidecar.LocalStore().Directory(sidecarModelsComponentName, sidecarModelsComponentName)
			},
			storeId: func() string {
				client := sidecar.EvsClient()
				if client == nil {
					return ""
				}
				return client.storeIdentity()
			},
			newest: func(ctx context.Context, repoId Id) (uint64, error) {
				client := sidecar.EvsClient()
				if client == nil {
					return 0, ErrHarnessConfigUnavailable
				}
				refId, err := client.Repo(repoId).resolveRefId(ctx, nil, nil)
				if err != nil {
					return 0, err
				}
				record, ok, err := client.pins.ReadRecord(repoId, refId, MemberHarnessConfigPath)
				if err != nil || !ok {
					return 0, err
				}
				return record.EntryVersion, nil
			},
			offlineAfter: settings.ConfigOfflineAfter,
			silence:      self.silence, silenceTimeout: settings.ConfigSilenceTimeout,
			failed: func(err error) {
				sidecar.log.Warningf("[models]the settings were not kept for offline use: %v", err)
			},
			awaitClients: sidecar.awaitConfigClients,
			awaitReadable: func(ctx context.Context) error {
				if err := sidecar.awaitStartRead(ctx); err != nil {
					return err
				}
				_, err := sidecar.awaitMemberVaultKey(ctx)
				return err
			},
			readAheadEnded: func(err error) {
				if err != nil && sidecar.ctx.Err() == nil {
					sidecar.log.Infof("[models]the settings were not read ahead of a start without a network: %v", err)
				}
			},
		},
		Saver: sidecar,
	})
	if err != nil {
		return nil, err
	}
	self.store = store
	self.enclaves, err = NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{
		Self: store.args.Self, Authority: store.args.Authority, Vault: store.args.Vault, Alarm: store.args.Alarm,
		Settings: sidecar.settings.Enclave,
	})
	if err != nil {
		return nil, err
	}
	return self, nil
}

// The store's judgments at the Sidecar's newest verified state.
func (self *sidecarModels) authority() (MemberHarnessConfigAuthority, error) {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok {
		return nil, fmt.Errorf("%w: no config follower", ErrHarnessConfigUnavailable)
	}
	return NewMemberHarnessConfigAuthority(authority.client.State())
}

// The store's judgments at a state that covers the network's whole log: the standing one where the last follow covered
// it, else after one follow now. An error where this device can't tell whether its state is the newest.
func (self *sidecarModels) coveredAuthority(ctx context.Context) (MemberHarnessConfigAuthority, error) {
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	if !ok {
		return nil, fmt.Errorf("%w: no config follower", ErrHarnessConfigUnavailable)
	}
	state := authority.client.CoveredState()
	if state == nil {
		if err := authority.CatchUp(ctx); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, err)
		}
		if state = authority.client.CoveredState(); state == nil {
			return nil, fmt.Errorf("%w: the network's newest state isn't known", ErrHarnessConfigUnavailable)
		}
	}
	return NewMemberHarnessConfigAuthority(state)
}

// What files the vault's statements for a change the person confirmed where the evs client has no poster, as a daemon's
// has none: their own yes. Neither RepoCreate nor RepoDelete is an act the presence row covers (config_presence.go), so
// it brings no presence prompt. Nil is the client's own poster.
func (self *sidecarModels) confirmedStatements() EvsFileStatementFunction {
	if client := self.sidecar.EvsClient(); client == nil || client.args.FileStatement != nil {
		return nil
	}
	return self.sidecar.ConfirmedStatements(nil)
}

// Files the member's vault from this device, or finds the one another device filed first (record_vault.go). Its journal
// is the record's, which resumes a filing that was cut short. A nil fileStatement is the evs client's own poster, by
// which the vault's keeper files it from the start of the device on: it is asked then, since two makers on one journal
// file the same RepoCreate twice, and the log refuses the second.
func (self *sidecarModels) fileVault(ctx context.Context, fileStatement EvsFileStatementFunction) error {
	if fileStatement == nil {
		if record, err := self.sidecar.Record(); err == nil {
			if file := record.writer.filesVault(); file != nil {
				return file(ctx)
			}
		}
	}
	self.vaultLock.Lock()
	defer self.vaultLock.Unlock()
	authority, ok := self.sidecar.authority().(*ConfigAuthority)
	client, identity := self.sidecar.EvsClient(), self.sidecar.Identity()
	if !ok || client == nil || identity == nil {
		return fmt.Errorf("%w: no config follower or no evs client", ErrHarnessConfigUnavailable)
	}
	store, err := self.sidecar.LocalStore().Directory(recordComponentName, recordComponentName)
	if err != nil {
		return err
	}
	vault, err := NewRecordVault(&RecordVaultArgs{
		SidecarId: identity.SidecarId, Client: client, FileStatement: fileStatement, Authority: self, Store: store,
		Clock: self.sidecar.settings.ClockOrReal(), Settings: self.settings.Vault,
		Auth:   func() RecordAuthView { return NewRecordAuthView(authority.client.State()) },
		Newest: authority.client.awaitStartRead,
	})
	if err != nil {
		return err
	}
	_, err = vault.Ensure(ctx)
	return err
}

// fileVault over this Sidecar's network, for a session that starts (makeSessionVault). Nobody confirmed it, so it files
// nothing where the evs client has no poster.
func (self *Sidecar) fileMemberVault(ctx context.Context) error {
	models, err := self.models()
	if err != nil {
		return err
	}
	return models.fileVault(ctx, nil)
}

// Files the member's vault, or finds the one that stands, as part of an act its person confirmed. A device files it
// itself where its evs client has a poster (§11.12), and a daemon's has none, so a lone `ur` would keep every recorded
// session in its spool: turning a harness's recording on with `ur install` brings the person's yes for it.
// ErrRecordVaultNotCreator on a device that is not a member's own.
func (self *Sidecar) FileMemberVaultConfirmed(ctx context.Context) error {
	models, err := self.models()
	if err != nil {
		return err
	}
	return models.fileVault(ctx, models.confirmedStatements())
}

// Whether the member of this device has no vault yet and the device may file one, but not without their yes: what
// ur harness asks before a first session, whose claim is written there. False wherever it can't be told, since the
// session's own start then says what is wrong.
func (self *Sidecar) MemberVaultWantsConfirmation() (bool, error) {
	models, err := self.models()
	if err != nil {
		return false, err
	}
	authority, ok := self.authority().(*ConfigAuthority)
	client, identity := self.EvsClient(), self.Identity()
	if !ok || client == nil || identity == nil {
		return false, nil
	}
	return client.args.FileStatement == nil &&
		recordVaultMayFile(NewRecordAuthView(authority.client.State()), models, identity.SidecarId), nil
}

// RecordVaultAuthority: a consented device of the member that is not read_only, which approval-capable says.
func (self *sidecarModels) VaultCreator(sidecarId Id, memberId Id) bool {
	authority, err := self.authority()
	if err != nil {
		return false
	}
	owner, member := authority.Member(sidecarId)
	return member && owner == memberId && authority.ApprovalCapable(sidecarId)
}

// The Sidecar's models component.
func (self *Sidecar) models() (*sidecarModels, error) {
	return sidecarComputeComponent[sidecarModels](self, sidecarModelsComponentName)
}

// The member's harness config store over this Sidecar's network, for the compute keys' owners (CTRUST's
// compute.disclosures, SAFE's approvals, ENC's compute.indexer_grant), each through Read and, on the person's act,
// Update.
func (self *Sidecar) MemberHarnessConfig() (*MemberHarnessConfig, error) {
	models, err := self.models()
	if err != nil {
		return nil, err
	}
	return models.store, nil
}

// The person's models key as this device reads it now (§16.4): the defaults on a sidecar that reads no vault and where
// no file or key stands, an unreadable key where the file or the key does not read. An error reads nothing: no
// verified state or evs client, or a read of the vault that failed. A run reads it for each prompt and model call, and
// a remote model stays refused without a fresh read (owner decision 1142); for one on this device ModelsKeyOnDevice
// goes on with the key as last read here. An agents' enclave reads its sponsor's key from the vault each time
// (readModelEnclaveConfig).
func (self *Sidecar) ModelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	if source := self.enclaveInferenceSponsor(); source != nil {
		config, err := source.sponsorConfig(ctx)
		if err != nil {
			return nil, err
		}
		return readHarnessModelsKey(config, self.settings.ModelsKey, self.settings.Infer), nil
	}
	models, err := self.models()
	if err != nil {
		return nil, err
	}
	if self.webFetchEnclave() {
		config, err := self.modelEnclaveConfig(ctx)
		if err != nil {
			return nil, err
		}
		return readHarnessModelsKey(config, models.settings, models.infer), nil
	}
	return ReadHarnessModelsKey(ctx, models.store, models.settings, models.infer)
}

// The person's models key for a model on this device, and for whether a run has a reviewer: as ModelsKey reads it, or where the store
// doesn't answer as this device last read it (models_member_held.go). Never for a remote model.
func (self *Sidecar) ModelsKeyOnDevice(ctx context.Context) (*HarnessModelsKeyRead, error) {
	return self.modelsKeyHeld(ctx, (*MemberHarnessConfig).ReadOnDevice)
}

// The person's models key by one of the store's reads that this device's own copy may answer.
func (self *Sidecar) modelsKeyHeld(ctx context.Context, read func(store *MemberHarnessConfig, ctx context.Context) (*MemberHarnessConfigRead, error)) (*HarnessModelsKeyRead, error) {
	if self.enclaveInferenceSponsor() != nil || self.webFetchEnclave() {
		return self.ModelsKey(ctx)
	}
	models, err := self.models()
	if err != nil {
		return nil, err
	}
	config, err := read(models.store, ctx)
	if err != nil {
		return nil, err
	}
	return readHarnessModelsKey(config, models.settings, models.infer), nil
}

// Reads the person's settings once in the background where this device keeps no copy of them yet, so that a chat with a model on it can
// start without a network (models_member_held.go): when the Harness starts, and when a local model's install ends. Returns at once.
func (self *Sidecar) ReadSettingsAhead() {
	models, err := self.models()
	if err != nil || self.enclaveInferenceSponsor() != nil || self.webFetchEnclave() {
		return
	}
	go connect.HandleError(func() { models.store.readAhead(self.ctx) })
}

// Waits until the network's verified state and its file client stand, which after a start they do once the app is unlocked. Only ctx ends
// the wait before.
func (self *Sidecar) awaitConfigClients(ctx context.Context) error {
	for {
		// armed before the look, so what lands between them wakes the wait
		_, changed := self.WatchMemberReplica()
		if _, ok := self.authority().(*ConfigAuthority); ok && self.EvsClient() != nil {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// The models key store holds now, as Sidecar.ModelsKey reads it.
func ReadHarnessModelsKey(ctx context.Context, store *MemberHarnessConfig, settings *ModelsKeySettings, infer *InferSettings) (*HarnessModelsKeyRead, error) {
	config, err := store.Read(ctx)
	if err != nil {
		return nil, err
	}
	return readHarnessModelsKey(config, settings, infer), nil
}

// Changes the person's models key on their act alone (args; MemberHarnessConfig.Update), for INFER's `ur models set`
// and `Models().SetSettings`: change edits a copy of the key as it reads now, the defaults where the file holds none or
// one that does not read, and the fields it changed are written, checked strictly first. Another write landing first
// reads the key again and calls change again. Answers the key as written.
func (self *Sidecar) SetModelsKey(ctx context.Context, args *MemberHarnessConfigUpdateArgs, change func(key *HarnessModelsKey) error) (*HarnessModelsKey, error) {
	if change == nil {
		return nil, fmt.Errorf("%w: no change", ErrModelsKeyInvalid)
	}
	models, err := self.models()
	if err != nil {
		return nil, err
	}
	written, err := SetHarnessModelsKey(ctx, models.store, models.settings, models.infer, args, change)
	if err == nil {
		self.bridgeComponent().RefreshModelExits()
	}
	return written, err
}

// Changes the models key in store, as Sidecar.SetModelsKey does.
func SetHarnessModelsKey(ctx context.Context, store *MemberHarnessConfig, settings *ModelsKeySettings, infer *InferSettings,
	args *MemberHarnessConfigUpdateArgs, change func(key *HarnessModelsKey) error) (*HarnessModelsKey, error) {
	if change == nil {
		return nil, fmt.Errorf("%w: no change", ErrModelsKeyInvalid)
	}
	var written *HarnessModelsKey
	if args != nil && args.saving != nil {
		saving := *args.saving
		// a key that holds what the defaults hold already chooses no other model
		saving.needed = func(config *MemberHarnessConfigRead) bool {
			read := readHarnessModelsKey(config, settings, infer)
			return read.Unreadable || len(harnessModelsKeyEdits(read.Key, written)) != 0
		}
		args = args.of(&saving)
	}
	_, err := store.Update(ctx, args, func(config *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		return harnessModelsKeyChange(config, settings, infer, change, &written)
	})
	if err != nil {
		return nil, err
	}
	return written, nil
}

// The edits change makes to the models key read holds, the key it leaves in written: field by field over a key that
// reads, the whole key over one that does not or none at all.
func harnessModelsKeyChange(config *MemberHarnessConfigRead, settings *ModelsKeySettings, infer *InferSettings, change func(key *HarnessModelsKey) error, written **HarnessModelsKey) ([]*MemberHarnessConfigEdit, error) {
	read := readHarnessModelsKey(config, settings, infer)
	was := read.Key
	_, held := config.Key(harnessModelsKeyName)
	now := was.Clone()
	if err := change(now); err != nil {
		return nil, err
	}
	if err := checkHarnessModelsKey(now, settings, infer); err != nil {
		return nil, err
	}
	*written = now.Clone()
	if !held && len(config.Unconfirmed) == 0 || read.Unreadable && !read.ToConfirm {
		return []*MemberHarnessConfigEdit{{Path: []string{harnessModelsKeyName}, Value: harnessModelsKeyJson(now)}}, nil
	}
	return harnessModelsKeyEdits(was, now), nil
}

// A glob within a canonical name matches name: `*` takes any run of characters, the others match themselves. Linear
// in the name for each star, which AllowGlobWildcardMaxCount bounds.
func harnessModelsGlobMatch(glob string, name string) bool {
	parts := strings.Split(glob, "*")
	if len(parts) == 1 {
		return glob == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	rest := name[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		index := strings.Index(rest, part)
		if index < 0 {
			return false
		}
		rest = rest[index+len(part):]
	}
	return len(last) <= len(rest) && strings.HasSuffix(rest, last)
}

// Only the measured daemon reserves this role. An unavailable sponsor
// reading is a refusal, never a fallback to another member's settings.
type enclaveInferenceSettings interface {
	sponsorConfig(context.Context) (*MemberHarnessConfigRead, error)
}

// Scope the read to inference. Tagged devices gain no member store.
func (self *Sidecar) enclaveInferenceSponsor() enclaveInferenceSettings {
	if self == nil || self.settings == nil || self.settings.Harness == nil {
		return nil
	}
	source, _ := self.settings.Harness.container.(enclaveInferenceSettings)
	return source
}
