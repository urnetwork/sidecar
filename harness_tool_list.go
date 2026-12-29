//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The agent's bounded view of the person's own remote Harnesses.
// The ordinary list uses local evidence only. A live listing requires
// its own read-only source. It cannot attach or manage a session.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// The Harness and command adapter use the same registered name.
const HarnessToolList = "harness_list"

// The optional filter names a single member-owned enclave.
type harnessListArgs struct {
	Enclave   string `json:"enclave,omitempty"`
	Live      bool   `json:"live,omitempty"`
	Untrusted string `json:"untrusted,omitempty"`
}

// This reader is a local profile tool. The remote end receives no
// authority to attach or read other members' agents.
func init() {
	RegisterHarnessTool(&HarnessToolSpec{Name: HarnessToolList, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true, New: newHarnessListTool})
}

// Require the local member controller at construction.
func newHarnessListTool(harness *Harness) (HarnessTool, error) {
	if harness == nil {
		return nil, ErrHarnessToolOff
	}
	network, ok := harness.network.(*harnessSidecarNetwork)
	if !ok || network == nil || network.sidecar == nil {
		return nil, ErrHarnessToolOff
	}
	if _, err := sidecarComputeComponent[remoteHarnessComponent](network.sidecar, remoteHarnessComponentName); err != nil {
		return nil, ErrHarnessToolOff
	}
	return &harnessListTool{sidecar: network.sidecar}, nil
}

// An invocation holds no roster or authority across calls.
type harnessListTool struct {
	sidecar *Sidecar
}

// Registered tool name.
func (self *harnessListTool) Name() string {
	return HarnessToolList
}

// State the distinction visible to the model before it asks for text.
func (self *harnessListTool) Description() string {
	return "List your member's remote Harnesses and agents. Set live for current identifiers. Including untrusted summaries taints this run first."
}

// No target member or caller can be supplied.
func (self *harnessListTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"enclave":{"type":"string"},"live":{"type":"boolean"},"untrusted":{"type":"string","enum":["withhold","include"]}},"additionalProperties":false}`)
}

// Only concurrent reads of local or admitted sources.
func (self *harnessListTool) Mode() string {
	return HarnessToolParallel
}

// Listing has no outward effect.
func (self *harnessListTool) Tier() string {
	return HarnessToolTierRead
}

// A model never receives raw details in a separate field. Recheck
// the caller's signed snapshot and host after every source has returned.
func (self *harnessListTool) Execute(ctx context.Context, callId string, raw []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	args := &harnessListArgs{}
	if len(raw) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&args); err != nil {
			return nil, harnessArgumentsRefused(errHarnessAgentArguments, err, &harnessListArgs{})
		}
		if args == nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
			return nil, fmt.Errorf("%w: %s", errHarnessAgentArguments, harnessToolNotOneObject)
		}
	}
	include, err := agentToolInclude(args.Untrusted)
	if err != nil {
		return nil, err
	}
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call == nil || call.Run() == nil || call.Profile() != HarnessProfileLocal {
		return nil, ErrHarnessToolOff
	}
	ctx = context.WithValue(ctx, sshDeviceLiveList{}, args.Live)
	selected := ""
	if args.Enclave != "" {
		selected = "enclave:" + args.Enclave
	}
	list, targets, host, err := self.sidecar.remoteHarnessTargets(ctx, selected)
	if err != nil {
		return nil, err
	}
	if err := self.filter(ctx, list, targets, host, args); err != nil {
		return nil, err
	}
	settings := DefaultSkillSettings()
	var agents []*AgentRead
	if harnessListHasWriter(list, targets) {
		// Retain the verified writer for matching. No record is
		// exposed directly. The projection below applies the text rule.
		client, err := self.sidecar.AgentsClient()
		var read *AgentsRead
		if err == nil {
			read, err = client.ReadAgents(ctx, nil)
		}
		// A live list takes only a host's version from its cards, and
		// answers without one where they cannot be read.
		if err != nil && !args.Live {
			return nil, err
		}
		if err == nil {
			settings = client.settings
			agents = read.Agents
		}
	}
	result, err := harnessListModel(ctx, list, targets, agents, settings, clockOrReal(self.sidecar.clock).Now(), include, func(ctx context.Context) error {
		return call.Run().Taint(ctx, RunTaintUntrustedData)
	})
	if err != nil {
		return nil, err
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self.sidecar, remoteHarnessComponentName)
	if err != nil || component.current() != host {
		return nil, ErrMemberTeamScopeRefused
	}
	for _, row := range list.Harnesses {
		if !targets[row.Id].currentScope() {
			return nil, ErrMemberTeamScopeRefused
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// Filter before any live read. The only callback available here
// returns identifiers, with no fallback to a person's connection.
func (self *harnessListTool) filter(ctx context.Context, list *RemoteHarnessList, targets map[string]RemoteHarnessTarget, host *RemoteHarnessHost, args *harnessListArgs) error {
	if args.Enclave != "" {
		var found *RemoteHarnessListEntry
		for _, row := range list.Harnesses {
			if row.Kind == "enclave" && row.Id == "enclave:"+args.Enclave {
				found = row
				break
			}
		}
		if found == nil {
			return ErrRemoteHarnessUnavailable
		}
		list.Harnesses = []*RemoteHarnessListEntry{found}
	}
	if !args.Live {
		return nil
	}
	if host == nil || host.ListAgents == nil {
		return ErrRemoteHarnessUnavailable
	}
	component, err := sidecarComputeComponent[remoteHarnessComponent](self.sidecar, remoteHarnessComponentName)
	if err != nil {
		return err
	}
	for _, row := range list.Harnesses {
		row.Agents = nil
		if !row.available() {
			continue
		}
		target := targets[row.Id]
		if target.scope == nil || !target.currentScope() || component.current() != host || ctx.Err() != nil {
			return ErrMemberTeamScopeRefused
		}
		agents, err := host.ListAgents(ctx, target)
		if err != nil {
			return err
		}
		row.Agents, row.Live = agents, true
	}
	return nil
}

// A denied or unverified host cannot trigger a card read.
func harnessListHasWriter(list *RemoteHarnessList, targets map[string]RemoteHarnessTarget) bool {
	for _, row := range list.Harnesses {
		if row.available() && targets[row.Id].writer != (Id{}) {
			return true
		}
	}
	return false
}

// Keep whole, writer-labeled blocks up to the stub bound. The first
// untrusted status or summary requires a durable taint before emission.
func harnessListModel(ctx context.Context, list *RemoteHarnessList, targets map[string]RemoteHarnessTarget, reads []*AgentRead, settings *SkillSettings, at time.Time, include bool, taint func(context.Context) error) (*HarnessToolResult, error) {
	result := &HarnessToolResult{Trust: HarnessToolTrusted}
	var text strings.Builder
	appendBlock := func(block string) bool {
		if text.Len()+len(block)+1 > settings.StubByteCount {
			return false
		}
		text.WriteString(block)
		text.WriteByte('\n')
		return true
	}
	cards := map[Id][]*AgentRead{}
	for _, read := range reads {
		if read == nil || read.Card == nil || read.Card.AgentCardRead == nil || read.Card.Card == nil {
			continue
		}
		card := read.Card.Card
		if card.Person() || card.IsRetired() || card.SidecarId == (Id{}) || card.AgentId == (Id{}) || read.Card.WriterSidecarId != card.SidecarId {
			continue
		}
		cards[card.SidecarId] = append(cards[card.SidecarId], read)
	}
	infer := DefaultInferSettings()
	if slices.Contains(list.NotBuilt, "devices") {
		appendBlock("Your member's other devices are not listed on this computer.")
	}
	if len(list.Harnesses) == 0 {
		appendBlock("No remote Harnesses are listed.")
	}
rows:
	for _, row := range list.Harnesses {
		target := targets[row.Id]
		writer := target.writer
		if writer == (Id{}) {
			writer = target.EnclaveId
		}
		name := agentStubText(row.Name, settings)
		label := agentStubText(row.Kind, settings) + " " + name + " (" + agentStubText(row.State, settings) + ", " + agentStubText(row.Reach, settings) + "), harness " + harnessListVersion(cards[target.writer], settings)
		if row.available() {
			label += ", link up"
		} else {
			label += ", no link"
		}
		if !appendBlock(HarnessUntrustedText("Harness "+writer.String(), label)) {
			break
		}
		if !row.available() {
			continue
		}
		if row.Live || target.writer == (Id{}) {
			for _, agent := range row.Agents {
				stub := harnessListStub(agent, name, writer, settings, infer)
				if !appendBlock(stub.Text()) {
					break rows
				}
			}
			continue
		}
		for _, read := range cards[target.writer] {
			stub := agentStubOf(read, writer.String(), settings, infer)
			if !appendBlock(stub.Text()) {
				break rows
			}
			if !read.Trusted && !include {
				continue
			}
			entry := agentListEntryOf(read, at)
			words := strings.TrimSpace(strings.Join([]string{entry.Activity, entry.Task, entry.Summary}, "\n"))
			if words == "" {
				continue
			}
			if !read.Trusted {
				words = HarnessUntrustedText("agent "+stub.Name+" on "+writer.String(), words)
				if len(words)+text.Len()+1 > settings.StubByteCount {
					break rows
				}
				if result.Trust != HarnessToolUntrusted {
					if taint == nil || taint(ctx) != nil {
						return nil, ErrAgentsTaintFirst
					}
					result.Trust = HarnessToolUntrusted
				}
			}
			if !appendBlock(words) {
				break rows
			}
		}
	}
	result.Text = strings.TrimSuffix(text.String(), "\n")
	return result, nil
}

// The Harness its host runs, ur, with the version the newest of its agents' cards names. A host whose cards were not
// read shows none.
func harnessListVersion(reads []*AgentRead, settings *SkillSettings) string {
	name := HarnessRunHarnessName
	var newest time.Time
	for _, read := range reads {
		card := read.Card.Card
		version, ok := strings.CutPrefix(card.Harness, HarnessRunHarnessName+" ")
		if !ok || card.Started.Before(newest) {
			continue
		}
		name, newest = HarnessRunHarnessName+" "+agentStubText(version, settings), card.Started
	}
	return name
}

// Management observations are identifiers only. Never copy an
// unvalidated agent name, state or model into the model context.
func harnessListStub(agent HarnessManageAgent, host string, writer Id, settings *SkillSettings, infer *InferSettings) *AgentStub {
	stub := &AgentStub{Name: AgentStubWithheld, Host: host, Model: AgentStubWithheld, State: AgentStubWithheld, Run: AgentStubWithheld, Parent: "none", Writer: writer.String()}
	if name, err := ParseAgentName(agent.Name, settings); err == nil {
		stub.Name = string(name)
	}
	if _, err := InferParseModelName(agent.Model, infer); err == nil {
		stub.Model = agent.Model
	}
	if agent.Status.valid() {
		stub.State = string(agent.Status)
	}
	if agent.Run != (Id{}) {
		stub.Run = agentCardIdText(agent.Run)
	}
	if agent.Parent != nil {
		stub.Parent = AgentStubWithheld
	}
	return stub
}
