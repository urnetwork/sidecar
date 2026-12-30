//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What `ur harness show` reads and answers (DESIGN-COMPUTE §24.6, CTXH-M11-04), by its wire. ur's cli serves it over
// each network's Sidecar (cli/cmd_harness_show.go).

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

// The method's name.
const HarnessDaemonMethodShow = "harness.show"

// What ur harness show asks.
type HarnessShowParams struct {
	Run     string `json:"run"`
	Call    int    `json:"call,omitempty"`
	Network string `json:"network,omitempty"`
	// The caller prints to a terminal: off one the daemon answers stubs, no text.
	Terminal bool `json:"terminal,omitempty"`
}

// One node of the tree as shown.
type HarnessShowNode struct {
	NodeId       string `json:"node_id,omitempty"`
	ParentNodeId string `json:"parent_node_id,omitempty"`
	ParentRunId  string `json:"parent_run_id,omitempty"`
	Type         string `json:"type"`
	State        string `json:"state"`
	ByteCount    int    `json:"byte_count"`
	Untrusted    bool   `json:"untrusted,omitempty"`
	Invalid      string `json:"invalid,omitempty"`
	// The item as recorded, its parts by their references, without a provider's private reasoning: off a terminal, empty.
	Item string `json:"item,omitempty"`
}

// One message of a rebuilt context as shown.
type HarnessShowMessage struct {
	Role string `json:"role"`
	// Off a terminal, empty: its size alone.
	Text      string   `json:"text,omitempty"`
	ByteCount int      `json:"byte_count"`
	ToolCalls []string `json:"tool_calls,omitempty"`
}

// A model call as the record keeps it: who answered, and how hard it was asked to think (§42.12).
type HarnessShowModelCall struct {
	N int `json:"n"`
	// The canonical name, its effort the last part. Empty while the call's body is not held.
	Model  string      `json:"model,omitempty"`
	Effort InferEffort `json:"effort,omitempty"`
}

// The call the record holds as the run's nth.
func harnessShowModelCall(view *SessionRunView, n int) *HarnessShowModelCall {
	call := &HarnessShowModelCall{N: n}
	if n < 1 || len(view.Calls) < n || view.Calls[n-1].Body == nil {
		return call
	}
	call.Model = HarnessSanitizeLine(view.Calls[n-1].Body.GetModel())
	if name, err := InferParseModelName(call.Model, DefaultInferSettings()); err == nil {
		call.Effort = name.Effort
	}
	return call
}

// A rebuilt call as shown.
type HarnessShowCall struct {
	N        int         `json:"n"`
	Model    string      `json:"model,omitempty"`
	Effort   InferEffort `json:"effort,omitempty"`
	Check    string      `json:"check"`
	Renderer string      `json:"renderer"`
	Exact    bool        `json:"exact"`
	Fault    string      `json:"fault,omitempty"`
	// Why the call reads as it does where no node says: a renderer this release does not hold (QD-1631).
	Why      string                `json:"why,omitempty"`
	Path     []*HarnessShowPathRow `json:"path"`
	Messages []*HarnessShowMessage `json:"messages,omitempty"`
	// The markers, stubs, omissions and mail references the context holds.
	Redactions     int `json:"redactions"`
	Stubs          int `json:"stubs"`
	Omitted        int `json:"omitted"`
	MailReferences int `json:"mail_references"`
}

// One node of a rebuilt call's path as shown.
type HarnessShowPathRow struct {
	NodeId string `json:"node_id,omitempty"`
	Check  string `json:"check"`
	Why    string `json:"why,omitempty"`
}

// What ur harness show answers.
type HarnessShowReply struct {
	Settings *HarnessModelSettings `json:"harness_settings,omitempty"`
	// Of those, what the person tuned themself.
	Personal  *HarnessTunedSettings `json:"harness_personal,omitempty"`
	Strength  HarnessStrength       `json:"harness,omitempty"`
	RunId     string                `json:"run_id"`
	CallCount int                   `json:"call_count"`
	Nodes     []*HarnessShowNode    `json:"nodes,omitempty"`
	// The run's model calls in order, beside its tree.
	Calls []*HarnessShowModelCall `json:"calls,omitempty"`
	Call  *HarnessShowCall        `json:"call,omitempty"`
	// The text was withheld: the caller prints to no terminal.
	Stubbed bool `json:"stubbed,omitempty"`
}

// The run's tree, or a call's rebuilt context, from the member's vault. The caller first taints the runs whose harness
// process asks (TaintAncestorRuns).
func (self *Sidecar) HarnessShow(ctx context.Context, params *HarnessShowParams) (*HarnessShowReply, error) {
	runId, err := ParseId(params.Run)
	if err != nil {
		return nil, fmt.Errorf("%q is no run id", params.Run)
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	view, err := reader.Open(ctx, vaultId, runId)
	if err != nil {
		return nil, err
	}
	var rebuilt *SessionRebuilt
	if 0 < params.Call {
		call, ok := view.Call(params.Call)
		if !ok {
			return nil, fmt.Errorf("the run made %d model calls, not %d", len(view.Calls), params.Call)
		}
		rebuilt, err = SessionRebuild(ctx, self.harnessShowRebuildArgs(reader, vaultId, view, call))
		if err != nil {
			return nil, err
		}
	}
	reply := HarnessShowReplyOf(view, params, rebuilt)
	list, err := self.appliedRedactions()
	if err != nil {
		return nil, err
	}
	if list != nil {
		if err := reply.mask(list); err != nil {
			return nil, err
		}
	}
	return reply, nil
}

// What a call of view's rebuild reads beside it: the vault's other runs, and whether the mail the call read still stands
// (§24.9), asked of this Sidecar's mailbox. With no mail tools here a mail node reads by its reference alone.
func (self *Sidecar) harnessShowRebuildArgs(reader *SessionReader, vaultId Id, view *SessionRunView, call *SessionReadCall) *SessionRebuildArgs {
	args := &SessionRebuildArgs{
		Run: view, Call: call,
		OtherRun: func(ctx context.Context, otherRunId Id) (*SessionRunView, error) {
			// this run may go on from the last checked entry of one whose end nobody checked
			return reader.OpenChecked(ctx, vaultId, otherRunId)
		},
	}
	if tools, err := self.HarnessMailTools(); err == nil {
		args.Mail = NewHarnessMailPresence(tools)
	}
	return args
}

// Each value the person's list redacts as its marker: what was sealed before the redaction still holds it as written
// (§37.9). An item that cannot be checked is withheld.
func (self *HarnessShowReply) mask(list *RedactionList) error {
	projection := scrubHistory{RedactionList: list}
	shown := func(text string) (string, error) {
		masked, _, err := projection.projectHistory([]byte(text))
		return string(masked), err
	}
	for _, node := range self.Nodes {
		if node.Item == "" {
			continue
		}
		item, _, err := projection.projectHistoryJson([]byte(node.Item))
		if err != nil {
			node.Item, node.Invalid = "", err.Error()
			continue
		}
		node.Item = string(item)
	}
	if self.Call == nil {
		return nil
	}
	for _, message := range self.Call.Messages {
		text, err := shown(message.Text)
		if err != nil {
			return err
		}
		message.Text = text
		for index, call := range message.ToolCalls {
			if message.ToolCalls[index], err = shown(call); err != nil {
				return err
			}
		}
	}
	return nil
}

// The reply for view, the call's rebuild where one was asked, its text only where the caller prints to a terminal.
func HarnessShowReplyOf(view *SessionRunView, params *HarnessShowParams, rebuilt *SessionRebuilt) *HarnessShowReply {
	reply := &HarnessShowReply{RunId: view.RunId.String(), CallCount: len(view.Calls), Stubbed: !params.Terminal}
	for _, node := range view.Nodes {
		if node.Invalid != nil || node.Untrusted || node.Body == nil || SessionNodeType(node.Body.GetType()) != SessionNodeModelChange {
			continue
		}
		var change struct {
			Settings *HarnessModelSettings `json:"harnessSettings"`
			Personal *HarnessTunedSettings `json:"harnessPersonal"`
			Strength HarnessStrength       `json:"harnessStrength"`
			Legacy   string                `json:"harnessMode"`
		}
		if err := json.Unmarshal(node.Body.GetItem(), &change); err != nil || (change.Strength != "" && change.Legacy != "") {
			continue
		}
		if change.Strength != "" {
			if change.Strength != HarnessStrengthStrong && change.Strength != HarnessStrengthWeak {
				continue
			}
			if reply.Settings == nil {
				reply.Settings, reply.Personal = change.Settings, change.Personal
			}
			reply.Strength = change.Strength
		} else {
			switch change.Legacy {
			case "", "guided":
				reply.Strength = HarnessStrengthStrong
			case "lean":
				reply.Strength = HarnessStrengthWeak
			}
		}
	}
	if rebuilt == nil {
		for _, node := range view.Nodes {
			row := &HarnessShowNode{State: string(node.State), Untrusted: node.Untrusted, Type: "unread"}
			if node.Invalid != nil {
				row.Invalid = node.Invalid.Error()
			}
			if body := node.Body; body != nil {
				row.NodeId = hex.EncodeToString(body.GetNodeId())
				row.ParentNodeId = hex.EncodeToString(body.GetParentNodeId())
				row.ParentRunId = hex.EncodeToString(body.GetParentRunId())
				row.Type = harnessShowNodeType(SessionNodeType(body.GetType()))
				row.ByteCount = len(body.GetItem())
				if params.Terminal {
					if shown, err := sessionItemShown(body.GetItem()); err == nil {
						row.Item = string(shown)
					} else if row.Invalid == "" {
						row.Invalid = err.Error()
					}
				}
			}
			reply.Nodes = append(reply.Nodes, row)
		}
		for index := range view.Calls {
			reply.Calls = append(reply.Calls, harnessShowModelCall(view, index+1))
		}
		return reply
	}
	shown := harnessShowModelCall(view, params.Call)
	call := &HarnessShowCall{
		N: params.Call, Model: shown.Model, Effort: shown.Effort, Check: string(rebuilt.Check), Renderer: rebuilt.Renderer, Exact: rebuilt.Exact, Fault: rebuilt.Fault, Why: rebuilt.Why,
		Redactions: rebuilt.Redactions, Stubs: rebuilt.Stubs, Omitted: rebuilt.Omitted, MailReferences: rebuilt.MailReferences,
	}
	for _, node := range rebuilt.Path {
		row := &HarnessShowPathRow{Check: string(node.Check), Why: node.Why}
		if node.NodeId != (Id{}) {
			row.NodeId = hex.EncodeToString(node.NodeId[:])
		}
		call.Path = append(call.Path, row)
	}
	if rebuilt.Request != nil {
		for _, message := range rebuilt.Request.Messages {
			text := message.Text()
			if message.Reasoning != "" {
				text = "(reasoning) " + message.Reasoning + "\n" + text
			}
			shown := &HarnessShowMessage{Role: string(message.Role), ByteCount: len(text)}
			for _, part := range message.Parts {
				if part != nil && part.Kind == InferPartImage {
					shown.ByteCount += len(part.Data)
					if params.Terminal {
						text += fmt.Sprintf("\n[image %s, %d bytes]", part.MediaType, len(part.Data))
					}
				}
			}
			if params.Terminal {
				shown.Text = text
				for _, toolCall := range message.ToolCalls {
					shown.ToolCalls = append(shown.ToolCalls, toolCall.Name+" "+toolCall.Arguments)
				}
			}
			call.Messages = append(call.Messages, shown)
		}
	}
	reply.Call = call
	return reply
}

// A node type's name, §24.5's.
func harnessShowNodeType(nodeType SessionNodeType) string {
	switch nodeType {
	case SessionNodeMessage:
		return "message"
	case SessionNodeModelChange:
		return "model_change"
	case SessionNodeThinkingLevelChange:
		return "thinking_level_change"
	case SessionNodeUsage:
		return "usage"
	case SessionNodeCompaction:
		return "compaction"
	case SessionNodeBranchSummary:
		return "branch_summary"
	case SessionNodeCustom:
		return "custom"
	case SessionNodeCustomMessage:
		return "custom_message"
	case SessionNodeLink:
		return "link"
	case SessionNodeFileEdit:
		return "file_edit"
	}
	return "type " + strconv.Itoa(int(nodeType))
}
