package mcpenclave

// The `ur` tool (§51.7; DESIGN-COMPUTE §15.2's new row; CO-149, D-AG-7).
// It runs one ur command in the enclave and returns its output, untrusted.
// It is ur, never a shell: the command maps to a catalog tool, whose tier
// and approval it takes (`ur mail send` is mail_send's), and a command no
// tool maps to, or anything that would start a shell, is refused. It is
// served only at the enclave's own address.

import (
	"context"
	"errors"
	"strings"
)

// The catalog's tiers (DESIGN-COMPUTE §15.2): read, write, outward.
type Tier string

const (
	TierRead    Tier = "R"
	TierWrite   Tier = "W"
	TierOutward Tier = "O"
)

// The catalog's tiers, by tool name (sidecar mcp/catalog.go).
type CatalogTiers interface {
	Tier(tool string) (Tier, bool)
}

// Runs a catalog tool in the enclave with a ur command's arguments.
type UrRunner interface {
	Run(ctx context.Context, session *Session, tool string, args []string) (string, error)
}

// Asks for an outward action's approval: at the person's approval-capable
// devices, or in an agent-only network at the asking session (acks.go).
// It returns the pending approval's id, or "" when the action may run.
type ApprovalGate interface {
	Request(ctx context.Context, session *Session, tool string, args []string) (string, error)
}

// ur's command words, longest first where they share a prefix, and the
// catalog tool each maps to. Anything else is refused.
var urCommandTools = []struct {
	words []string
	tool  string
}{
	{[]string{"evs", "repos"}, "evs_repos"},
	{[]string{"evs", "ls"}, "evs_list"},
	{[]string{"evs", "history"}, "evs_history"},
	{[]string{"evs", "read"}, "evs_read"},
	{[]string{"evs", "write"}, "evs_write"},
	{[]string{"evs", "rm"}, "evs_delete"},
	{[]string{"mail", "ls"}, "mail_list"},
	{[]string{"mail", "read"}, "mail_read"},
	{[]string{"mail", "send"}, "mail_send"},
	{[]string{"mail", "aliases"}, "mail_aliases"},
	{[]string{"mail", "alias", "create"}, "mail_alias_create"},
	{[]string{"mail", "alias", "delete"}, "mail_alias_delete"},
	{[]string{"socket", "ls"}, "socket_list"},
	{[]string{"socket", "listen"}, "socket_listen"},
	{[]string{"socket", "unlisten"}, "socket_unlisten"},
	{[]string{"tls", "publish"}, "tls_publish"},
	{[]string{"tls", "unpublish"}, "tls_unpublish"},
	{[]string{"bridge", "ls"}, "bridge_list"},
	{[]string{"bridge", "forward"}, "bridge_forward"},
	{[]string{"bridge", "expose"}, "bridge_expose"},
	{[]string{"bridge", "close"}, "bridge_close"},
	{[]string{"dns", "records"}, "dns_records"},
	{[]string{"dns", "set"}, "dns_set"},
	{[]string{"dns", "delete"}, "dns_delete"},
	{[]string{"acl", "grants"}, "acl_grants"},
	{[]string{"acl", "check"}, "acl_check"},
	{[]string{"record", "query"}, "record_query"},
	{[]string{"record", "append"}, "record_append"},
	{[]string{"search"}, "web_search"},
	{[]string{"harness", "models"}, "harness_models"},
	{[]string{"harness", "run"}, "harness_run"},
	{[]string{"harness", "wait"}, "harness_run_wait"},
	{[]string{"harness", "steer"}, "harness_run_steer"},
	{[]string{"harness", "stop"}, "harness_run_stop"},
	{[]string{"usage"}, "usage"},
}

var ErrNotAUrCommand = errors.New("not a ur command a catalog tool maps to")
var ErrShell = errors.New("ur runs ur, never a shell")

// The characters a shell would read; a ur command holds none.
const shellCharacters = ";|&$`<>(){}\\\n\r\x00*?~"

// Maps one ur command to its catalog tool and the arguments after the
// command words. Words are split on spaces; quoting is not read, since no
// shell runs.
func MapUrCommand(command string) (string, []string, error) {
	if strings.ContainsAny(command, shellCharacters) {
		return "", nil, ErrShell
	}
	words := strings.Fields(command)
	if len(words) == 0 || words[0] != "ur" {
		return "", nil, ErrNotAUrCommand
	}
	words = words[1:]
	best := -1
	for i, entry := range urCommandTools {
		if len(entry.words) <= len(words) && equalWords(entry.words, words[:len(entry.words)]) {
			if best < 0 || len(urCommandTools[best].words) < len(entry.words) {
				best = i
			}
		}
	}
	if best < 0 {
		return "", nil, ErrNotAUrCommand
	}
	entry := urCommandTools[best]
	return entry.tool, words[len(entry.words):], nil
}

func equalWords(a []string, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// The answers of the ur tool.
const (
	UrAnswerOk              = "ok"
	UrAnswerApprovalPending = "approval_pending"
	UrAnswerRefused         = "refused"
)

// The ur tool's result. Output is the command's, untrusted, as DESIGN-COMPUTE
// §15.2 treats every result.
type UrResult struct {
	Answer     string `json:"answer"`
	Tool       string `json:"tool,omitempty"`
	Tier       Tier   `json:"tier,omitempty"`
	Output     string `json:"output,omitempty"`
	Untrusted  bool   `json:"untrusted"`
	ApprovalId string `json:"approval_id,omitempty"`
	Message    string `json:"message,omitempty"`
}

// The ur tool.
type UrTool struct {
	Tiers     CatalogTiers
	Runner    UrRunner
	Approvals ApprovalGate
}

// Runs one ur command at its tool's tier: an outward one through the
// approval gate first.
func (self *UrTool) Call(ctx context.Context, session *Session, command string) (*UrResult, error) {
	tool, args, err := MapUrCommand(command)
	if err != nil {
		return &UrResult{Answer: UrAnswerRefused, Untrusted: true, Message: err.Error()}, nil
	}
	tier, ok := self.Tiers.Tier(tool)
	if !ok {
		return &UrResult{Answer: UrAnswerRefused, Tool: tool, Untrusted: true, Message: "the catalog does not serve " + tool + " here"}, nil
	}
	if tier == TierOutward {
		approvalId, err := self.Approvals.Request(ctx, session, tool, args)
		if err != nil {
			return nil, err
		}
		if approvalId != "" {
			return &UrResult{
				Answer:     UrAnswerApprovalPending,
				Tool:       tool,
				Tier:       tier,
				Untrusted:  true,
				ApprovalId: approvalId,
				Message:    "the action waits for its approval, as " + tool + " does",
			}, nil
		}
	}
	output, err := self.Runner.Run(ctx, session, tool, args)
	if err != nil {
		return nil, err
	}
	return &UrResult{Answer: UrAnswerOk, Tool: tool, Tier: tier, Output: output, Untrusted: true}, nil
}
