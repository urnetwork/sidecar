//go:build !js && !ios && !android && !sdk_mobile_bind

// ur install-harness's mail and calendar ask (DESIGN-COMPUTE §23.5, R-MAILCAL-3; MAILCAL-M13-11): a harness that calls
// its own model outside the gateway reads, through MCP's mail_list, mail_read and calendar_list, mail and calendar
// events that its model's provider then reads in plaintext, since no harness's own model runs in a TEE this device
// verified (label none). So the install names that model and its label and asks once whether the harness may read
// mail and calendars; on no, its MCP entry leaves those three tools out.
//
//	when      a harness whose model calls do not pass the gateway by default: every install but a user install whose
//	          gateway is the harness's default (--gateway --default, or the default an earlier user install of this ur
//	          under the same home sealed, which it carries), whose model calls the router checks against the model's
//	          disclosure at every call (§23.5). A project install asks whatever the user install's default (QD-1529):
//	          a project's files are committed and also run where this device's gateway is not, a cloud session's
//	          among them, so its sessions never reliably pass it. ur uninstall-harness, which takes the default away,
//	          asks where the seal holds no answer (harness_install_gateway.go's mail ask row; QD-1528)
//	once      the answer is a template input, sealed with the harness's entry (harness_hash.go's mail_ask): an
//	          install of the same entry, the same harness, scope, home and ur, carries it and asks nothing, so it is
//	          asked again only at a new install. A seal that predates the ask holds none, so the next install asks
//	entries   Claude Code: a deny rule for each tool, mcp__ur__<tool>, in permissions.deny beside ur's ask rules, which
//	          Claude Code holds every call of the tool to before it reaches ur (harness_install_claude.go); Codex:
//	          disabled_tools in [mcp_servers.ur], which Codex leaves out of the server's tools
//	          (harness_install_codex.go). Both are readings MCP-M3-28's conformance run pins. Those three deny rules are
//	          ur's, added on no and removed on yes; every other deny rule is the person's and stays. The seal holds the
//	          entries, so an edit that takes one out reads as a changed config, which taints the harness's runs
//	cursor    Cursor's settings name no tool of a server to leave out, so a no installs nothing there
//	          (ErrHarnessMailWithheld): ur is installed in Cursor only where it may read mail and calendars
//
// What the leave-out does not reach, raised as mailcal-m13-11-mail-withheld-daemon-refusal: the ur://mail resources
// serve the same messages to a harness that reads MCP resources, and an evs tool reads a mailbox's message families until
// MAILCAL-M13-08's guard row refuses them; the daemon refuses neither to a harness whose install withheld mail.

package mcp

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The person's answer to the ask, as the seal keeps it: identifiers.
type McpHarnessMailAnswer string

const (
	// Not asked: the harness's model calls pass the gateway, or no install of this entry has asked yet.
	McpHarnessMailUnasked McpHarnessMailAnswer = ""
	// The harness may read mail and calendars through ur.
	McpHarnessMailAllow McpHarnessMailAnswer = "allow"
	// Its MCP entry leaves out the tools that read them (McpHarnessMailTools).
	McpHarnessMailWithhold McpHarnessMailAnswer = "withhold"
)

// A no for a harness whose settings cannot leave the tools out: nothing is installed.
var ErrHarnessMailWithheld = errors.New("this harness's settings cannot leave ur's mail and calendar tools out, so ur is installed in it only where it may read mail and calendars")

// The tools a harness's MCP entry leaves out on no, sorted: the ones that read mail and calendars (§23.5).
func McpHarnessMailTools() []string {
	return []string{sidecar.CalendarToolList, "mail_list", "mail_read"}
}

// A harness's own model as the ask names it: whose it is, and whether the harness's settings can leave tools out.
type harnessOwnModel struct {
	name      string
	provider  string
	leavesOut bool
}

// The harnesses' own models.
var harnessOwnModels = map[string]*harnessOwnModel{
	claudeHookHarness: {name: "Claude Code", provider: "Anthropic's", leavesOut: true},
	codexHookHarness:  {name: "Codex", provider: "OpenAI's, or the provider its own settings name", leavesOut: true},
	cursorHookHarness: {name: "Cursor", provider: "one of Cursor's cloud", leavesOut: false},
}

// The ask for one install (see the file header).
type McpHarnessMailAsk struct {
	Harness string
	// The harness's name as a person reads it.
	Name string
	// Whose model it calls by itself.
	Provider string
	// The model's label (§4.3): none, since no harness's own model runs in a TEE this device verified.
	Label sidecar.ComputeLabel
	// Whether its settings can leave the tools out; where they cannot, a no installs nothing.
	LeavesOut bool
}

// The question, asked on /dev/tty: the model, its label, where the mail goes, and what a no does.
func (self *McpHarnessMailAsk) Question() string {
	question := fmt.Sprintf("%s calls its own model, %s, outside the ur gateway: label %s, no TEE, so the mail and calendar "+
		"events it reads through ur reach that model's provider in plaintext, kept as its terms say. ", self.Name, self.Provider,
		self.Label)
	if self.LeavesOut {
		question += "On no, its MCP entry leaves out mail_list, mail_read and calendar_list. "
	} else {
		question += fmt.Sprintf("%s's settings cannot leave ur's tools out, so on no nothing is installed. ", self.Name)
	}
	return question + fmt.Sprintf("Asked once. May %s read your mail and calendars through ur?", self.Name)
}

// The ask an install makes, nil where it makes none: the harness's model calls pass the gateway by default, or an
// earlier install of this entry sealed an answer, which stands (see the file header).
func HarnessMailAskOf(args *HarnessInstallArgs) (*McpHarnessMailAsk, error) {
	model, ok := harnessOwnModels[args.Harness]
	if _, installs := harnessInstallAdapters[args.Harness]; !ok || !installs {
		return nil, fmt.Errorf("%w: %q", ErrHarnessUnknown, args.Harness)
	}
	if harnessSealedMailAnswer(args) != McpHarnessMailUnasked || harnessInstallGatewayDefault(args) {
		return nil, nil
	}
	return &McpHarnessMailAsk{Harness: args.Harness, Name: model.name, Provider: model.provider, Label: sidecar.ComputeLabelNone,
		LeavesOut: model.leavesOut}, nil
}

// The answer an earlier install of args' entry sealed: the same harness and scope, the same home, by the same ur;
// unasked where there is none, it does not read, or it names another.
func harnessSealedMailAnswer(args *HarnessInstallArgs) McpHarnessMailAnswer {
	if args.StateDirectory == "" {
		return McpHarnessMailUnasked
	}
	path := (&HarnessSeal{Harness: args.Harness, ProjectDirectory: args.ProjectDirectory}).path(args.StateDirectory)
	seal, err := readHarnessSeal(path, args.Ingest.HarnessConfigByteCount)
	if err != nil || seal.Harness != args.Harness || seal.ProjectDirectory != args.ProjectDirectory || seal.UrPath != args.UrPath ||
		(args.ProjectDirectory == "" && seal.Home != args.Home) {
		return McpHarnessMailUnasked
	}
	return seal.MailAsk
}

// Whether the harness's model calls pass the gateway by default: the gateway this user install makes its default, or
// the default an earlier user install of this ur under the same home sealed, which this one carries
// (checkHarnessInstallGateway). Never a project install's (QD-1529; the file header's when row).
func harnessInstallGatewayDefault(args *HarnessInstallArgs) bool {
	if args.ProjectDirectory != "" {
		return false
	}
	if args.Gateway != nil {
		return args.Gateway.Default
	}
	if args.StateDirectory == "" {
		return false
	}
	seal, err := readHarnessSeal(filepath.Join(args.StateDirectory, harnessSealDirectoryName, args.Harness+".json"),
		args.Ingest.HarnessConfigByteCount)
	return err == nil && seal.ProjectDirectory == "" && seal.UrPath == args.UrPath && seal.Home == args.Home &&
		seal.Gateway != nil && seal.Gateway.Default
}

// The answer an install's template holds: args.Mail where the caller asked, else the one an earlier install of this
// entry sealed. A no is refused for a harness whose settings cannot leave the tools out.
func harnessInstallMailAnswer(args *HarnessInstallArgs) (McpHarnessMailAnswer, error) {
	answer := args.Mail
	if answer == McpHarnessMailUnasked {
		answer = harnessSealedMailAnswer(args)
	}
	switch answer {
	case McpHarnessMailUnasked, McpHarnessMailAllow:
		return answer, nil
	case McpHarnessMailWithhold:
		if model, ok := harnessOwnModels[args.Harness]; !ok || !model.leavesOut {
			return "", ErrHarnessMailWithheld
		}
		return answer, nil
	}
	return "", fmt.Errorf("%w: the mail answer %q", ErrHarnessConfig, answer)
}

// The tools the template's MCP entry leaves out, sorted; none unless the answer withholds.
func (self *harnessTemplate) mailWithheld() []string {
	if self.mailAnswer != McpHarnessMailWithhold {
		return nil
	}
	return McpHarnessMailTools()
}

// Claude Code's deny rules the template writes, sorted: one per tool its MCP entry leaves out.
func claudeMailDenyRules(template *harnessTemplate) []string {
	rules := []string{}
	for _, tool := range template.mailWithheld() {
		rules = append(rules, claudeAskRule(tool))
	}
	return rules
}

// Whether a deny rule is one of ur's mail rules, which the install adds and removes; every other is the person's.
func claudeMailDenyRule(rule string) bool {
	for _, tool := range McpHarnessMailTools() {
		if rule == claudeAskRule(tool) {
			return true
		}
	}
	return false
}

// The next edit of permissions.deny: one of ur's mail rules the template has not, or has once already, removed; then
// the template's missing ones added. Nothing where the template withholds nothing and the file holds none of them.
func (self *harnessHooksFile) nextDenyEdit(content []byte, root *harnessJsonNode, template *harnessTemplate) (*harnessEdit, error) {
	rules := claudeMailDenyRules(template)
	permissions, err := root.member("permissions")
	if err != nil {
		return nil, err
	}
	if permissions == nil {
		if len(rules) == 0 {
			return nil, nil
		}
		return harnessJsonAddMember(content, root, "permissions", map[string]any{"deny": rules})
	}
	if permissions.value.kind != harnessJsonObject {
		return nil, harnessConfigError("permissions is no object")
	}
	deny, err := permissions.value.member("deny")
	if err != nil {
		return nil, err
	}
	if deny == nil {
		if len(rules) == 0 {
			return nil, nil
		}
		return harnessJsonAddMember(content, permissions.value, "deny", rules)
	}
	if deny.value.kind != harnessJsonArray {
		return nil, harnessConfigError("permissions.deny is no list")
	}
	seen := map[string]bool{}
	for index, element := range deny.value.elements {
		if element.kind != harnessJsonString || !claudeMailDenyRule(element.text) {
			continue
		}
		if !slices.Contains(rules, element.text) || seen[element.text] {
			return harnessJsonRemoveElement(content, deny.value, index), nil
		}
		seen[element.text] = true
	}
	missing := []any{}
	for _, rule := range rules {
		if !seen[rule] {
			missing = append(missing, rule)
		}
	}
	if 0 < len(missing) {
		return harnessJsonAddElements(content, deny.value, missing)
	}
	return nil, nil
}

// ur's mail rules content's permissions.deny holds, sorted, as the seal reads them.
func claudeMailDenyFound(root *harnessJsonNode) []any {
	found := []string{}
	if deny := root.get("permissions").get("deny"); deny != nil && deny.kind == harnessJsonArray {
		for _, element := range deny.elements {
			if element.kind == harnessJsonString && claudeMailDenyRule(element.text) {
				found = append(found, element.text)
			}
		}
	}
	slices.Sort(found)
	rules := []any{}
	for _, rule := range found {
		rules = append(rules, rule)
	}
	return rules
}
