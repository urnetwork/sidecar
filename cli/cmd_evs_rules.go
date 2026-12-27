// ur evs rules (DESIGN-DETAILS 16.2; owner decisions 1593 and 1595): who may change files in which folders of a repo,
// shown from what this device holds, or a next set of rules filed as RepoPrefixRules through this device's act once the
// person confirms on /dev/tty, never through MCP:
//
//	ur evs rules <repo_id> show [--history]                the rules in force, and how each branch stands to the newest
//	                                                       ones: held, not held yet, deleted and held once it is made
//	                                                       again, a tag, or stopped here; --history adds each set's
//	                                                       position, signer and state
//	ur evs rules <repo_id> limit <subject> <path>...      the subject may change files only there
//	ur evs rules <repo_id> allow <subject> <path>...      and there too, beside what its rule has already
//	ur evs rules <repo_id> free <subject>                 without a rule of its own
//	ur evs rules <repo_id> others (on|off)                whether whoever nothing names changes files everywhere
//	ur evs rules <repo_id> roles                          each role's people as they are now
//	ur evs rules <repo_id> set <file> [--as-written]      the file's rules, JSON (below)
//	ur evs rules <repo_id> lift                           no rules
//	ur evs rules <repo_id> reset <branch>                 a branch that a push against the rules stopped is as it was
//	                                                       before that push (evs_git_reset.go)
//
// Reading is never limited: whoever has access to the repo reads all of it, which each question says.
//
// Every filing but --as-written writes each standing admin of the repo in with every path, which the filer does
// (AclPrefixRulesFiler, QD-792); --as-written files the file's rules alone, and the answer names each admin it leaves
// unable to write. A subject is user:<email>, member:<id>, sidecar:<id>, tag:<name>, a role as group:<name> or
// autogroup:owner, admin or auditor, or autogroup:sidecar, member, tagged or ephemeral. A path is its raw names joined by
// /, and / alone is every path. Once the set is filed the daemon sends its pin push to each shared ref
// (EvsClient.PinPushRules).
//
// set's file is JSON, a path left out or "/" for every path, and others as it is now where it is left out:
//
//	{"rules": [{"subject": "tag:ci", "path": "agents/build"}, {"subject": "user:ops@example.com"}], "others": true}
//
// Paths and subjects are the person's own and go only between ur and its daemon on this device (I-13).

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur evs rules calls.
const (
	urMethodEvsRulesShow     = "evs.rules.show"
	urMethodEvsRulesSubjects = "evs.rules.subjects"
	urMethodEvsRulesFile     = "evs.rules.file"
	urMethodEvsRulesReset    = "evs.rules.reset"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsRulesMethods)
}

// What the rules methods act on: the Sidecar and the evs client of the network a call names (namedSidecar).
type urEvsRulesTarget interface {
	evsClientOf(network string) (*sidecar.EvsClient, error)
	prefixRulesSidecar(network string) (*sidecar.Sidecar, error)
	// The person's key, for a network that asks for it.
	presenceCheck(ctx context.Context, running *sidecar.Sidecar) sidecar.SidecarPresenceCheck
}

func (self *urDaemonNetwork) prefixRulesSidecar(network string) (*sidecar.Sidecar, error) {
	return self.namedSidecar(network)
}

// One rule as set's file and the file method carry it.
type urEvsRuleJson struct {
	Subject string `json:"subject"`
	// Raw names joined by /; empty or "/" for every path.
	Path string `json:"path,omitempty"`
}

type urEvsRulesJson struct {
	Rules []*urEvsRuleJson `json:"rules"`
	// Whoever no rule names changes files everywhere; nil leaves it as it is.
	Others *bool `json:"others,omitempty"`
}

// What the subjects' check answers: why each refused one names nobody, and the newest rules' position, which the filing
// is built on.
type urEvsRulesSubjectsReply struct {
	Lines []string `json:"lines"`
	At    uint64   `json:"at"`
}

// What the rules methods ask.
type urEvsRulesParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	RepoId  string `json:"repo_id"`
	History bool   `json:"history,omitempty"`
	// allow, limit, free, others, roles, set or lift
	Change    string           `json:"change,omitempty"`
	Subject   string           `json:"subject,omitempty"`
	Paths     []string         `json:"paths,omitempty"`
	Rules     []*urEvsRuleJson `json:"rules,omitempty"`
	AsWritten bool             `json:"as_written,omitempty"`
	// others', and set's where the file says it
	Others *bool `json:"others,omitempty"`
	// The position of the rules that the person was asked over: a set filed since refuses the filing.
	SawAt *uint64 `json:"saw_at,omitempty"`
	// reset's
	Branch string `json:"branch,omitempty"`
	// evs.rules.subjects': each subject to read against the head before anything is asked
	Subjects []string `json:"subjects,omitempty"`
}

// A path's raw names as a rule carries them: none for "/" or "", which is every path.
func urEvsRulePath(path string) ([][]byte, error) {
	if path == "" || path == "/" {
		return nil, nil
	}
	names := [][]byte{}
	for _, name := range strings.Split(path, "/") {
		if name == "" || name == "." || name == ".." || strings.ContainsRune(name, 0) {
			return nil, fmt.Errorf("a path's names are not empty, not . or .., and hold no NUL: %q", path)
		}
		names = append(names, []byte(name))
	}
	return names, nil
}

// A rule's path as show prints it.
func urEvsRulePathText(path [][]byte) string {
	if len(path) == 0 {
		return "every path"
	}
	names := make([]string, 0, len(path))
	for _, name := range path {
		names = append(names, string(name))
	}
	return strings.Join(names, "/") + "/"
}

// A ref as the lines name it.
func urEvsRefText(ref *sidecar.EvsPrefixRef) string {
	if len(ref.Name) == 0 {
		return "ref " + ref.RefId.String()
	}
	return string(ref.Name)
}

// What a binding says, as show and a filing print it.
func urEvsBindingText(ref *sidecar.EvsPrefixRef) string {
	switch ref.Binding {
	case sidecar.EvsPrefixBound:
		if ref.PushId != nil {
			return fmt.Sprintf("bound by its pin push at version %d", ref.Version)
		}
		return fmt.Sprintf("bound (its head's pin is %d)", ref.PinVersion)
	case sidecar.EvsPrefixUnbound:
		return fmt.Sprintf("not bound yet (its head's pin is %d): the filer's pin push or any honest push binds it", ref.PinVersion)
	case sidecar.EvsPrefixDeleted:
		return "deleted, held at re-creation"
	case sidecar.EvsPrefixTag:
		return "a tag: it holds no file and takes no pin push"
	case sidecar.EvsPrefixStopped:
		return "stopped on this device: its recovery binds it"
	case sidecar.EvsPrefixFailed:
		return "its pin push failed (" + ref.Err + "); the journal sends it again"
	case sidecar.EvsPrefixWaiting:
		return "waits for this device's log to hold the set; the journal sends its pin push"
	}
	return string(ref.Binding)
}

// What no rule changes, said wherever one is shown or made.
const urEvsRulesReadLine = "everybody with access can still read all of the repo"

// show's lines, each subject printed by subjectText.
func urEvsRulesStatusLines(status *sidecar.EvsPrefixRulesStatus, history bool, subjectText func(sidecar.Id) string) []string {
	if len(status.Sets) == 0 {
		return []string{fmt.Sprintf("repo %s has no rules for folders: whoever may change files changes them everywhere", status.RepoId)}
	}
	lines := []string{}
	switch {
	case status.Unread != nil && status.Unread.State == sidecar.AclPrefixSetNewer:
		lines = append(lines, fmt.Sprintf("the set at position %d is a later release's: this device shows what it accepted before and writes nothing to the repo until it is updated", status.Unread.At))
	case status.Unread != nil:
		lines = append(lines, fmt.Sprintf("the set at position %d is pending on this device: it shows what it accepted before and writes nothing to the repo until it opens the set", status.Unread.At))
	case status.InForce == nil:
		lines = append(lines, fmt.Sprintf("no set is in force at this device's position %d: whoever may change files changes them everywhere", status.PinVersion))
	default:
		lines = append(lines, fmt.Sprintf("the set in force at position %d, filed by %s:", status.InForce.At, subjectText(status.InForce.Signer)))
		for _, rule := range status.InForce.Rules {
			subject, _ := sidecar.IdFromBytes(rule.GetSubject())
			lines = append(lines, fmt.Sprintf("  %-40s %s", subjectText(subject), urEvsRulePathText(rule.GetPath())))
		}
		for _, role := range status.InForce.Roles {
			subject, _ := sidecar.IdFromBytes(role.GetRole())
			for _, path := range role.GetPaths() {
				lines = append(lines, fmt.Sprintf("  %-40s %s", fmt.Sprintf("%s (%d people)", subjectText(subject), len(role.GetMemberIds())), urEvsRulePathText(path.GetPath())))
			}
		}
		others := "nothing"
		if status.InForce.OthersWrite {
			others = "every path"
		}
		lines = append(lines, fmt.Sprintf("  %-40s %s", "everybody else", others), urEvsRulesReadLine)
	}
	if history {
		lines = append(lines, "sets:")
		for _, set := range status.Sets {
			state := set.State.String()
			if set.State == sidecar.AclPrefixSetVoid {
				state += " (" + set.VoidCause.String() + ")"
			}
			if status.InForce != nil && set.At == status.InForce.At {
				state += ", in force"
			}
			lines = append(lines, fmt.Sprintf("  at %d  %s  %s", set.At, subjectText(set.Signer), state))
		}
	}
	if 0 < len(status.Refs) {
		lines = append(lines, fmt.Sprintf("refs against the newest set, at position %d:", status.NewestAt))
		for _, ref := range status.Refs {
			lines = append(lines, fmt.Sprintf("  %-24s %s", urEvsRefText(ref), urEvsBindingText(ref)))
		}
	}
	return lines
}

// A filing's lines.
func urEvsRulesFilingLines(filing *sidecar.EvsPrefixRulesFiling, subjectText func(sidecar.Id) string) []string {
	lines := []string{fmt.Sprintf("filed the set at position %d, %d rule(s)", filing.Filed.Pin.GetVersion(), len(filing.Filed.Set.GetRules())+len(filing.Filed.Set.GetRoles()))}
	for _, adminId := range filing.Filed.UnnamedAdmins {
		lines = append(lines, fmt.Sprintf("the set names no rule for the repo's admin %s, which writes nothing while it is in force", subjectText(adminId)))
	}
	for _, ref := range filing.Refs {
		lines = append(lines, fmt.Sprintf("  %-24s %s", urEvsRefText(ref), urEvsBindingText(ref)))
	}
	return lines
}

// Each subject read against the head, a refused one's reason in its place.
func urEvsRulesSubjectRefusals(running *sidecar.Sidecar, subjects []string) []string {
	refusals := []string{}
	for _, subject := range subjects {
		if _, err := running.PrefixRuleSubject(subject); err != nil {
			refusals = append(refusals, fmt.Sprintf("%s: %s", subject, err))
		}
	}
	return refusals
}

// Whether a subject's text names a role, whose people the filer writes in.
func urEvsRulesRole(subject string) bool {
	switch subject {
	case "autogroup:owner", "autogroup:admin", "autogroup:auditor":
		return true
	}
	return strings.HasPrefix(subject, "group:")
}

// The request params ask for, each subject read against the head. othersWrite is what holds for whoever nothing names now.
func urEvsRulesRequest(running *sidecar.Sidecar, repoId sidecar.Id, params *urEvsRulesParams, othersWrite bool) (*sidecar.AclPrefixRulesRequest, error) {
	request := &sidecar.AclPrefixRulesRequest{RepoId: repoId, AsWritten: params.AsWritten, SawAt: params.SawAt, OthersWrite: othersWrite}
	if params.Others != nil {
		request.OthersWrite = *params.Others
	}
	var err error
	switch params.Change {
	case "allow", "limit":
		request.Change = sidecar.AclPrefixRulesAllow
		if params.Change == "limit" {
			request.Change = sidecar.AclPrefixRulesLimit
		}
		if request.Subject, err = running.PrefixRuleSubject(params.Subject); err != nil {
			return nil, err
		}
		for _, path := range params.Paths {
			names, err := urEvsRulePath(path)
			if err != nil {
				return nil, err
			}
			request.Paths = append(request.Paths, names)
		}
		if len(request.Paths) == 0 {
			return nil, fmt.Errorf("%s takes at least one path, / for every path", params.Change)
		}
	case "free":
		request.Change = sidecar.AclPrefixRulesFree
		if request.Subject, err = running.PrefixRuleSubject(params.Subject); err != nil {
			return nil, err
		}
	case "others":
		request.Change = sidecar.AclPrefixRulesOthers
		if params.Others == nil {
			return nil, errors.New("others takes on or off")
		}
	case "roles":
		request.Change = sidecar.AclPrefixRulesRoles
	case "set":
		request.Change = sidecar.AclPrefixRulesSet
		for _, rule := range params.Rules {
			if rule == nil {
				return nil, errors.New("an empty rule")
			}
			id, err := running.PrefixRuleSubject(rule.Subject)
			if err != nil {
				return nil, err
			}
			names, err := urEvsRulePath(rule.Path)
			if err != nil {
				return nil, err
			}
			if !urEvsRulesRole(rule.Subject) {
				request.Rules = append(request.Rules, &protocol.PrefixRule{Subject: id.Bytes(), Path: names, Action: protocol.PrefixAction_PREFIX_ACTION_WRITE})
				continue
			}
			i := slices.IndexFunc(request.Roles, func(role *protocol.PrefixRole) bool { return bytes.Equal(role.GetRole(), id[:]) })
			if i < 0 {
				i, request.Roles = len(request.Roles), append(request.Roles, &protocol.PrefixRole{Role: id.Bytes()})
			}
			request.Roles[i].Paths = append(request.Roles[i].Paths, &protocol.PrefixRolePath{Path: names})
		}
	case "lift":
		request.Change = sidecar.AclPrefixRulesLift
	default:
		return nil, fmt.Errorf("no such change %q", params.Change)
	}
	return request, nil
}

// The rules methods over target, when it hosts a Sidecar: show and the subjects' check read; the filing and the reset of a
// branch are Confirm ones, so nothing but a control call a person confirmed does either.
func urEvsRulesMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	rules, ok := target.(urEvsRulesTarget)
	if !ok {
		return nil
	}
	of := func(call *sidecar.DaemonCall) (*urEvsRulesParams, *sidecar.Sidecar, *sidecar.EvsClient, sidecar.Id, error) {
		params := &urEvsRulesParams{}
		if err := decodeUrParams(call, params); err != nil {
			return nil, nil, nil, sidecar.Id{}, err
		}
		repoId, err := sidecar.ParseId(params.RepoId)
		if err != nil {
			return nil, nil, nil, sidecar.Id{}, errors.New("no repo id")
		}
		running, err := rules.prefixRulesSidecar(params.Network)
		if err != nil {
			return nil, nil, nil, sidecar.Id{}, err
		}
		client, err := rules.evsClientOf(params.Network)
		if err != nil {
			return nil, nil, nil, sidecar.Id{}, err
		}
		return params, running, client, repoId, nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodEvsRulesShow,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, running, client, repoId, err := of(call)
				if err != nil {
					return nil, err
				}
				status, err := client.PrefixRulesStatus(ctx, repoId)
				if err != nil {
					return nil, err
				}
				return &urEvsRepoReply{Lines: urEvsRulesStatusLines(status, params.History, running.PrefixRuleSubjectText)}, nil
			},
		},
		{
			Name: urMethodEvsRulesSubjects,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, running, client, repoId, err := of(call)
				if err != nil {
					return nil, err
				}
				status, err := client.PrefixRulesHeld(ctx, repoId)
				if err != nil {
					return nil, err
				}
				return &urEvsRulesSubjectsReply{Lines: urEvsRulesSubjectRefusals(running, params.Subjects), At: status.NewestAt}, nil
			},
		},
		{
			Name:    urMethodEvsRulesFile,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, running, client, repoId, err := of(call)
				if err != nil {
					return nil, err
				}
				status, err := client.PrefixRulesHeld(ctx, repoId)
				if err != nil {
					return nil, err
				}
				request, err := urEvsRulesRequest(running, repoId, params, status.InForce == nil || status.InForce.OthersWrite)
				if err != nil {
					return nil, err
				}
				filing, err := running.FilePrefixRules(ctx, client, request, sidecar.SidecarActConfirmed, rules.presenceCheck(ctx, running))
				if err != nil {
					return nil, err
				}
				return &urEvsRepoReply{Lines: urEvsRulesFilingLines(filing, running.PrefixRuleSubjectText)}, nil
			},
		},
		{
			Name:    urMethodEvsRulesReset,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params, running, client, repoId, err := of(call)
				if err != nil {
					return nil, err
				}
				if params.Branch == "" {
					return nil, errors.New("no branch")
				}
				refId, err := client.Repo(repoId).RefIdOf(ctx, []byte(params.Branch))
				if err != nil {
					return nil, err
				}
				result, err := running.ResetRepoBranch(ctx, repoId, refId, call.Confirmed)
				if err != nil {
					return nil, err
				}
				line := "no push against the rules stops it, or it was made by one and is gone"
				if result.Tip != nil {
					line = "it is at " + result.Tip.String() + " again"
				}
				return &urEvsRepoReply{Lines: []string{params.Branch + ": " + line}}, nil
			},
		},
	}
}

// Runs ur evs rules: show prints the daemon's lines; a filing reads its subjects against the head, asks on the
// terminal, then files.
func runUrEvsRules(ctx context.Context, cli *urCli, options docopt.Opts) error {
	params := &urEvsRulesParams{Network: urOptionString(options, "--network"), RepoId: urOptionString(options, "<repo_id>")}
	if _, err := sidecar.ParseId(params.RepoId); err != nil {
		return fmt.Errorf("%q is no repo id", params.RepoId)
	}
	printLines := func(reply *urEvsRepoReply) {
		for _, line := range reply.Lines {
			cli.printf("%s\n", line)
		}
	}
	if urOptionBool(options, "show") {
		params.History = urOptionBool(options, "--history")
		reply := &urEvsRepoReply{}
		if err := cli.callDaemon(ctx, urMethodEvsRulesShow, params, false, reply); err != nil {
			return err
		}
		printLines(reply)
		return nil
	}
	if urOptionBool(options, "reset") {
		params.Branch = urOptionString(options, "<branch>")
		confirmed, err := confirmOnTty(cli, fmt.Sprintf("set %s of %s back to what it was before the push that the rules refuse? Everything pushed after it is gone from the branch", params.Branch, params.RepoId))
		if err != nil {
			return err
		}
		if !confirmed {
			cli.printf("nothing changed\n")
			return nil
		}
		reply := &urEvsRepoReply{}
		if err := cli.callDaemon(ctx, urMethodEvsRulesReset, params, true, reply); err != nil {
			return err
		}
		printLines(reply)
		return nil
	}
	question := ""
	switch {
	case urOptionBool(options, "allow"), urOptionBool(options, "limit"):
		params.Change, params.Subject = "allow", urOptionString(options, "<subject>")
		params.Paths = urOptionStrings(options, "<path>")
		question = fmt.Sprintf("let %s change files under %s in %s too, beside what its rule has?", params.Subject, strings.Join(params.Paths, ", "), params.RepoId)
		if urOptionBool(options, "limit") {
			params.Change = "limit"
			question = fmt.Sprintf("let %s change files only under %s in %s?", params.Subject, strings.Join(params.Paths, ", "), params.RepoId)
		}
		if len(params.Paths) == 0 {
			return fmt.Errorf("ur evs rules %s takes at least one path, / for every path", params.Change)
		}
		params.Subjects = []string{params.Subject}
	case urOptionBool(options, "free"):
		params.Change, params.Subject = "free", urOptionString(options, "<subject>")
		params.Subjects = []string{params.Subject}
		question = fmt.Sprintf("take the rule of %s in %s away, so that it is held as whoever has none?", params.Subject, params.RepoId)
	case urOptionBool(options, "others"):
		on := urOptionBool(options, "on")
		params.Change, params.Others = "others", &on
		question = fmt.Sprintf("stop whoever has no rule in %s from changing any files?", params.RepoId)
		if on {
			question = fmt.Sprintf("let whoever has no rule in %s change files everywhere?", params.RepoId)
		}
	case urOptionBool(options, "roles"):
		params.Change = "roles"
		question = fmt.Sprintf("take the people that each role of %s's rules has now?", params.RepoId)
	case urOptionBool(options, "set"):
		params.Change, params.AsWritten = "set", urOptionBool(options, "--as-written")
		data, err := os.ReadFile(urOptionString(options, "<file>"))
		if err != nil {
			return err
		}
		parsed := &urEvsRulesJson{}
		if err := json.Unmarshal(data, parsed); err != nil {
			return fmt.Errorf("the rules do not parse: %w", err)
		}
		params.Rules, params.Others = parsed.Rules, parsed.Others
		for _, rule := range parsed.Rules {
			if rule == nil {
				return errors.New("an empty rule")
			}
			if _, err := urEvsRulePath(rule.Path); err != nil {
				return err
			}
			params.Subjects = append(params.Subjects, rule.Subject)
		}
		question = fmt.Sprintf("replace %s's rules for folders with %d rule(s), the repo's admins written in?", params.RepoId, len(parsed.Rules))
		if params.AsWritten {
			question = fmt.Sprintf("replace %s's rules for folders with exactly these %d rule(s), no admin written in?", params.RepoId, len(parsed.Rules))
		}
	case urOptionBool(options, "lift"):
		params.Change = "lift"
		question = fmt.Sprintf("take all rules of %s away, so that whoever may change files changes them everywhere?", params.RepoId)
	default:
		return errors.New("ur evs rules takes show, limit, allow, free, others, roles, set, lift or reset")
	}
	// the subjects read against the head before anything is asked, so no question is put for a filing that is refused; the
	// filing is built on the rules of now
	refusals := &urEvsRulesSubjectsReply{}
	if err := cli.callDaemon(ctx, urMethodEvsRulesSubjects, params, false, refusals); err != nil {
		return err
	}
	if 0 < len(refusals.Lines) {
		printLines(&urEvsRepoReply{Lines: refusals.Lines})
		return errors.New("nothing was filed")
	}
	params.SawAt = &refusals.At
	if params.Change != "lift" {
		cli.printf("%s\n", urEvsRulesReadLine)
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urEvsRepoReply{}
	if err := cli.callDaemon(ctx, urMethodEvsRulesFile, params, true, reply); err != nil {
		return err
	}
	printLines(reply)
	return nil
}
