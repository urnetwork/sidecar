// ur acl show: who may do what in a Team, by the rules in force, with the ids by which ur acl rule names a rule
// (DESIGN.md §8.4 to §8.8, DESIGN-UI TM6). With --file it's the policy file itself, byte for byte, for a person who edits
// it and saves it by ur acl push; where none is saved yet it's the document that says what holds without one. On a terminal the file is cleaned of what a terminal would act on, since its comments
// are other people's text; a file or a pipe gets it exact.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMethodAclSource = "acl.source"

type urAclSourceParams struct {
	Network string `json:"network,omitempty"`
}

type urAclSourceReply struct {
	Source string `json:"source"`
	// The config version Source is of, 0 from a daemon of before it was said.
	ConfigVersion uint64 `json:"config_version,omitempty"`
}

var _ = registerUrAclPart(&urAclPart{
	word: "show",
	usage: []string{
		"  ur acl show [--file] [--network=<network>]",
	},
	run: runUrAclShow,
})

func runUrAclShow(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	if urOptionBool(options, "--file") {
		reply := &urAclSourceReply{}
		err := cli.callDaemon(ctx, urMethodAclSource, &urAclSourceParams{Network: network}, false, reply)
		if err != nil && strings.Contains(err.Error(), sidecar.ErrAclPolicyEditNoDocument.Error()) {
			return runUrAclShowDocument(ctx, cli, network)
		}
		if err != nil {
			return urAclEditError(err)
		}
		if reply.ConfigVersion != 0 {
			cli.saidAclSaved(reply.ConfigVersion)
		}
		cli.printAclSource(reply.Source)
		return nil
	}
	access, err := cli.teamAccess(ctx, network)
	if err != nil {
		return err
	}
	for _, line := range urAclShowLines(access) {
		cli.printf("%s\n", sidecar.ApprovalPrintable(line))
	}
	return nil
}

// Says beside the file, which goes to stdout alone, that the network saved it, in which config version, and how a person
// saves the next.
func (self *urCli) saidAclSaved(configVersion uint64) {
	fmt.Fprintf(self.stderr, "ur acl show: the network's policy, config version %d; edit it and save it with ur acl push <file>\n", configVersion)
}

func urAclShowLines(access *sidecar.TeamAccess) []string {
	lines := []string{}
	say := func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	names := newUrTeamNames(access, nil)
	switch {
	case !access.HasDocument:
		say("This network has no access rules of its own, so each person's devices reach everything.")
		say("To begin with a team's first rules: ur acl start")
	case access.Saved != nil && access.Saved.MemberId != nil:
		say("Saved %s by %s, as version %d", urAclTimeText(access.Saved.TimeMs), names.member(*access.Saved.MemberId), access.ConfigVersion)
	case access.Saved != nil:
		say("Saved %s by %s, as version %d", urAclTimeText(access.Saved.TimeMs), names.device(access.Saved.SidecarId), access.ConfigVersion)
	}
	for _, list := range []struct {
		kind    string
		heading string
	}{{kind: sidecar.TeamAccessRuleGrant, heading: "Rules:"}, {kind: sidecar.TeamAccessRuleRequest, heading: "Rules for asking:"}} {
		heading := list.heading
		for _, rule := range access.Rules {
			if rule == nil || rule.Kind != list.kind {
				continue
			}
			if heading != "" {
				say("%s", heading)
				heading = ""
			}
			lines = append(lines, urAclRuleLines(rule, access.HasDocument)...)
		}
	}
	for _, kind := range []struct {
		kind    string
		heading string
	}{{kind: sidecar.TeamAccessRoleBuiltIn, heading: "Roles:"}, {kind: sidecar.TeamAccessRoleOwn, heading: "Roles of your own:"},
		{kind: sidecar.TeamAccessRoleGroup, heading: "Groups:"}, {kind: sidecar.TeamAccessRoleTag, heading: "Tags:"}} {
		heading := kind.heading
		for _, role := range access.Roles {
			if role == nil || role.Kind != kind.kind {
				continue
			}
			if heading != "" {
				say("%s", heading)
				heading = ""
			}
			name, held := role.Key, urAclCountText(len(role.DeviceIds), "device")
			if kind.kind != sidecar.TeamAccessRoleTag {
				held = urAclPeopleText(role.People)
			}
			switch kind.kind {
			case sidecar.TeamAccessRoleBuiltIn:
				name = urTeamRoleText(role.Name)
			case sidecar.TeamAccessRoleOwn:
				name = urAclRoleText(role)
				held += ", " + urAclCountText(len(role.DeviceIds), "device")
				if role.Range != "" {
					held += ", addresses " + role.Range
				}
				if rights := urAclRightsOf(access, role); rights != nil && len(rights.Rights) != 0 {
					held += ", rights: " + strings.Join(rights.Rights, ", ")
				}
			}
			if len(role.Owners) != 0 {
				held += ", given by " + strings.Join(role.Owners, ", ")
			}
			if role.Directory {
				held += " (your sign-in provider keeps it)"
			}
			say("  %s: %s", name, held)
		}
	}
	if access.OneOwner {
		say("This team has one Owner. If they lose every device and have no recovery key, nobody can name another.")
		say("To name a second: ur admin members role <member> owner")
	}
	if len(access.Tests) != 0 {
		say("The policy file has %s: ur acl test <file>", urAclCountText(len(access.Tests), "test"))
	}
	if len(access.Proposals) != 0 {
		say("%s for signatures: ur admin changes", urAclCountText(len(access.Proposals), "change")+map[bool]string{true: " waits", false: " wait"}[len(access.Proposals) == 1])
	}
	return lines
}

// One rule: how it's named, who may do what, and what else it says.
func urAclRuleLines(rule *sidecar.TeamAccessRule, named bool) []string {
	lines := []string{}
	say := func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	}
	// the rules that a network without a document has can't be edited
	if named {
		line := "  " + rule.RuleId.String()
		if rule.DocumentId != "" {
			line += "  " + rule.DocumentId
		}
		say("%s", line)
	}
	src, allow, dst := strings.Join(rule.Src, ", "), strings.Join(rule.Allow, ", "), strings.Join(rule.Dst, ", ")
	if rule.Kind == sidecar.TeamAccessRuleRequest {
		say("    %s may ask for %s on %s", src, allow, dst)
		approvers := ""
		if 1 < rule.Approvers {
			approvers = fmt.Sprintf("%d of ", rule.Approvers)
		}
		lasts := ", for as long as they like"
		if time.Duration(rule.MaxExpiryMs)*time.Millisecond != sidecar.AclMaxExpiryNone {
			lasts = ", for " + urAclDurationText(rule.MaxExpiryMs) + " at the most"
		}
		say("    decided by %s%s%s", approvers, strings.Join(rule.Approver, ", "), lasts)
	} else {
		ports := ""
		if len(rule.Ports) != 0 {
			ports = ", ports " + strings.Join(rule.Ports, ", ")
		}
		say("    %s may %s on %s%s", src, allow, dst, ports)
	}
	if len(rule.Via) != 0 {
		say("    through %s", strings.Join(rule.Via, ", "))
	}
	if rule.ExpiresMs != 0 {
		ends := "ends"
		if rule.Expired {
			ends = "ended"
		}
		say("    %s %s", ends, urAclTimeText(rule.ExpiresMs))
	}
	if rule.Note != "" {
		say("    note: %s", rule.Note)
	}
	if len(rule.Kept) != 0 {
		say("    it says more, which only the file shows: %s", strings.Join(rule.Kept, ", "))
	}
	return lines
}

func urAclTimeText(timeMs int64) string {
	return time.UnixMilli(timeMs).UTC().Format(time.RFC3339)
}

// A length as the policy writes one: 30m, 12h, 7d.
func urAclDurationText(lengthMs int64) string {
	length := time.Duration(lengthMs) * time.Millisecond
	switch {
	case length != 0 && length%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", length/(24*time.Hour))
	case length != 0 && length%time.Hour == 0:
		return fmt.Sprintf("%dh", length/time.Hour)
	}
	return fmt.Sprintf("%dm", length/time.Minute)
}

func urAclCountText(count int, what string) string {
	if count == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", count, what)
}

// How many people, and who the first of them are.
func urAclPeopleText(people []*sidecar.TeamAccessPerson) string {
	if len(people) == 0 {
		return "nobody"
	}
	texts := []string{}
	for _, person := range people {
		if len(texts) == urAclNamesMaxCount {
			texts = append(texts, fmt.Sprintf("and %d more", len(people)-urAclNamesMaxCount))
			break
		}
		text := person.Email
		if text == "" && person.MemberId != nil {
			text = "member " + person.MemberId.String()
		}
		if !person.Member {
			text += " (not in the team)"
		}
		texts = append(texts, text)
	}
	return strings.Join(texts, ", ")
}

// The policy in force, for a device that may save one.
func (self *urDaemonNetwork) aclSource(ctx context.Context, hello *sidecar.DaemonHello, network string) ([]byte, uint64, error) {
	if self.daemon == nil {
		return nil, 0, fmt.Errorf("no sidecar runs: %s", self.noSidecar)
	}
	id, err := self.daemon.ResolveNetwork(hello, network)
	if err != nil {
		return nil, 0, err
	}
	running, ok := self.daemon.SidecarForNetwork(id)
	if !ok {
		return nil, 0, errors.New("the selected network is no longer hosted")
	}
	return running.AclPolicySource(ctx)
}
