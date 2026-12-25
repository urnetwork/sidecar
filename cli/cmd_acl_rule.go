// ur acl rule and ur acl group: the network's access rules changed one at a time, in the words the policy file uses
// (DESIGN.md §8.4 to §8.6, DESIGN-UI TM6, TM7). Everything the edit doesn't name stays in the policy byte for byte, its
// comments too (acl_policy_edit.go); acl_change.go shows the change and saves it.
//
//	ur acl rule add      a rule: whoever --src names may do --allow on --dst
//	ur acl rule ask      a rule by which they may ask for it, and --approver decides
//	ur acl rule set      gives a rule other values: an option that is there takes the place of all of that part, and one
//	                     that isn't leaves its part as it is. "none" ends --ports, --via, --expires and --note
//	ur acl rule remove   takes a rule out
//	ur acl group add     people into a group, which is made if there is none of that name
//	ur acl group remove  people out of a group, or the whole group where nobody is named
//
// A rule is named by its rule_id, or by the id that its writer gave it, as ur acl show prints both. A rule_id follows from
// what the rule says, so one that somebody changed meanwhile isn't found, rather than being changed unseen.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urAclRuleOptions = "[--ports=<ports>]... [--via=<via>]... [--expires=<time>] [--note=<note>] [--network=<network>]"

var (
	_ = registerUrAclPart(&urAclPart{
		word: "rule",
		usage: []string{
			"  ur acl rule add --src=<src>... --dst=<dst>... --allow=<allow>... " + urAclRuleOptions,
			"  ur acl rule ask --src=<src>... --dst=<dst>... --allow=<allow>... --approver=<approver>... [--approvers=<count>] [--max-expiry=<duration>] [--note=<note>] [--network=<network>]",
			"  ur acl rule set <rule> [--src=<src>]... [--dst=<dst>]... [--allow=<allow>]... [--approver=<approver>]... [--approvers=<count>] [--max-expiry=<duration>] " + urAclRuleOptions,
			"  ur acl rule remove <rule> [--network=<network>]",
		},
		run: runUrAclRule,
	})
	_ = registerUrAclPart(&urAclPart{
		word: "group",
		usage: []string{
			"  ur acl group add <group> [<email>...] [--network=<network>]",
			"  ur acl group remove <group> [<email>...] [--network=<network>]",
		},
		run: runUrAclGroup,
	})
	_ = registerUrAclPart(&urAclPart{
		word:  "start",
		usage: []string{"  ur acl start [--network=<network>]"},
		run: func(ctx context.Context, cli *urCli, options docopt.Opts) error {
			return runUrAclStart(ctx, cli, urOptionString(options, "--network"))
		},
	})
)

// The option that takes a part of a rule away.
const urAclNone = "none"

// A repeated option's values, where a comma parts them too; false for an option that isn't there.
func urAclList(options docopt.Opts, key string) ([]string, bool) {
	texts := []string{}
	for _, value := range urOptionStrings(options, key) {
		for _, text := range strings.Split(value, ",") {
			if text = strings.TrimSpace(text); text != "" {
				texts = append(texts, text)
			}
		}
	}
	if len(texts) == 1 && texts[0] == urAclNone {
		return nil, true
	}
	return texts, len(texts) != 0
}

// A positive count of minutes, hours or days, as the policy writes one: 30m, 12h, 7d.
func parseUrAclDuration(text string) (time.Duration, bool) {
	if text == "" {
		return 0, false
	}
	unit, found := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour}[text[len(text)-1]]
	count, err := strconv.ParseInt(text[:len(text)-1], 10, 32)
	if !found || err != nil || count <= 0 || int64(sidecar.AclMaxExpiryNone/unit) < count {
		return 0, false
	}
	return time.Duration(count) * unit, true
}

// Gives fields what the options say. A part that a rule of kind doesn't have is refused here, since the policy would
// drop it silently.
func urAclRuleFields(options docopt.Opts, kind string, fields *sidecar.AclPolicyRuleFields, now time.Time) error {
	for _, list := range []struct {
		option string
		field  *[]string
		kind   string
	}{
		{option: "--src", field: &fields.Src},
		{option: "--dst", field: &fields.Dst},
		{option: "--allow", field: &fields.Allow},
		{option: "--ports", field: &fields.Ports, kind: sidecar.TeamAccessRuleGrant},
		{option: "--via", field: &fields.Via, kind: sidecar.TeamAccessRuleGrant},
		{option: "--approver", field: &fields.Approver, kind: sidecar.TeamAccessRuleRequest},
	} {
		texts, given := urAclList(options, list.option)
		if !given {
			continue
		}
		if list.kind != "" && list.kind != kind {
			return urAclOptionKindError(list.option, kind)
		}
		*list.field = texts
	}
	if note := urOptionString(options, "--note"); note != "" {
		if fields.Note = note; note == urAclNone {
			fields.Note = ""
		}
	}
	if text := urOptionString(options, "--expires"); text != "" {
		if kind != sidecar.TeamAccessRuleGrant {
			return urAclOptionKindError("--expires", kind)
		}
		if duration, isDuration := parseUrAclDuration(text); text == urAclNone {
			fields.ExpiresMs = 0
		} else if isDuration {
			// the policy writes whole seconds
			fields.ExpiresMs = now.Add(duration).Truncate(time.Second).UnixMilli()
		} else {
			expiresMs, err := parseUrRecordTime(text)
			if err != nil {
				return fmt.Errorf("--expires takes 7d, 12h, a day, a time or none: %q", text)
			}
			fields.ExpiresMs = expiresMs
		}
	}
	if text := urOptionString(options, "--approvers"); text != "" {
		if kind != sidecar.TeamAccessRuleRequest {
			return urAclOptionKindError("--approvers", kind)
		}
		count, err := strconv.Atoi(text)
		if err != nil || count < 1 {
			return fmt.Errorf("--approvers takes how many people must approve: %q", text)
		}
		fields.Approvers = count
	}
	if text := urOptionString(options, "--max-expiry"); text != "" {
		if kind != sidecar.TeamAccessRuleRequest {
			return urAclOptionKindError("--max-expiry", kind)
		}
		duration, isDuration := parseUrAclDuration(text)
		if text == urAclNone {
			duration, isDuration = sidecar.AclMaxExpiryNone, true
		}
		if !isDuration {
			return fmt.Errorf("--max-expiry takes 30m, 12h, 7d or none: %q", text)
		}
		fields.MaxExpiryMs = duration.Milliseconds()
	}
	return nil
}

func urAclOptionKindError(option string, kind string) error {
	if kind == sidecar.TeamAccessRuleRequest {
		return fmt.Errorf("a rule for asking takes no %s", option)
	}
	return fmt.Errorf("%s goes with a rule for asking: ur acl rule ask", option)
}

// The rule that text names: its rule_id, or the id that its writer gave it.
func urAclRuleOf(access *sidecar.TeamAccess, text string) (*sidecar.TeamAccessRule, error) {
	var found *sidecar.TeamAccessRule
	for _, rule := range access.Rules {
		if rule.RuleId.String() == strings.ToLower(text) {
			return rule, nil
		}
		if rule.DocumentId == "" || rule.DocumentId != text {
			continue
		}
		if found != nil && found.RuleId != rule.RuleId {
			return nil, fmt.Errorf("more than one rule has the id %s. Name it by its rule_id, as ur acl show prints it", sidecar.ApprovalPrintable(text))
		}
		found = rule
	}
	if found == nil {
		return nil, fmt.Errorf("no rule %s. ur acl show lists them: a rule that was changed has a new rule_id", sidecar.ApprovalPrintable(text))
	}
	return found, nil
}

// ur acl rule.
func runUrAclRule(ctx context.Context, cli *urCli, options docopt.Opts) error {
	change := &urAclChange{network: urOptionString(options, "--network"), question: "sign and save this rule?"}
	edit := &sidecar.AclPolicyEdit{}
	adds := urOptionBool(options, "add") || urOptionBool(options, "ask")
	if adds {
		edit.Act, edit.Kind, edit.Rule = sidecar.AclPolicyEditRuleAdd, sidecar.TeamAccessRuleGrant, &sidecar.AclPolicyRuleFields{}
		if urOptionBool(options, "ask") {
			edit.Kind = sidecar.TeamAccessRuleRequest
		}
		if err := urAclRuleFields(options, edit.Kind, edit.Rule, time.Now()); err != nil {
			return err
		}
	}
	var err error
	if change.access, err = cli.teamAccess(ctx, change.network); err != nil {
		return err
	}
	if !change.access.HasDocument {
		return urAclEditError(sidecar.ErrAclPolicyEditNoDocument)
	}
	if !adds {
		rule, err := urAclRuleOf(change.access, urOptionString(options, "<rule>"))
		if err != nil {
			return err
		}
		edit.Act, edit.Kind = sidecar.AclPolicyEditRuleRemove, rule.Kind
		edit.At = &sidecar.AclPolicyEditAt{Index: rule.Index, Text: rule.Text}
		change.question = "sign and save the rules without this one?"
		if urOptionBool(options, "set") {
			edit.Act, change.question = sidecar.AclPolicyEditRuleSet, "sign and save this rule?"
			if edit.Rule, err = rule.TextFields(); err != nil {
				return err
			}
			if err := urAclRuleFields(options, edit.Kind, edit.Rule, time.Now()); err != nil {
				return err
			}
		}
	}
	change.edits = []*sidecar.AclPolicyEdit{edit}
	return cli.changeAcl(ctx, change)
}

// A group's selector: group:design for design too.
func urAclGroupOf(text string) string {
	if strings.HasPrefix(text, "group:") {
		return text
	}
	return "group:" + text
}

// ur acl group.
func runUrAclGroup(ctx context.Context, cli *urCli, options docopt.Opts) error {
	change := &urAclChange{network: urOptionString(options, "--network"), question: "sign and save this group?"}
	group := urAclGroupOf(urOptionString(options, "<group>"))
	emails := urOptionStrings(options, "<email>")
	act := sidecar.AclPolicyEditPersonRemove
	switch {
	case urOptionBool(options, "add"):
		// the core leaves a group alone that is there
		act = sidecar.AclPolicyEditPersonAdd
		change.edits = append(change.edits, &sidecar.AclPolicyEdit{Act: sidecar.AclPolicyEditGroupAdd, Group: group})
	case len(emails) == 0:
		change.question = "sign and save the rules without this group?"
		change.edits = append(change.edits, &sidecar.AclPolicyEdit{Act: sidecar.AclPolicyEditGroupRemove, Group: group})
	}
	for _, email := range emails {
		change.edits = append(change.edits, &sidecar.AclPolicyEdit{Act: act, Group: group, Email: email})
	}
	var err error
	if change.access, err = cli.teamAccess(ctx, change.network); err != nil {
		return err
	}
	if !change.access.HasDocument {
		return urAclEditError(sidecar.ErrAclPolicyEditNoDocument)
	}
	if act == sidecar.AclPolicyEditPersonRemove && !slices.ContainsFunc(change.access.Roles, func(role *sidecar.TeamAccessRole) bool {
		return role.Key == group || role.Group == group
	}) {
		return errors.New(sidecar.ApprovalPrintable("the rules have no " + group))
	}
	return cli.changeAcl(ctx, change)
}
