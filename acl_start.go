//go:build !sidecar_http && !ios_extension

// The document a person changes a network's policy from (§8.5, §8.8's Saving; D-ACL-2, D-ACL-9): the one it saved, or,
// for a network with none, one that says what its devices follow without it, so a first policy starts from the rules in
// force and not from an empty file, which would take everything away. ur acl show prints it, and an app's policy page
// opens on it.
//
//	saved     the policy file of the head the newest verified base names, as this device holds it: nothing is asked of
//	          evs or api for it. ErrConfigHeadUnavailable while the device holds no such head
//	Team      a Team whose first document is not saved yet: Team's starting document (acl_team_start.go)
//	start     else acl_start.hujson: the frozen implicit document (acl_implicit.go) with the rules of the features the
//	          network turns on, which compile for a network with no document alone, and in words a person can edit by.
//	          acl_start_test.go holds it to both, rule for rule
//	plan      a plan's documents may not say all the implicit one does (ValidateAclPolicy): where they hold no standing
//	          publish, the first rule names its other actions, a publish being asked for as before, and the rule for a
//	          name with no end is left out, since the plan ends each; where they name no other network, the rule by
//	          which another network's people ask is left out. Limits unknown, as on a device
//	          with no connection, are taken as Community's, whose document every plan saves; the answer says so
//	tags      under implicit_tag_owners the network's Owners and Admins apply the ordinary tags of its tags file, which a
//	          document's tagOwners alone gives (acl_compile_implicit_tags.go): each gets its row, so an agent that starts
//	          after the save still gets its tag
//
// Reading only. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

//go:embed acl_start.hujson
var aclStartSource []byte

// The blocks of acl_start.hujson that a plan and not a feature keeps, that a plan may leave out beside its feature, and
// that a feature takes out.
const (
	aclStartBlockStandingPublishes   = "standing_publishes"
	aclStartBlockNoStandingPublishes = "no_standing_publishes"
	aclStartBlockNetworkShares       = "network_shares"
	aclStartBlockPublishUntilEnded   = "publish_until_ended"
	aclStartBlockNoMailRules         = "no_mail_rules"
)

// Where the tagOwners row goes, before the document's grants.
const aclStartGrantsLine = "  \"grants\": [\n"

// The document a network with none starts from: see the file header. limits is the plan's, nil where the format alone
// bounds a document, and adminTags the tags its Owners and Admins apply without one.
func aclStartDocumentFor(features AuthFeature, limits *AclLimits, adminTags []string) ([]byte, error) {
	document, err := aclDocumentBlocksFor(aclStartSource, func(name string) (bool, error) {
		switch name {
		case aclStartBlockStandingPublishes:
			return limits == nil || limits.StandingPublishes, nil
		case aclStartBlockNoStandingPublishes:
			return limits != nil && !limits.StandingPublishes, nil
		case aclStartBlockNetworkShares:
			return limits == nil || limits.NetworkShares != 0, nil
		case aclStartBlockPublishUntilEnded:
			// a save refuses the rule where the plan ends each public name after a time (AclLimits.PublishMaxExpiry)
			return features&AuthFeaturePublishUntilEnded != 0 && (limits == nil || limits.StandingPublishes && limits.PublishMaxExpiry <= 0), nil
		case aclStartBlockNoMailRules:
			return features&AuthFeatureMailRules == 0, nil
		}
		feature, err := aclTeamStartBlockFeatures(name)
		return features&feature == feature, err
	})
	if err != nil {
		return nil, fmt.Errorf("the starting document: %w", err)
	}
	if len(adminTags) == 0 {
		return document, nil
	}
	rows := make([]string, 0, len(adminTags))
	for _, tag := range slices.Sorted(slices.Values(adminTags)) {
		name, err := json.Marshal("tag:" + tag)
		if err != nil {
			return nil, err
		}
		rows = append(rows, "    "+string(name)+": [\"autogroup:admin\"],\n")
	}
	tagOwners := "  // who gives an agent each tag: an Owner or Admin\n  \"tagOwners\": {\n" + strings.Join(rows, "") + "  },\n"
	return bytes.Replace(document, []byte(aclStartGrantsLine), []byte(tagOwners+aclStartGrantsLine), 1), nil
}

// The tags a head with no document lets Owners and Admins apply: the ordinary names of its tags file, under the feature
// alone.
func aclStartAdminTags(head *ConfigHead, features AuthFeature) ([]string, error) {
	if head == nil || features&AuthFeatureImplicitTagOwners == 0 {
		return nil, nil
	}
	table := &protocol.ConfigAtomTable{}
	if err := aclSaveDecode(head, ConfigHeadTagsPath, table); err != nil {
		return nil, err
	}
	tags := []string{}
	for _, row := range table.GetAtoms() {
		if !aclImplicitTagReservedName(row.GetName()) {
			tags = append(tags, row.GetName())
		}
	}
	return tags, nil
}

// The policy a person starts a change from: see the file header.
type AclPolicyDocument struct {
	Source string `json:"source"`
	// Whether the network saved it. Otherwise no document stands and Source says what holds without one.
	Saved bool `json:"saved"`
	// The config version Source is of, 0 before the network's first.
	ConfigVersion uint64 `json:"config_version,omitempty"`
	// The plan's limits could not be read, so a document that is not saved is the one every plan takes.
	PlanUnknown bool `json:"plan_unknown,omitempty"`
}

// This network's policy document, or the one to start its first from: see the file header.
func (self *Sidecar) AclPolicyDocument(ctx context.Context) (*AclPolicyDocument, error) {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, ErrAgentPlanNoState
	}
	client := authority.client
	state := client.State()
	if state == nil {
		return nil, ErrAgentPlanNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	answer := &AclPolicyDocument{ConfigVersion: state.Base().GetConfigVersion()}
	head := client.heldHead(state)
	if acl.HasDocument() {
		if head == nil {
			return nil, fmt.Errorf("%w: this device holds no copy of the policy yet", ErrConfigHeadUnavailable)
		}
		source, err := head.ReadFile(ConfigHeadPolicyPath)
		if err != nil {
			return nil, err
		}
		if source == nil {
			return nil, fmt.Errorf("%w: the signed base's head holds no policy file", ErrConfigHeadUnavailable)
		}
		answer.Source, answer.Saved = string(source), true
		return answer, nil
	}
	if state.TeamSettings().Team {
		answer.Source = string(AclTeamStartDocumentFor(state.AuthFeatures()))
		return answer, nil
	}
	if head == nil && state.AuthFeatureOn(AuthFeatureImplicitTagOwners) {
		// the tags its admins apply would be missing from the document with nothing said of it
		return nil, fmt.Errorf("%w: this device holds no copy of the network's tags yet", ErrConfigHeadUnavailable)
	}
	adminTags, err := aclStartAdminTags(head, state.AuthFeatures())
	if err != nil {
		return nil, err
	}
	limits, known := self.aclStartLimits(ctx)
	source, err := aclStartDocumentFor(state.AuthFeatures(), limits, adminTags)
	if err != nil {
		return nil, err
	}
	answer.Source, answer.PlanUnknown = string(source), !known
	return answer, nil
}

// The plan's limits as a save would hold the document to them, and whether they could be read. Unread, none of what
// only a paid plan's document says is allowed.
func (self *Sidecar) aclStartLimits(ctx context.Context) (*AclLimits, bool) {
	if self.sidecarApi == nil {
		return &AclLimits{}, false
	}
	quota, err := self.sidecarApi.Limits(ctx)
	if err != nil || quota == nil {
		return &AclLimits{}, false
	}
	return aclWriterLimits(quota, self.aclWriterSettings()), true
}
