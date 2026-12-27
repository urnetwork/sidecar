//go:build !ios_extension && !sidecar_http

// The Rules page's changes from a person's edits to a signed head (DESIGN-UI TM7; §8.8's Saving; owner decision 1286):
// the edits over the document in force (acl_policy_edit.go), planned as `ur acl push` plans that document, with what the
// person sees before they confirm it.
//
//	plan      what each edit changes, who gains and loses what (acl_policy_effect.go), what to think of twice, the tests
//	          that fail, and the people whom the policy names for the first time. A plan with an edit that can't be made,
//	          one that somebody else's save overtook, or a person whom the policy still names and the network no longer
//	          holds has no digest, so nothing can be saved by it
//	digest    the save's own, which holds the document and the exact head it goes onto, with the warnings shown
//	save      plans again and saves only what has the person's digest: so an edit goes onto whatever the head holds now,
//	          and anything that moved since asks for a new look
//	who       an Owner's, an Admin's or a Network admin's config writer, asked by the plan and again as the base is signed
//	          (CheckAclPolicyWriter, AclSave). One signature. In a browser the person's own key as well (aclSaveAsked)
//	names     an email, a network and a client that the head's resolve file holds stay as they are. A new email takes the
//	          member that the person's app proposes, who must be live in the signed state, and the plan shows them
//	start     a network with no document lets every device of every person reach everything (acl_implicit.go), so no
//	          rule is added to it: that would end all of them. Its first document is the one a new Team starts with
//	          (acl_team_start.go), which AclPolicyEditStart saves alone, its losses shown as any change's
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Saves the document that a new Team starts with, on a network that has none.
const AclPolicyEditStart = "start"

var (
	// The network holds no document, so there is no rule of its own to change.
	ErrAclPolicyEditNoDocument = errors.New("acl edit: the network has no access policy to change")
	// The edits say nothing that a policy can take.
	ErrAclPolicyEdit = errors.New("acl edit: not a change of an access policy")
)

// The most edits one plan takes.
const aclPolicyEditMaxCount = 500

// The most repos a plan names.
const aclPolicyEditMaxRepoCount = 200

// A person's edits, and whom they mean.
type AclPolicyEditing struct {
	Edits []*AclPolicyEdit `json:"edits"`
	// the members behind emails that the policy doesn't name yet, as the person picked them
	Members map[string]Id `json:"members,omitempty"`
	// this device's networks, by whose labels a new network: is resolved
	Networks []*Sidecar `json:"-"`
}

// Somebody whom the policy names, by the email it writes.
type AclPolicyEditPerson struct {
	Email    string `json:"email"`
	MemberId Id     `json:"member_id"`
	// a role of §7.5 by its name
	Role      string `json:"role,omitempty"`
	DeviceIds []Id   `json:"device_ids,omitempty"`
}

// A test of the policy that the edited one fails, so that nothing is saved while it stands (D-ACL-9).
type AclPolicyEditFailedCheck struct {
	// the test in the document in force, for AclPolicyEditCheckRemove
	At AclPolicyEditAt `json:"at"`
	// "accept" for a thing that the test wants allowed, "deny" for one that it wants refused, "src" for a test that can't
	// run
	List string `json:"list"`
	// whom the test asks for, and what
	Src   string `json:"src"`
	Check string `json:"check,omitempty"`
	// a device that opens an approved access can judge it, and this one can't
	Unjudged bool `json:"unjudged,omitempty"`
	// it fails in the policy in force too
	Before bool   `json:"before,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// A plan of a person's edits.
type AclPolicyEditPlan struct {
	// what the save names, hex. Empty where nothing can be saved by this plan
	Digest string `json:"digest,omitempty"`
	// the policy says all of it already
	Unchanged bool `json:"unchanged,omitempty"`
	// this device shows the change and can't save it
	PreviewOnly bool                        `json:"preview_only,omitempty"`
	Changes     []*AclPolicyEditChange      `json:"changes"`
	Conflicts   []int                       `json:"conflicts,omitempty"`
	Refusals    []*AclPolicyEditRefusal     `json:"refusals,omitempty"`
	Failed      []*AclPolicyEditFailedCheck `json:"failed,omitempty"`
	// people whom the policy still names and the network no longer holds, by email
	Departed []string `json:"departed,omitempty"`
	// people whom the policy names for the first time
	People []*AclPolicyEditPerson `json:"people,omitempty"`
	// the first of them, and how many there are
	Effects     []*AclPolicyEffect  `json:"effects,omitempty"`
	EffectCount int                 `json:"effect_count,omitempty"`
	Warnings    []*AclPolicyWarning `json:"warnings,omitempty"`
	// repos that other devices may read after it than before
	RepoCount int `json:"repo_count,omitempty"`
	// those repos and then the ones that can't seat a device, aclPolicyEditMaxRepoCount of them at the most
	Repos []*AclPolicyEditRepo `json:"repos,omitempty"`
	// ssh rules that let nobody into the enclaves they name yet
	EnclaveChecks []*AclEnclaveCheckAnswer `json:"enclave_checks,omitempty"`
	// ProgramsShareChange's word
	ProgramsShare string `json:"programs_share,omitempty"`
	// the config head that the change goes onto, and who saved its policy
	ConfigVersion uint64 `json:"config_version"`
	// what the save does to the addresses of the Team's devices, where it changes a role: whether they move with their
	// roles, "ready" where this save turns that on for good, and which devices move by it and reconnect then
	AddressMoves *TeamAddressMovesAnswer `json:"address_moves,omitempty"`
	// what of that head the save leaves out, its signers or pushers not ones who may change it, and what others may change
	// and pushed, which the save publishes with its own (AclSavePlan)
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
	Pending []*ConfigLeftOutRecord `json:"pending,omitempty"`
}

// A repo whose readers a change moves, or that has more of them than seats.
type AclPolicyEditRepo struct {
	RepoId Id `json:"repo_id"`
	// devices that may read it from then on, and that may no longer
	AddedCount   int `json:"added_count,omitempty"`
	RemovedCount int `json:"removed_count,omitempty"`
	// devices that may read it and wait without a key, for all its seats are taken
	UnseatedCount int `json:"unseated_count,omitempty"`
}

// The repos that preview moves readers of, in its order, and then those it can't seat every reader of.
func aclPolicyEditRepos(preview *AclSavePreview) []*AclPolicyEditRepo {
	repos, held := []*AclPolicyEditRepo{}, map[Id]*AclPolicyEditRepo{}
	repo := func(repoId Id) *AclPolicyEditRepo {
		if held[repoId] == nil {
			held[repoId] = &AclPolicyEditRepo{RepoId: repoId}
			repos = append(repos, held[repoId])
		}
		return held[repoId]
	}
	for _, change := range preview.Readers {
		moved := repo(change.RepoId)
		moved.AddedCount, moved.RemovedCount = len(change.Added), len(change.Removed)
	}
	for _, unseated := range preview.Unseated {
		repo(unseated.RepoId).UnseatedCount = len(unseated.SidecarIds)
	}
	return repos[:min(len(repos), aclPolicyEditMaxRepoCount)]
}

// The ids of what the validator refuses, by the first words of its reason. A reason not here is other, with its words.
var aclPolicyRefusalReasons = []struct {
	words  string
	reason string
}{
	{words: "a selector this position does not take", reason: AclPolicyRefusedPlace},
	{words: "a tag ", reason: AclPolicyRefusedTag},
	{words: "a group ", reason: AclPolicyRefusedGroup},
	{words: "a user ", reason: AclPolicyRefusedPerson},
	{words: "a network", reason: AclPolicyRefusedNetwork},
	{words: "a repo label", reason: AclPolicyRefusedRepo},
	{words: "ports on a rule", reason: AclPolicyRefusedPorts},
	{words: "a via on a rule", reason: AclPolicyRefusedVia},
	{words: "two approvers", reason: AclPolicyRefusedApprovers},
	{words: "a publish lasting past", reason: AclPolicyRefusedTooLong},
	{words: "this tier's documents", reason: AclPolicyRefusedLimit},
	{words: "more ", reason: AclPolicyRefusedLimit},
	{words: "a standing publish", reason: AclPolicyRefusedLimit},
}

// A validation's refusals by the edits that wrote what they name.
func (self *AclPolicyEdited) refused(policy *AclPolicy, invalid *AclValidationError) []*AclPolicyEditRefusal {
	refusals := []*AclPolicyEditRefusal{}
	for _, held := range invalid.Refusals {
		refusal := &AclPolicyEditRefusal{Edit: -1, Reason: AclPolicyRefusedOther, Text: held.Reason}
		for _, known := range aclPolicyRefusalReasons {
			if strings.HasPrefix(held.Reason, known.words) {
				refusal.Reason = known.reason
				break
			}
		}
		field, place := aclPolicyPlaceOf(held.Field)
		list, index := aclPolicyPlaceOf(held.Rule)
		for _, rules := range aclPolicyRuleLists {
			if rules.key != list || index < 0 {
				continue
			}
			if edit, wrote := self.written[rules.kind][index]; wrote {
				refusal.Edit = edit
			}
			refusal.Field = field
			for _, known := range aclPolicyRuleFieldsOf[rules.kind] {
				if known.key == field {
					refusal.Field = known.name
				}
			}
			refusal.Value = aclPolicyValueOf(policy, rules.kind, index, refusal.Field, place)
		}
		if !slices.ContainsFunc(refusals, func(other *AclPolicyEditRefusal) bool { return *other == *refusal }) {
			refusals = append(refusals, refusal)
		}
	}
	return refusals
}

// name[i] as its parts, -1 for a name with no place.
func aclPolicyPlaceOf(text string) (string, int) {
	name, rest, found := strings.Cut(text, "[")
	if !found {
		return text, -1
	}
	index, err := strconv.Atoi(strings.TrimSuffix(rest, "]"))
	if err != nil {
		return name, -1
	}
	return name, index
}

// What the rule writes at a field's place, "" for none.
func aclPolicyValueOf(policy *AclPolicy, kind string, index int, name string, place int) string {
	var fields *AclPolicyRuleFields
	switch {
	case kind == TeamAccessRuleGrant && index < len(policy.Grants):
		fields = aclPolicyFieldsOfGrant(&policy.Grants[index])
	case kind == TeamAccessRuleRequest && index < len(policy.Requests):
		fields = aclPolicyFieldsOfRequest(&policy.Requests[index])
	default:
		return ""
	}
	for _, field := range aclPolicyRuleFieldsOf[kind] {
		if field.name == name && field.list != nil {
			if texts := field.list(fields); 0 <= place && place < len(texts) {
				return texts[place]
			}
		}
	}
	return ""
}

// Plans a person's edits on the policy in force. Reading only; any origin may ask.
func (self *Sidecar) PlanAclPolicyEdits(ctx context.Context, editing *AclPolicyEditing) (*AclPolicyEditPlan, error) {
	_, _, plan, err := self.aclPolicyEditPlan(ctx, editing, true)
	return plan, err
}

// Saves a person's edits as they confirmed their plan, only while digest is that of the plan made now.
func (self *Sidecar) SaveAclPolicyEdits(ctx context.Context, editing *AclPolicyEditing, digest string, origin SidecarActOrigin) (*bridge.AuthPin, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActMode
	}
	return self.aclSaveAsked(ctx, HarnessSaveAccessRules, func() (*ConfigWriter, *AclSavePlan, error) {
		writer, save, plan, err := self.aclPolicyEditPlan(ctx, editing, false)
		if err != nil {
			return nil, nil, err
		}
		if save == nil || plan.Digest == "" || plan.Digest != digest {
			return nil, nil, fmt.Errorf("%w: the policy or what the change does moved", ErrAclSaveUnconfirmed)
		}
		return writer, save, nil
	})
}

// Works the edits out on the policy in force: the writer and the save that it would make, and the plan that the person reads.
func (self *Sidecar) aclPolicyEditPlan(ctx context.Context, editing *AclPolicyEditing, allowPreviewOnly bool) (*ConfigWriter, *AclSavePlan, *AclPolicyEditPlan, error) {
	if editing == nil || len(editing.Edits) == 0 || aclPolicyEditMaxCount < len(editing.Edits) {
		return nil, nil, nil, ErrAclPolicyEdit
	}
	writer, state, tip, err := self.aclSaveContext(ctx, allowPreviewOnly)
	if err != nil {
		return nil, nil, nil, err
	}
	source, err := tip.Head.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	plan := &AclPolicyEditPlan{Changes: []*AclPolicyEditChange{}, ConfigVersion: tip.Version, PreviewOnly: writer == nil}
	start := len(editing.Edits) == 1 && editing.Edits[0] != nil && editing.Edits[0].Act == AclPolicyEditStart
	edited := &AclPolicyEdited{}
	switch {
	case start && source != nil:
		// somebody else started it
		plan.Conflicts = []int{0}
		return nil, nil, plan, nil
	case start:
		edited.Document = AclTeamStartDocumentFor(state.AuthFeatures())
		plan.Changes = append(plan.Changes, &AclPolicyEditChange{Act: AclPolicyEditStart})
	case source == nil:
		return nil, nil, nil, ErrAclPolicyEditNoDocument
	default:
		held, err := self.roleRangeHeld(ctx, editing.Edits)
		if err != nil {
			return nil, nil, nil, err
		}
		if edited, err = applyAclPolicyEdits(source, editing.Edits, held); err != nil {
			return nil, nil, nil, err
		}
		plan.Conflicts, plan.Refusals = edited.Conflicts, append(edited.Refusals, aclPolicyEditRoleRights(state, editing.Edits)...)
		if edited.Document == nil {
			return nil, nil, plan, nil
		}
		plan.Changes = append(plan.Changes, edited.Changes...)
		if bytes.Equal(edited.Document, source) {
			plan.Unchanged = true
			return nil, nil, plan, nil
		}
	}

	policy, err := ParseAclPolicy(edited.Document)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := plan.nameEveryone(policy, source, editing, edited, state, tip.Head); err != nil {
		return nil, nil, nil, err
	}
	if len(plan.Departed) != 0 || len(plan.Refusals) != 0 {
		return nil, nil, plan, nil
	}
	subjects := &AclWriterSubjects{Held: true, Members: maps.Clone(editing.Members), Networks: editing.Networks}
	if subjects.Members == nil {
		subjects.Members = map[string]Id{}
	}
	writer, save, err := self.aclPlanAtRef(ctx, edited.Document, subjects, allowPreviewOnly)
	var invalid *AclValidationError
	if errors.As(err, &invalid) {
		plan.Refusals = edited.refused(policy, invalid)
		return nil, nil, plan, nil
	}
	if err != nil {
		return nil, nil, nil, err
	}
	// somebody's save between the two reads: planning this document over it would undo their change
	planned, err := save.BaseHead.ReadFile(ConfigHeadPolicyPath)
	if err != nil {
		return nil, nil, nil, err
	}
	if !bytes.Equal(planned, source) {
		return nil, nil, nil, ErrAclSaveStale
	}
	plan.PreviewOnly, plan.LeftOut, plan.Pending, plan.ConfigVersion = save.PreviewOnly, save.LeftOut, save.Pending, save.ref.Version
	plan.RepoCount, plan.ProgramsShare, plan.AddressMoves = len(save.Preview.Readers), save.Preview.ProgramsShare, save.AddressMoves.Answer()
	plan.Repos, plan.EnclaveChecks = aclPolicyEditRepos(save.Preview), save.Preview.Answer().EnclaveChecks
	for _, resolution := range save.Preview.Resolutions {
		if resolution.Kind == "user" {
			plan.People = append(plan.People, &AclPolicyEditPerson{Email: resolution.Text, MemberId: resolution.Id,
				Role: teamAccessRoleName(resolution.Role), DeviceIds: resolution.SidecarIds})
		}
	}
	if plan.Failed, err = aclPolicyFailedChecks(source, edited, save); err != nil {
		return nil, nil, nil, err
	}
	if err := self.aclPolicyEditEffects(state, save, plan); err != nil {
		return nil, nil, nil, err
	}
	plan.Warnings = append(plan.Warnings, aclPolicyFollowWarnings(state, policy, plan)...)
	if len(plan.Failed) == 0 {
		if plan.Digest, err = aclPolicyEditDigest(save, plan.Warnings); err != nil {
			return nil, nil, nil, err
		}
	}
	return writer, save, plan, nil
}

// SHA-256 over the save's own digest and what the person is warned of, hex.
func aclPolicyEditDigest(save *AclSavePlan, warnings []*AclPolicyWarning) (string, error) {
	shown, err := json.Marshal(warnings)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(slices.Concat([]byte("urnetwork-sidecar-v1/acl-edit\x00"), save.Digest[:], shown))
	return hex.EncodeToString(digest[:]), nil
}

// Sorts the emails that the policy names and no live member stands behind into people who left and people whom an edit
// names wrongly.
func (self *AclPolicyEditPlan) nameEveryone(policy *AclPolicy, source []byte, editing *AclPolicyEditing, edited *AclPolicyEdited, state *ConfigState, head *ConfigHead) error {
	held, err := newAclWriterHeld(state, head)
	if err != nil {
		return err
	}
	named := []string{}
	if source != nil {
		before, err := ParseAclPolicy(source)
		if err != nil {
			return err
		}
		named = before.MemberEmails()
	}
	for _, email := range policy.MemberEmails() {
		refusal := &AclPolicyEditRefusal{Edit: -1, Reason: AclPolicyRefusedPerson, Value: email}
		for i, edit := range editing.Edits {
			if field, names := edit.names(email); names {
				refusal.Edit, refusal.Field = i, field
				break
			}
		}
		proposed, found := editing.Members[email]
		if memberId, holds := held.members[email]; holds {
			// the head's member stands, so an edit that means another one by the address would give it to the wrong person
			if found && proposed != memberId && 0 <= refusal.Edit {
				refusal.Text = aclPolicyOtherMemberText
				self.Refusals = append(self.Refusals, refusal)
			}
			continue
		}
		if found && state.Member(proposed) != nil {
			continue
		}
		if slices.Contains(named, email) {
			self.Departed = append(self.Departed, email)
			continue
		}
		self.Refusals = append(self.Refusals, refusal)
	}
	return nil
}

// The words of an address that the policy in force holds for somebody else than the edit means.
const aclPolicyOtherMemberText = "the rules in force use this address for another person"

// The field of the edit that names email.
func (self *AclPolicyEdit) names(email string) (string, bool) {
	if person, err := parseAclUser(self.Email); err == nil && person.Name == email && self.Act == AclPolicyEditPersonAdd {
		return "email", true
	}
	if self.Rule == nil {
		return "", false
	}
	for _, field := range aclPolicyRuleFieldsOf[self.Kind] {
		if field.list != nil && slices.Contains(aclPolicyMeanings(field, field.list(self.Rule)), AclSelector{Kind: AclSelectorUser, Name: email}.String()) {
			return field.name, true
		}
	}
	return "", false
}

// The tests that the planned policy fails, as the documents write them.
func aclPolicyFailedChecks(source []byte, edited *AclPolicyEdited, save *AclSavePlan) ([]*AclPolicyEditFailedCheck, error) {
	if save.Tests.Passed() {
		return nil, nil
	}
	tests, err := aclPolicyTestSources(save.Head.File(ConfigHeadPolicyPath))
	if err != nil {
		return nil, err
	}
	failed := []*AclPolicyEditFailedCheck{}
	for _, failure := range save.Tests.Failures {
		if len(tests) <= failure.Test {
			return nil, errAclPolicyEditDocument
		}
		test := tests[failure.Test]
		check := &AclPolicyEditFailedCheck{At: AclPolicyEditAt{Index: failure.Test, Text: test.Text}, List: failure.List, Src: test.Src,
			Unjudged: failure.GrantId != nil, Reason: failure.Reason}
		if failure.Test < len(edited.tests) {
			check.At = edited.tests[failure.Test]
		}
		checks := map[string][]string{"accept": test.Accept, "deny": test.Deny}[failure.List]
		if 0 <= failure.Check && failure.Check < len(checks) {
			check.Check = checks[failure.Check]
		}
		failed = append(failed, check)
	}
	return failed, nil
}

// Compares what the plan gives everybody with the rules in force.
func (self *Sidecar) aclPolicyEditEffects(state *ConfigState, save *AclSavePlan, plan *AclPolicyEditPlan) error {
	rows := ConfigCompileRowsOf(state)
	numbers := map[Id]int{}
	before, err := newAclPolicyEffectSideOf(state, save.ref.published, rows, nil, nil, numbers)
	if err != nil {
		return err
	}
	after, err := newAclPolicyEffectSideOf(state, save.Head, rows, save.Rows, save.Local, numbers)
	if err != nil {
		return err
	}
	me := Id{}
	if identity := self.Identity(); identity != nil {
		if admission := state.Sidecar(identity.SidecarId); admission != nil {
			me = admission.MemberId
		}
	}
	effects, warnings := aclPolicyEffects(state, before, after, numbers, me, self.clock.Now().UnixMilli())
	plan.EffectCount, plan.Warnings = len(effects), warnings
	plan.Effects = effects[:min(len(effects), aclPolicyEffectMaxCount)]
	return nil
}

// A head's side of the comparison: the rows in force where rows is nil, else rows with their local policy.
func newAclPolicyEffectSideOf(state *ConfigState, head *ConfigHead, compile *ConfigCompileRows, rows *protocol.AclRows, local *AclLocalPolicy, numbers map[Id]int) (*aclPolicyEffectSide, error) {
	input, err := NewAclCompileInput(head, compile)
	if err != nil {
		return nil, err
	}
	var acl *AclState
	if rows == nil {
		if local, err = CompileAclLocal(input); err != nil {
			return nil, err
		}
		acl, err = state.Acl()
	} else {
		acl, err = NewAclState(rows, state)
	}
	if err != nil {
		return nil, err
	}
	return newAclPolicyEffectSide(input, acl, local, numbers)
}
