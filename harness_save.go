//go:build !ios_extension && !sidecar_http

// What a person saves and their agents follow later, without the person seeing it then: the standing instructions, a
// remembered text, memory switched on again, defaults that let an agent take more time or more runs, a mentor, a
// reviewer, a version of a program, the models agents use, the settings that a removed device left open, a provider that
// work may go to, and a provider that the whole network stops using or uses again. In a browser each such save takes the
// person's presence key once (owner decisions 1179, 1183, 1185 and 1186), since whoever runs the page could save it
// otherwise:
//
//	where     in the two writers nearly all of it goes through, a member's config (MemberHarnessConfigStore) and the
//	          versions of programs (ProgramStore), and not on the screens. A browser refuses a save there that nobody
//	          declared, so a screen added later saves nothing until its save has a name. A provider's stop is a rule of the
//	          network's policy, and asks where that is written (Sidecar.setDirectStopped)
//	asked     over the vault, the save and its exact content, after every other check and right before the write. A save
//	          that changes nothing asks nothing, nor does one that only takes away: what is remembered, memory
//	          itself, a mentor, a favorite, or a default made lower. Another text always asks, also an empty one: the
//	          instructions and a remembered text can hold limits that the person set for their agents, and without them
//	          an agent does more. So does a reviewer taken away, whose results then go out unread
//	once      a save that lost a race to another write is applied again with the same content, under the same approval, and
//	          so is one that starts over since the network's config moved on under it (harnessConfigAct), while the key that
//	          answered still counts. Any other save asks again, also for the same content: the question holds random bytes
//	          made here for it alone, so whoever runs the page can't use an answer again, to bring back older instructions say
//	bound     the ceremony ends with the owner the save writes through, and the write's own checks follow it: the
//	          identity, the config pin and the follower, before and after the signature and at each send
//
// An access rule that a person adds from Bridge is asked for in the same way (owner decision 1165; listeners_rule_plan.go),
// though no agent follows it. So are an address that a Go app may open and more money for its day (owner decision 1294;
// go_apps_save.go), the person's own key of a provider and what agents may do with it (owner decision 1449;
// provider_key_presence.go), and each change of who may do what in a Team: a role, another admin's change, the rights of an own
// role, turning own roles on, a person's removal, an invite, and the Team's deletion (owner decision 1316;
// identity_role_change.go, team_roles_on.go, config_member_remove_browser.go, identity_member_invite_browser.go,
// identity_team_deletion.go). The network's log asks a countersignature for most of those, but only of a device that has
// a presence key, and a browser without one would sign with nobody asked.
//
// What a person does in their own cloud from a browser is asked for here too: with the key where it costs money or loses
// data, and by a press in the key origin's sheet where it does neither (press; cloud_confirm.go). So is a repository that
// they show to their Team, by a press (repo_shown.go), and a readable copy of all that they have, always with the key
// (takeout_page.go).
//
// An app and ur ask for none here: their own confirmation stands before the save. They are asked once a host sets who
// asks the person (SetHarnessSavePresence).

package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The standing instructions' text, also an empty one.
	HarnessSaveInstructions HarnessSave = "instructions"
	// A remembered text the person changed.
	HarnessSaveMemoryText HarnessSave = "memory_text"
	// Memory, switched on again.
	HarnessSaveMemoryOn HarnessSave = "memory_on"
	// Defaults that let an agent start more runs beside each other.
	HarnessSaveParallel HarnessSave = "parallel_defaults"
	// Defaults that let an agent work longer.
	HarnessSaveDeadline HarnessSave = "deadline_defaults"
	// A mentor, chosen or changed.
	HarnessSaveMentor HarnessSave = "mentor"
	// A reviewer, chosen, changed or taken away: results then go out unreviewed.
	HarnessSaveReviewer HarnessSave = "reviewer"
	// A version of a program, also one that somebody else wrote.
	HarnessSaveProgram HarnessSave = "program"
	// How each run of a program is refined, or that it is no longer (RefineProgram).
	HarnessSaveProgramRefine HarnessSave = "program_refine"
	// Which models agents use, and how.
	HarnessSaveModels HarnessSave = "models"
	// The settings that a device left open which was removed, each as the person was shown it (ConfirmMemberSettings).
	HarnessSaveSettings HarnessSave = "settings"
	// What a provider sees, accepted for every later run.
	HarnessSaveDisclosure HarnessSave = "disclosure"
	// A provider that the whole network stops using, or uses again.
	HarnessSavePolicy HarnessSave = "policy"
	// The rule that opens a blocked endpoint, added to the network's policy.
	HarnessSaveAccessRule HarnessSave = "access_rule"
	// Any other change of the network's policy: its rules, groups and own roles.
	HarnessSaveAccessRules HarnessSave = "access_rules"
	// A share with another network: what is given, taken, turned on or used.
	HarnessSaveNetworkShare HarnessSave = "network_share"
	// Old versions of files: what is deleted, and when, or a deletion that is stopped (old_version_acts.go).
	HarnessSaveOldVersions HarnessSave = "old_versions"
	// A change of who may do what in the Team, by its exact statements.
	HarnessSaveTeamChange HarnessSave = "team_change"
	// An invite into the Team, by its address, role and days (MakeMemberInvite).
	HarnessSaveTeamInvite HarnessSave = "team_invite"
	// An auth key whose devices nobody is asked about, by its exact statement and its name (MakePreApprovedAuthKey).
	HarnessSaveTeamAuthKey HarnessSave = "team_auth_key"
	// A repository that the Team sees from then on, by its name (confirmRepoShown).
	HarnessSaveTeamRepository HarnessSave = "team_repository"
	// Whether the Team's members may use provider keys of their own (SetMemberProviderKeys).
	HarnessSaveTeamOwnKeys HarnessSave = "team_own_keys"
	// The deletion of the whole Team (ConfirmTeamDeletion).
	HarnessSaveTeamDelete HarnessSave = "team_delete"
	// A Team's own roles, turned on for good.
	HarnessSaveTeamRoles HarnessSave = "team_roles"
	// An address that a Go app may open, for whom and for how long.
	HarnessSaveGoAppPublish HarnessSave = "go_app_publish"
	// A Go app's file that starts on another device of the person's, and goes on there.
	HarnessSaveGoAppRunOn HarnessSave = "go_app_run_on"
	// More money that a Go app may spend in a day.
	HarnessSaveGoAppBudget HarnessSave = "go_app_budget"
	// A machine in the person's own cloud: made, started, stopped, resized or deleted.
	HarnessSaveOwnCloud HarnessSave = "own_cloud"
	// The person's own key of a provider, connected or replaced, or let do more: a higher limit or none, another model.
	HarnessSaveProviderKey HarnessSave = "provider_key"
	// What opens git hosts outside URnetwork to the person's agents: an SSH key, a repository, a host's key
	// (git_host_presence.go).
	HarnessSaveGitHost HarnessSave = "git_host"
	// A password, key or token that the person typed for a service, which a run may ask to use (human_input_management.go).
	HarnessSavePrivateValue HarnessSave = "private_value"
	// A sign-in to a connected service on ur.io (oauth_page_sign_in.go).
	HarnessSaveConnection HarnessSave = "connection"
	// A readable copy of everything the person has (takeout_page.go).
	HarnessSaveTakeout HarnessSave = "takeout"
	// What goes to URnetwork's support without a question to the person: the messages and logs of their agents, or automatic
	// failure reports, turned on (support_sources_person.go, support_sources_auto.go). Turning one off takes no presence.
	HarnessSaveSupport HarnessSave = "support"
	// Automatic approvals turned on, whose confirmation every other device checks (safety_modes_proof.go). Turning them to
	// ask takes no presence.
	HarnessSaveApprovals HarnessSave = "approvals"

	// The prompt a person gave a run, which its record keeps as a program's first version: takes no presence.
	harnessSaveRunPrompt HarnessSave = "run_prompt"
)

// Whom the disclosure of id lets later runs send work to, empty for one that names nobody (listeners:publish).
func harnessSaveProvider(id string) string {
	family, slug, _ := strings.Cut(id, ":")
	switch ComputeDisclosureFamily(family) {
	case ComputeDisclosureFamilySearch, ComputeDisclosureFamilyInference, ComputeDisclosureFamilyEnclave, ComputeDisclosureFamilyConnect,
		ComputeDisclosureFamilyHarness, ComputeDisclosureFamilyPlan:
		return slug
	case ComputeDisclosureFamilyLimitedUse:
		provider, _, _ := limitedUseYesOf(slug)
		return provider
	}
	return ""
}

// The local domain of a save's presence check, and its body's version. Nothing signed under it leaves the device: the one
// proof that does has a purpose of its own (safety_modes_proof.go).
const (
	harnessSavePurpose = "harness-save"
	harnessSaveVersion = 1
	// How long a question waits for its answer.
	harnessSaveWait = 2 * time.Minute
)

// Random bytes of one question, which no other question's answer is over.
type harnessSaveNonce [16]byte

// One save: what it is, and whether it needs the person's presence over the value it replaces, which one that doesn't
// say always does.
type harnessSaving struct {
	save    HarnessSave
	accepts string
	content []byte
	needed  func(read *MemberHarnessConfigRead) bool
	// what the person confirms, line by line, made from the values that are written (harness_save_facts.go). A browser asks
	// for no save without; set before confirm
	facts []*ApprovalLine
	// whether the person was shown what turns automatic approvals on, so that a browser may ask them for its proof
	provesApprovals bool
	// where the person's answer is kept for the next attempt of this very save, nil where each write asks for itself
	answer *harnessSaveAnswer
}

// A person's answer to one save, kept over the attempts of its write alone.
type harnessSaveAnswer struct {
	// the presence key that answered, none before an answer, and the vault it answered for
	keyId   []byte
	vaultId Id
}

// Asks for the person's presence before a save, ending with ctx: ur.io's page Worker sets it as it opens. From then on
// this device writes nothing that agents follow without a declaration (openHarnessSave), as every browser does.
func (self *Sidecar) SetHarnessSavePresence(presence func(ctx context.Context, step *HarnessSaveStep) SidecarPresenceCheck) {
	if presence == nil {
		self.savePresence.Store(nil)
		return
	}
	self.savePresence.Store(&presence)
}

// Asks for the person's press in the key origin's own sheet, nil once it came, ending with ctx. ur.io's page Worker sets it
// beside SetHarnessSavePresence.
func (self *Sidecar) SetHarnessSavePress(press func(ctx context.Context, step *HarnessSaveStep) error) {
	if press == nil {
		self.savePress.Store(nil)
		return
	}
	self.savePress.Store(&press)
}

// Whether this device is a browser's, where the page may say anything: only the key origin's sheet and the passkey count.
func (self *Sidecar) asksInBrowser() bool {
	return harnessSavesInBrowser || self != nil && self.savePresence.Load() != nil
}

// One save from its first check to its write. A lost race has the writer start over, and the person isn't asked again.
type harnessSaveGate struct {
	sidecar   *Sidecar
	saving    *harnessSaving
	confirmed bool
}

// The gate of a save that starts now. Both writers of what agents follow, the member's config and their programs, take
// one for each save, so what nobody declared is refused in a browser wherever it comes from. An app and ur have the
// person confirm a save before it reaches the core, and are asked nothing. A nil Sidecar has nobody to ask.
func (self *Sidecar) openHarnessSave(saving *harnessSaving) (*harnessSaveGate, error) {
	asks := self.asksInBrowser()
	if asks && saving == nil {
		return nil, fmt.Errorf("%w: a browser saves only what the person confirmed", ErrHarnessConfigRefused)
	}
	return &harnessSaveGate{sidecar: self, saving: saving, confirmed: !asks}, nil
}

// Whether the save, to a file that reads as read, waits for the person.
func (self *harnessSaveGate) waits(read *MemberHarnessConfigRead) bool {
	return !self.confirmed && (self.saving.needed == nil || self.saving.needed(read))
}

// Whether the save may ask for the proof that turns automatic approvals on in a browser.
func (self *harnessSaveGate) provesApprovals() bool {
	return self.saving != nil && self.saving.provesApprovals
}

// Has the person confirm the save's content for vaultId, once.
func (self *harnessSaveGate) confirm(ctx context.Context, vaultId Id) error {
	if self.confirmed {
		return nil
	}
	if self.sidecar == nil {
		return fmt.Errorf("%w: nobody to ask", ErrSidecarActPresence)
	}
	if !self.sidecar.harnessSaveAnswered(self.saving.answer, vaultId) {
		if err := self.sidecar.checkHarnessSavePresence(ctx, vaultId, self.saving); err != nil {
			return err
		}
	}
	self.confirmed = true
	return nil
}

// Has the person press for the save in the key origin's own sheet, once: for one that costs nobody money and loses nothing.
// ErrSidecarActPresence for everything else, and ErrHarnessConfigRefused, with nobody asked, where nothing says what it does.
func (self *harnessSaveGate) press(ctx context.Context) error {
	if self.confirmed {
		return nil
	}
	if self.sidecar == nil {
		return fmt.Errorf("%w: nobody to ask", ErrSidecarActPresence)
	}
	step := &HarnessSaveStep{Save: self.saving.save, Accepts: self.saving.accepts, Facts: self.saving.facts}
	if err := checkHarnessSaveFacts(step.Save, step.Facts); err != nil {
		return err
	}
	press := self.sidecar.savePress.Load()
	if press == nil {
		return fmt.Errorf("%w: nobody to ask", ErrSidecarActPresence)
	}
	pressCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.sidecar.clock.AfterFunc(harnessSaveWait, cancel)
	defer stop()
	err := (*press)(pressCtx, step)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err == nil {
		err = pressCtx.Err()
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	self.confirmed = true
	return nil
}

// Has a live presence key of this device's member confirm the save's bytes. ErrSidecarActPresence for everything else.
func (self *Sidecar) checkHarnessSavePresence(ctx context.Context, vaultId Id, saving *harnessSaving) error {
	evidence, err := self.askHarnessSavePresence(ctx, &HarnessSaveStep{Save: saving.save, Accepts: saving.accepts, Facts: saving.facts}, harnessSavePurpose,
		func(nonce harnessSaveNonce, networkId, memberId, sidecarId Id) []byte {
			return harnessSaveBody(nonce, networkId, memberId, vaultId, saving)
		})
	if err == nil && saving.answer != nil {
		*saving.answer = harnessSaveAnswer{keyId: evidence.GetKeyId(), vaultId: vaultId}
	}
	return err
}

// Whether the person answered for this save to vaultId in an earlier attempt, with a key that still counts: what moved the
// config on may have taken the key, or this device's right, with it.
func (self *Sidecar) harnessSaveAnswered(answer *harnessSaveAnswer, vaultId Id) bool {
	if answer == nil || len(answer.keyId) == 0 || answer.vaultId != vaultId {
		return false
	}
	authority, identity, own, err := (&ApprovalApprover{sidecar: self}).standing()
	return err == nil && approverPresenceKey(authority, identity, own)(answer.keyId) != nil
}

// Asks the person for step: a live presence key of this device's member countersigns body under purpose, body over the
// question's own bytes and the network, the member and this device. ErrSidecarActPresence for everything else, and
// ErrHarnessConfigRefused, with nobody asked, where nothing says what the save does.
func (self *Sidecar) askHarnessSavePresence(ctx context.Context, step *HarnessSaveStep, purpose string,
	body func(nonce harnessSaveNonce, networkId, memberId, sidecarId Id) []byte) (*bridge.WebAuthnEvidence, error) {
	if err := checkHarnessSaveFacts(step.Save, step.Facts); err != nil {
		return nil, err
	}
	saveCtx := ctx
	ctx, cancel := context.WithCancel(saveCtx)
	defer cancel()
	// forgotten as this returns, whatever the answer, but by the one save whose proof is kept
	var nonce harnessSaveNonce
	rand.Read(nonce[:])
	var check SidecarPresenceCheck
	if presence := self.savePresence.Load(); presence != nil {
		check = (*presence)(ctx, step)
	}
	authority, identity, own, err := (&ApprovalApprover{sidecar: self}).standing()
	if err != nil {
		return nil, err
	}
	stop := self.clock.AfterFunc(harnessSaveWait, cancel)
	defer stop()
	evidence, err := self.presenceCountersignature(purpose, bridge.SignedType_SIGNED_HUMAN_INPUT,
		body(nonce, identity.NetworkId, own.MemberId, identity.SidecarId), check, approverPresenceKey(authority, identity, own), step.Facts)
	if err != nil {
		return nil, err
	}
	// an answer can overtake the end of what it was asked for, and of its time
	if err := saveCtx.Err(); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%w: the answer came too late", ErrSidecarActPresence)
	}
	return evidence, nil
}

// The version, the question's own bytes, the network, the member and the vault, each fixed in size, then the save's name
// after its size, then the content.
func harnessSaveBody(nonce harnessSaveNonce, networkId, memberId, vaultId Id, saving *harnessSaving) []byte {
	body := append([]byte{harnessSaveVersion}, nonce[:]...)
	body = append(body, networkId.Bytes()...)
	body = append(body, memberId.Bytes()...)
	body = append(body, vaultId.Bytes()...)
	body = binary.BigEndian.AppendUint32(body, uint32(len(saving.save)))
	body = append(body, saving.save...)
	return append(body, saving.content...)
}

// More runs beside each other than the stored defaults allow.
func (self HarnessParallelDefaults) raises(from HarnessParallelDefaults) bool {
	hedges := map[HarnessHedge]int{HarnessHedgeOff: 0, HarnessHedgeAuto: 1, HarnessHedgeOn: 2}
	starts := map[HarnessWhenBusy]int{HarnessWhenBusyQueue: 0, HarnessWhenBusyAuto: 1, HarnessWhenBusyNew: 2}
	return hedges[from.Hedge] < hedges[self.Hedge] || starts[from.WhenBusy] < starts[self.WhenBusy]
}

// More time than the stored defaults allow, for a run or for what an agent may ask for.
func (self HarnessDeadlineDefaults) raises(from HarnessDeadlineDefaults) bool {
	return from.DefaultMinutes < self.DefaultMinutes || from.ProposalCapMinutes < self.ProposalCapMinutes
}
