//go:build !ios_extension && !sidecar_http

// What a person confirms with their presence key in a browser, in the lines of an approval page (approval_lines.go): who,
// what and how much, beside the save's name. Whoever runs the page could show one change and have another confirmed, so the
// key origin's sheet says these and never a word of the page (owner decisions 1441 and 1463):
//
//	made      where the save is made, from the very values that are written or signed after it: a save's by its writer
//	          (harnessSaving.facts), those of the network's log from the statements' own bytes (signedActFacts)
//	bound     by the bytes that the key signs (presence_act_signs.go), so the lines of one question never stand over another
//	whole     what can't be made is said by a line of its own (HarnessSaveWordNotRead). A save without a line is refused
//	          before anybody is asked. A text that agents follow is there to its last character, or says how many are missing
//	people    a person is the address that the network's signed policy gives them, and their id. Without one the line says
//	          so: an address that the page or ur.io has for them is no fact
//	outside   others' words are escaped as an approval's are (approval_compute_untrusted.go). A name is one line, cut in its
//	          middle with a mark
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The ids of the lines, beside approval_lines.go's (ApprovalLineMember, ApprovalLineUntil and others).
const (
	// What happens, a HarnessSaveWord* id: one save or act can do several things, each with an entry of its own.
	HarnessSaveFactAct = "act"
	// A person's address, and the role that they hold afterwards. ApprovalLineWas is the one until now.
	HarnessSaveFactAddress = "address"
	HarnessSaveFactRole    = "role"
	// An own role of the Team, by its id, the rights that it gets and loses, and how many signatures the change takes.
	HarnessSaveFactOwnRole = "own_role"
	// The group at the sign-in provider that a role follows, as the policy writes it.
	HarnessSaveFactGroup      = "group"
	HarnessSaveFactGains      = "gains"
	HarnessSaveFactLoses      = "loses"
	HarnessSaveFactSignatures = "signatures_needed"
	// How many admins must sign a change of the Team from now on.
	HarnessSaveFactAdminsNeeded = "admins_needed"
	// A registered key and a delegation, each by its id in the log.
	HarnessSaveFactKey        = "registered_key"
	HarnessSaveFactDelegation = "delegation"
	// From when what a device or an agent did doesn't count.
	HarnessSaveFactUndoneFrom = "undone_from"
	// The SHA-256 of a machine's own key, which its people can compare.
	HarnessSaveFactIdentityKey = "identity_key"
	// The network or the Team, by the name in this device's own token and its id.
	HarnessSaveFactNetwork = "network"
	// How many days an invite holds.
	HarnessSaveFactDays = "days_valid"
	// How many devices an auth key lets in, and what the Team calls it.
	HarnessSaveFactKeyDevices = "key_devices"
	HarnessSaveFactKeyName    = "key_name"
	// The changed lines of the network's policy, and whom a name in it stands for from now on.
	HarnessSaveFactPolicyLines = "policy_lines"
	HarnessSaveFactStandsFor   = "stands_for"
	// Who decides about a request, how many of them, and for how many minutes at most.
	HarnessSaveFactApprover    = "approver"
	HarnessSaveFactApprovers   = "approvers"
	HarnessSaveFactMostMinutes = "most_minutes"
	// The devices that pause until they are updated.
	HarnessSaveFactPauses = "pauses"
	// the devices whose address changes, which reconnect then
	HarnessSaveFactReconnects = "reconnects"
	// The texts that agents follow: the instructions, a remembered text, and a program's version.
	HarnessSaveFactInstructions = "instructions"
	HarnessSaveFactMemory       = "memory"
	HarnessSaveFactVersion      = "program_version"
	// A mentor, what agents do beside each other, and the minutes they work.
	HarnessSaveFactMentor       = "mentor"
	HarnessSaveFactHedge        = "hedge"
	HarnessSaveFactMinutes      = "minutes"
	HarnessSaveFactMinutesAsked = "minutes_asked"
	// A Go app.
	HarnessSaveFactGoApp = "go_app"
	// Old versions of files that a person deletes, or such a deletion that they stop: the place the file or folder is in,
	// how many versions, the files beside the one named, and until when it can be stopped.
	HarnessSaveFactPlace       = "place"
	HarnessSaveFactOldVersions = "old_versions"
	HarnessSaveFactMoreFiles   = "more_files"
	HarnessSaveFactStopUntil   = "stop_until"
	// What this device alone has of the files, and never stored, that goes too.
	HarnessSaveFactUnsent = "unsent"
	// How many devices and proxies of other people lose their connection.
	HarnessSaveFactClients = "clients"
	// What a device's removal makes unreadable for good (identity_revoke_loses.go): that it does, and how many of each.
	HarnessSaveFactFilesLost    = "files_lost"
	HarnessSaveFactLostProjects = "lost_projects"
	HarnessSaveFactLostVaults   = "lost_vaults"
	HarnessSaveFactLostOthers   = "lost_others"
	// What the change of a person may lose for good (config_inbox_keys.go): an inbox, the Team's record or a repo, and why.
	HarnessSaveFactInboxKeys = "inbox_keys"
	// What goes for good with an enclave that agents worked in.
	HarnessSaveFactWorkLost = "work_lost"
	// What access to a repository by name lets somebody do, a harnessSaveWordAccess* id (repo_access_facts.go).
	HarnessSaveFactAccess = "access"
	// A repository's rules for folders (repo_folders_facts.go): whom one is about, what they may change after it, whether
	// everybody whom no rule names changes files everywhere, and how many more changes the sheet doesn't say.
	HarnessSaveFactWho      = "folder_who"
	HarnessSaveFactMayWrite = "folder_may"
	HarnessSaveFactOthers   = "folder_others"
	HarnessSaveFactMore     = "folder_more"
	// How many people a role of the rules has.
	HarnessSaveFactRolePeople = "folder_people"
	// Why somebody asks for it, in their words.
	HarnessSaveFactReason = "reason"
	// How many characters of the value before it aren't there.
	HarnessSaveFactCut = "characters_cut"
)

// The words of the lines, beside approval_lines.go's.
const (
	HarnessSaveWordNotRead = ApprovalWordNotRead
	// The signed policy has no address for the person.
	HarnessSaveWordUnsigned = "address_unsigned"
	// What happens.
	HarnessSaveWordMemberAdmitted  = "member_admitted"
	HarnessSaveWordMemberRemoved   = "member_removed"
	HarnessSaveWordMemberInvited   = "member_invited"
	HarnessSaveWordKeyLetsIn       = "auth_key_lets_in"
	HarnessSaveWordMemberSuspended = "member_suspended"
	HarnessSaveWordMemberRestored  = "member_restored"
	HarnessSaveWordClientsRemoved  = "clients_removed"
	// HarnessSaveFactInboxKeys' own: which one, and where its keys stand.
	HarnessSaveWordInboxGroup        = "inbox_group"
	HarnessSaveWordInboxAdmin        = "inbox_admin"
	HarnessSaveWordInboxMoved        = "inbox_moved"
	HarnessSaveWordTeamRecord        = "team_record"
	HarnessSaveWordKeysNobody        = "keys_nobody"
	HarnessSaveWordKeysWaiting       = "keys_waiting"
	HarnessSaveWordKeysMoved         = "keys_moved"
	HarnessSaveWordKeysMovedWaiting  = "keys_moved_waiting"
	HarnessSaveWordRoleChanged       = "role_changed"
	HarnessSaveWordRightsChanged     = "rights_changed"
	HarnessSaveWordRoleFollows       = "role_follows"
	HarnessSaveWordRoleFollowsNone   = "role_follows_none"
	HarnessSaveWordOwnRolesOn        = "own_roles_on"
	HarnessSaveWordAddressMovesOn    = "address_moves_on"
	HarnessSaveWordTeamDeleted       = "team_deleted"
	HarnessSaveWordDeviceAdmitted    = "device_admitted"
	HarnessSaveWordEnclaveAdmitted   = "enclave_admitted"
	HarnessSaveWordDeviceRevoked     = "device_revoked"
	HarnessSaveWordDeviceSuspended   = "device_suspended"
	HarnessSaveWordDeviceUnsuspended = "device_unsuspended"
	HarnessSaveWordRecoveryCode      = "recovery_code_set"
	HarnessSaveWordRuleAdded         = "rule_added"
	HarnessSaveWordRequestRuleAdded  = "request_rule_added"
	HarnessSaveWordRuleRemoved       = "rule_removed"
	HarnessSaveWordPolicyChanged     = "policy_changed"
	HarnessSaveWordProviderStopped   = "provider_stopped"
	HarnessSaveWordProviderResumed   = "provider_resumed"
	HarnessSaveWordOwnKeysOn         = "own_keys_on"
	HarnessSaveWordOwnKeysOff        = "own_keys_off"
	HarnessSaveWordShareInvited      = "share_invited"
	HarnessSaveWordShareAccepted     = "share_accepted"
	HarnessSaveWordShareTurnedOn     = "share_turned_on"
	HarnessSaveWordShareUsed         = "share_used"
	HarnessSaveWordShareEnded        = "share_ended"
	HarnessSaveWordMemoryOn          = "memory_on"
	HarnessSaveWordRefineOn          = "refine_on"
	HarnessSaveWordRefineOff         = "refine_off"
	HarnessSaveWordSupportAgents     = "support_agents_on"
	HarnessSaveWordSupportLogs       = "support_logs_on"
	HarnessSaveWordSupportReports    = "support_reports_on"
	HarnessSaveWordApprovalsOn       = "automatic_approvals"
	HarnessSaveWordVersionsDeleted   = "versions_deleted"
	HarnessSaveWordDeletionStopped   = "deletion_stopped"
	HarnessSaveWordEverythingCopied  = "everything_copied"
	// A deletion that begins at once and can't be stopped.
	HarnessSaveWordAtOnce       = "at_once"
	HarnessSaveWordAdminsNeeded = "admins_needed_changed"
	// What a person's enclave can do: all that their own devices can read and change.
	HarnessSaveWordEnclaveReach      = "enclave_reach"
	HarnessSaveWordKeyRevoked        = "key_revoked"
	HarnessSaveWordSshKeyRevoked     = "ssh_key_revoked"
	HarnessSaveWordKeyRegistered     = "key_registered"
	HarnessSaveWordDeviceConfirmed   = "device_confirmed"
	HarnessSaveWordOwnerConfirmed    = "owner_confirmed"
	HarnessSaveWordRecoveryStopped   = "recovery_stopped"
	HarnessSaveWordDelegationRevoked = "delegation_revoked"
	// What it did since it was lost counts no more.
	HarnessSaveWordUndone = "undone"
	// The person whose device this is.
	HarnessSaveWordYou = "you"
	// One signature has to be an Owner's, and is none yet.
	HarnessSaveWordOwnerNeeded = "owner_needed"
	// What somebody loses whose access ends for now.
	HarnessSaveWordAccessEnds = "access_ends"
	// Access to a repository by name.
	HarnessSaveWordAccessGiven     = "access_given"
	HarnessSaveWordAccessTakenBack = "access_taken_back"
	// Who may change files in which folders of a repository.
	HarnessSaveWordFolderRules = "folder_rules"
	// Nobody can open these files any more, on any device.
	HarnessSaveWordFilesLost = "files_lost"
	// Everything on an enclave's machine, and what its agents haven't pushed.
	HarnessSaveWordWorkLost = "work_lost"
	// Another network that nobody can name yet: whoever has the invite's code.
	HarnessSaveWordCodeHolder = "code_holder"
	// Every agent of the person.
	HarnessSaveWordAllAgents = "all_agents"
	// A kind of request, before its name: kind_enclave_delete.
	harnessSaveWordKind = "kind_"
	// A built-in role, before its name in TeamAccess: role_admin.
	harnessSaveWordRole = "role_"
	// One right, before its name: right_policy.
	harnessSaveWordRight = "right_"
	// Access to a repository, before its name in a request: access_reader, access_writer, access_deposit.
	harnessSaveWordAccess = "access_"
)

const (
	// The longest name or title a line shows, in characters.
	harnessSaveNameMaxCount = 240
	// The longest text a line shows, above every bound of a text that agents follow.
	harnessSaveTextMaxCount = 1 << 18
	// The lines of the policy around a changed one.
	aclPolicyLinesContext = 3
	// The most pairs of lines that a policy's change is compared by. Past it the whole middle is shown as changed.
	aclPolicyLinesMaxPairs = 1 << 22
)

// Others' text on one line, for a line that names something: escaped, and cut in its middle with a mark, with a second value
// that says how many characters are missing.
func approvalFactText(id string, text string) []*ApprovalNoteValue {
	text = ApprovalUntrustedText(text)
	count := utf8.RuneCountInString(text)
	if count <= harnessSaveNameMaxCount {
		return []*ApprovalNoteValue{approvalContent(id, text)}
	}
	runes, half := []rune(text), harnessSaveNameMaxCount/2
	return []*ApprovalNoteValue{
		approvalContent(id, string(runes[:half])+"…"+string(runes[count-half:])),
		{Id: HarnessSaveFactCut, Kind: ApprovalValueCount, Number: int64(count - 2*half)},
	}
}

// Others' text of several lines, whole. Past the bound its end is cut with a mark, as approvalFactText's middle is.
func approvalFactWhole(id string, text string) []*ApprovalNoteValue {
	cut := 0
	if count := utf8.RuneCountInString(text); harnessSaveTextMaxCount < count {
		cut = count - harnessSaveTextMaxCount
		text = string([]rune(text)[:harnessSaveTextMaxCount]) + "…"
	}
	values := []*ApprovalNoteValue{approvalContent(id, strings.Join(ApprovalUntrustedLines(text), "\n"))}
	if 0 < cut {
		values = append(values, &ApprovalNoteValue{Id: HarnessSaveFactCut, Kind: ApprovalValueCount, Number: int64(cut)})
	}
	return values
}

// The lines of one save. Each thing that it does is a part, numbered where there are several. The zero value is ready.
type harnessSaveFacts struct {
	approvalBodyLines
	parts int
	// what a removal's loss is read from, the log's newest state and this device's person, set for the statements of an act
	authority SidecarAuthority
	state     *ConfigState
	ownId     Id
	// adds what a statement about access to a repository does, and answers whether this device can say it; set for the
	// statements of an act too (repo_access_facts.go)
	repoAccess func(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, access *repoAccessStatement) bool
	// the same for the end of an access to a session (team_agents_sheet.go)
	sessionAccess func(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, message proto.Message) bool
	// the same for a repository's rules for folders (repo_folders_facts.go)
	folderRules func(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, rules *protocol.RepoPrefixRules) bool
}

// Starts the next thing that the save does.
func (self *harnessSaveFacts) part(word string, text string) *harnessSaveFacts {
	self.parts += 1
	self.entry = self.parts
	self.word(HarnessSaveFactAct, HarnessSaveFactAct, word, text)
	return self
}

// The lines, without a number where all of them are of one thing.
func (self *harnessSaveFacts) made() []*ApprovalLine {
	if self.parts < 2 && !slices.ContainsFunc(self.lines, func(line *ApprovalLine) bool { return line.Entry == 0 }) {
		for _, line := range self.lines {
			line.Entry = 0
		}
	}
	return self.lines
}

// Adds a name or a title that somebody chose; a line that says so where there is none.
func (self *harnessSaveFacts) name(id string, text string) *harnessSaveFacts {
	if strings.TrimSpace(text) == "" {
		return self.unread(id)
	}
	self.add(id, id, approvalFactText(id, text)...)
	return self
}

// Adds a list of names; the line's word for none where it is empty.
func (self *harnessSaveFacts) names(id string, texts []string) *harnessSaveFacts {
	values := []*ApprovalNoteValue{}
	for _, text := range texts {
		values = append(values, approvalFactText(id, text)...)
	}
	if len(values) == 0 {
		values = append(values, approvalLineWord(ApprovalWordNone, "none"))
	}
	self.add(id, id, values...)
	return self
}

// Adds a text whole; the word for none where it is empty.
func (self *harnessSaveFacts) whole(id string, text string) *harnessSaveFacts {
	if text == "" {
		self.word(id, id, ApprovalWordNone, "none")
		return self
	}
	self.add(id, id, approvalFactWhole(id, text)...)
	return self
}

// Says that this device couldn't find out what the line would hold.
func (self *harnessSaveFacts) unread(id string) *harnessSaveFacts {
	self.word(id, id, HarnessSaveWordNotRead, "couldn't be read on this device")
	return self
}

// Adds a time, or that there is no end where it is 0.
func (self *harnessSaveFacts) until(millis int64) *harnessSaveFacts {
	if millis == 0 {
		self.word(ApprovalLineUntil, ApprovalLineUntil, ApprovalWordNoEnd, "no end")
		return self
	}
	self.add(ApprovalLineUntil, ApprovalLineUntil, &ApprovalNoteValue{Id: ApprovalLineUntil, Kind: ApprovalValueTime, Number: millis})
	return self
}

// Adds a network by its id, and by the name that names it, "" for none.
func (self *harnessSaveFacts) network(id string, name string, networkId Id) *harnessSaveFacts {
	values := []*ApprovalNoteValue{}
	if name != "" {
		values = approvalFactText(id, name)
	}
	self.add(id, id, append(values, &ApprovalNoteValue{Id: id, Kind: ApprovalValueCode, Text: networkId.String()})...)
	return self
}

// Adds devices by their ids, and by the names that names has for them, which their owners chose.
func (self *harnessSaveFacts) devices(id string, names map[Id]string, sidecarIds ...Id) *harnessSaveFacts {
	values := []*ApprovalNoteValue{}
	for _, sidecarId := range sidecarIds {
		if name := names[sidecarId]; name != "" {
			values = append(values, approvalFactText(id, name)...)
		}
		values = append(values, &ApprovalNoteValue{Id: id, Kind: ApprovalValueDevice, Text: sidecarId.String()})
	}
	if len(values) == 0 {
		return self.unread(id)
	}
	self.add(id, id, values...)
	return self
}

// Adds an address as it is reached: its domain in the letters that a browser asks for.
func (self *harnessSaveFacts) address(addresses ...string) *harnessSaveFacts {
	texts := []string{}
	for _, address := range addresses {
		text, _ := ApprovalUntrustedAddress(address)
		texts = append(texts, text)
	}
	return self.names(HarnessSaveFactAddress, texts)
}

// Adds a person: the address that the signed policy gives them, that it gives none, or that it is the person of this device,
// and their id. view is nil where this device can't read the policy.
func (self *harnessSaveFacts) person(view *TeamAccessView, memberId Id) *harnessSaveFacts {
	if self.ownId == memberId && memberId != (Id{}) {
		self.word(HarnessSaveFactAddress, HarnessSaveFactAddress, HarnessSaveWordYou, "you")
	} else if view == nil {
		self.unread(HarnessSaveFactAddress)
	} else if addresses := view.memberAddresses(memberId); len(addresses) != 0 {
		self.address(addresses...)
	} else {
		self.word(HarnessSaveFactAddress, HarnessSaveFactAddress, HarnessSaveWordUnsigned, "the network has signed no address for this person")
	}
	self.add(ApprovalLineMember, ApprovalLineMember, &ApprovalNoteValue{Id: ApprovalLineMember, Kind: ApprovalValueMember, Text: memberId.String()})
	return self
}

// Adds a built-in role by its name in TeamAccess, "" for none.
func (self *harnessSaveFacts) role(id string, name string) *harnessSaveFacts {
	if name == "" {
		self.word(id, id, ApprovalWordNone, "none")
		return self
	}
	self.word(id, id, harnessSaveWordRole+name, name)
	return self
}

// Adds the rights by their names; none for no right.
func (self *harnessSaveFacts) rights(id string, names []string) *harnessSaveFacts {
	values := []*ApprovalNoteValue{}
	for _, name := range names {
		values = append(values, approvalLineWord(harnessSaveWordRight+name, name))
	}
	if len(values) != 0 {
		self.add(id, id, values...)
	}
	return self
}

// Adds whose agents a setting is for: one by its name, or all of the person's.
func (self *harnessSaveFacts) agent(name string) *harnessSaveFacts {
	if name == "" {
		self.word(ApprovalLineAgent, ApprovalLineAgent, HarnessSaveWordAllAgents, "all of your agents")
		return self
	}
	return self.name(ApprovalLineAgent, name)
}

// Adds the model of a line by its canonical name, whose first part is the provider, and the provider by itself.
func (self *harnessSaveFacts) model(id string, model string, provider string) *harnessSaveFacts {
	if model == "" || model == "none" {
		self.word(id, id, ApprovalWordNone, "none")
	} else {
		self.name(id, model)
	}
	if provider != "" {
		self.name(ApprovalLineProvider, provider)
	}
	return self
}

// The access view of this device, nil where it can't read the network's policy now.
func (self *Sidecar) factsView() *TeamAccessView {
	view, err := self.teamAccessView()
	if err != nil {
		return nil
	}
	return view
}

// What the statements of an act of the network's log do at this device's newest verified state, each by its own bytes: a
// proposal's by what it proposes, a cosignature's by what waits for it. Nil where none of them can be said here: a browser
// then asks nobody.
func (self *Sidecar) signedActFacts(statements []*sidecarActStatement) []*ApprovalLine {
	facts, view, names, read := &harnessSaveFacts{authority: self.authority(), repoAccess: self.addRepoAccessFacts, sessionAccess: self.addSessionAccessFacts, folderRules: self.addFolderRulesFacts}, self.factsView(), self.deviceNames(), false
	if holder, ok := facts.authority.(configStateAuthority); ok {
		facts.state = holder.configVerifiedState()
	}
	facts.ownId, _ = self.OwnMemberId()
	for _, statement := range statements {
		if statement.forApi && 1 < len(statements) {
			// the log's own statement beside it says the same
			continue
		}
		read = facts.statement(view, names, statement.purpose, statement.signedType, statement.body) || read
	}
	if !read {
		return nil
	}
	return facts.made()
}

// The lines of what the act does, for the sheet that asks for the person's key: nil, so that nobody is asked, where its
// statements can't be said.
func (self *sidecarAct) facts() []*ApprovalLine {
	lines := self.sidecar.signedActFacts(self.statements)
	if lines == nil {
		return nil
	}
	if 0 < len(lines) {
		lost := &harnessSaveFacts{}
		// of the last thing that the act does
		lost.entry = lines[len(lines)-1].Entry
		for _, loss := range self.losses {
			lost.inboxKeys(loss)
		}
		lines = append(lines, lost.lines...)
	}
	return append(lines, self.adds...)
}

// Whether a browser's sheet names all that the act loses for good. Nobody is asked to confirm a loss that it doesn't, since
// a page's word is no proof that they were shown it. Their key confirms the sheet, also where the log asks for none
// (confirmTeam).
func (self *sidecarAct) saysLosses() bool {
	if len(self.losses) == 0 || !self.sidecar.asksInBrowser() {
		return true
	}
	said := 0
	for _, line := range self.facts() {
		if line.Id == HarnessSaveFactInboxKeys {
			said += 1
		}
	}
	return said == len(self.losses)
}

// Adds what one row that holds an act says.
func (self *harnessSaveFacts) inboxKeys(loss *InboxKeys) {
	word := func(id string, text string) *ApprovalNoteValue {
		return &ApprovalNoteValue{Id: id, Kind: ApprovalValueWord, Text: text}
	}
	values := []*ApprovalNoteValue{}
	switch loss.Kind() {
	case "moved":
		values = append(values, word(HarnessSaveWordInboxMoved, "a project"))
		if loss.Name != "" {
			values = append(values, approvalFactText(HarnessSaveFactInboxKeys, loss.Name)...)
		}
	case InboxKindRecord:
		values = append(values, word(HarnessSaveWordTeamRecord, "the Team's record"))
	case "admin":
		values = append(values, word(HarnessSaveWordInboxAdmin, "the admin inbox"))
	default:
		values = append(values, word(HarnessSaveWordInboxGroup, "a shared inbox"))
	}
	values = append(values, &ApprovalNoteValue{Id: HarnessSaveFactInboxKeys, Kind: ApprovalValueCode, Text: loss.RepoId.String()})
	switch {
	case loss.Moved && loss.Keys == InboxKeysWaiting:
		values = append(values, word(HarnessSaveWordKeysMovedWaiting, "this device hasn't read what was moved into it yet, and nobody else can sign for that"))
	case loss.Moved:
		values = append(values, word(HarnessSaveWordKeysMoved, "what was moved into it can no longer be read on a device that starts or joins later"))
	case loss.Keys == InboxKeysNobody:
		values = append(values, word(HarnessSaveWordKeysNobody, "nobody who stays can read it"))
	default:
		values = append(values, word(HarnessSaveWordKeysWaiting, "this device doesn't have its keys yet, and maybe nobody who stays has"))
	}
	self.add(HarnessSaveFactInboxKeys, HarnessSaveFactInboxKeys, values...)
}

// Whether the lines of these statements say that files are lost. Nobody is asked to confirm a loss that they don't.
func (self *Sidecar) saysFilesLost(statements []*sidecarActStatement) bool {
	return slices.ContainsFunc(self.signedActFacts(statements), func(line *ApprovalLine) bool { return line.Id == HarnessSaveFactFilesLost })
}

// Adds what one statement does, and answers whether this device can say it. One that it can't is there by its type's name.
func (self *harnessSaveFacts) statement(view *TeamAccessView, names map[Id]string, purpose string, signedType bridge.SignedType, body []byte) bool {
	unknown := func() bool {
		name := strings.ToLower(strings.TrimPrefix(signedType.String(), "SIGNED_"))
		self.part(name, name).unread(ApprovalLineDetails)
		return false
	}
	if signedType == bridge.SignedType_SIGNED_MEMBER_ACT {
		return self.memberAct(view, body) || unknown()
	}
	message, err := ParseConfigStatement(purpose, signedType, body)
	if err != nil {
		return unknown()
	}
	if self.named(view, names, message) {
		return true
	}
	if access := repoAccessStatementOf(message); access != nil && self.repoAccess != nil {
		return self.repoAccess(self, view, names, access) || unknown()
	}
	if self.sessionAccess != nil && self.sessionAccess(self, view, names, message) {
		return true
	}
	if rules, ok := message.(*protocol.RepoPrefixRules); ok && self.folderRules != nil {
		return self.folderRules(self, view, names, rules) || unknown()
	}
	if view == nil {
		return unknown()
	}
	if delegation, ok := message.(*protocol.Delegation); ok {
		return self.keyLetsIn(view, delegation) || unknown()
	}
	state := view.source.State
	statement, needed, needsOwner := &configStatement{signedType: signedType, purpose: purpose, body: message}, 1, false
	switch message := message.(type) {
	case *protocol.AuthorityProposal:
		proposed := bridge.SignedType(message.GetStatementType())
		proposedMessage, err := ParseConfigStatement(configStatementTypes[proposed].purpose, proposed, message.GetStatement())
		if err != nil {
			return unknown()
		}
		statement = &configStatement{signedType: proposed, purpose: configStatementTypes[proposed].purpose, body: proposedMessage}
		needed, _ = state.Threshold()
		signed := *statement
		signed.signers, signed.timeMs = []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: view.source.SidecarId}}, max(state.TimeMs(), view.nowMs)
		needsOwner = state.lacksOwner(&signed)
	case *protocol.AuthorityCosign:
		id := [sha256.Size]byte{}
		copy(id[:], message.GetProposalId())
		held := state.proposals[id]
		if held == nil {
			return unknown()
		}
		proposal := view.proposal(held)
		statement, needed, needsOwner = held.statement, proposal.Needed, proposal.NeedsOwner
	}
	if !self.named(view, names, statement.body) {
		change := &TeamAccessProposal{}
		view.describe(change, statement)
		if !change.Shown || !self.change(view, names, change) {
			return unknown()
		}
	}
	signatures := []*ApprovalNoteValue{}
	if 1 < needed {
		signatures = append(signatures, &ApprovalNoteValue{Id: HarnessSaveFactSignatures, Kind: ApprovalValueCount, Number: int64(needed)})
	}
	if needsOwner {
		signatures = append(signatures, approvalLineWord(HarnessSaveWordOwnerNeeded, "an Owner has to sign it too"))
	}
	if len(signatures) != 0 {
		self.add(HarnessSaveFactSignatures, HarnessSaveFactSignatures, signatures...)
	}
	return true
}

// The log's newest state that this device verified, an empty one where it has none.
func (self *harnessSaveFacts) stateOf(view *TeamAccessView) *ConfigState {
	switch {
	case view != nil:
		return view.source.State
	case self.state != nil:
		return self.state
	}
	return &ConfigState{}
}

// Adds what api is asked to do by a statement of its own (identity_member_act.go): to whom, by the address that the signed
// policy has for them and not by a page's, with the role that they hold in the Team, and what they lose.
func (self *harnessSaveFacts) memberAct(view *TeamAccessView, body []byte) bool {
	act := &protocol.MemberAct{}
	if proto.Unmarshal(body, act) != nil {
		return false
	}
	if act.GetKind() == protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE_CLIENTS {
		self.part(HarnessSaveWordClientsRemoved, "devices or proxies of other people lose their connection to the Team")
		self.add(HarnessSaveFactClients, HarnessSaveFactClients, &ApprovalNoteValue{Id: HarnessSaveFactClients, Kind: ApprovalValueCount, Number: int64(act.GetClientCount())})
		return true
	}
	memberId, err := IdFromBytes(act.GetMemberId())
	if err != nil {
		return false
	}
	switch act.GetKind() {
	case protocol.MemberActKind_MEMBER_ACT_KIND_REMOVE:
		self.part(HarnessSaveWordMemberRemoved, "a person is removed").person(view, memberId)
		return true
	case protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND:
		self.part(HarnessSaveWordMemberSuspended, "a person's access to the Team ends for now")
	case protocol.MemberActKind_MEMBER_ACT_KIND_RESTORE:
		self.part(HarnessSaveWordMemberRestored, "a person gets their access to the Team back")
	default:
		return false
	}
	self.person(view, memberId).role(HarnessSaveFactRole, teamAccessRoleName(self.stateOf(view).members[memberId].GetRole()))
	if act.GetKind() == protocol.MemberActKind_MEMBER_ACT_KIND_SUSPEND {
		self.word(ApprovalLineDetails, ApprovalLineDetails, HarnessSaveWordAccessEnds, "it ends now, on all their devices, and can be given back")
	}
	return true
}

// Adds what a statement does that itself names its device, person, key or agent, which takes no policy to say. False for
// any other, and for one of these that this device can't tell.
func (self *harnessSaveFacts) named(view *TeamAccessView, names map[Id]string, message proto.Message) bool {
	state := self.stateOf(view)
	id, change := func(idBytes []byte) *Id {
		if id, err := IdFromBytes(idBytes); err == nil {
			return &id
		}
		return nil
	}, ""
	var sidecarId, memberId *Id
	switch message := message.(type) {
	case *bridge.SidecarRevoke:
		change, sidecarId = TeamAccessChangeDeviceRevoke, id(message.GetSidecarId())
	case *bridge.Suspend:
		change, sidecarId = TeamAccessChangeSuspend, id(message.GetSubject())
	case *bridge.Unsuspend:
		change, sidecarId = TeamAccessChangeUnsuspend, id(message.GetSubject())
	case *protocol.RecoveryBind, *protocol.RecoveryRebind:
		if view != nil {
			// which also finds one that another code overtook
			return false
		}
		memberBytes, _, _, _, _ := configRecoveryBindingFields(message)
		if memberId = id(memberBytes); memberId == nil {
			return false
		}
		return self.change(view, names, &TeamAccessProposal{Change: TeamAccessChangeRecoveryCode, MemberId: memberId})
	case *protocol.KeyRevoke:
		row := state.keys[string(message.GetKeyId())]
		switch row.GetPurpose() {
		case bridge.KeyPurpose_KEY_PURPOSE_PRESENCE:
			self.part(HarnessSaveWordKeyRevoked, "a passkey is removed")
		case bridge.KeyPurpose_KEY_PURPOSE_SSHSIG, bridge.KeyPurpose_KEY_PURPOSE_SSH:
			self.part(HarnessSaveWordSshKeyRevoked, "an SSH key is removed")
		default:
			return false
		}
		if signerId := id(row.GetSigner()); signerId != nil {
			self.devices(ApprovalLineDevice, names, *signerId)
		}
		self.code(HarnessSaveFactKey, message.GetKeyId())
		return true
	case *protocol.KeyRegister:
		if memberId = id(message.GetMemberId()); memberId == nil || message.GetPurpose() != bridge.KeyPurpose_KEY_PURPOSE_PRESENCE {
			return false
		}
		self.part(HarnessSaveWordKeyRegistered, "a passkey is added").person(view, *memberId).code(HarnessSaveFactKey, message.GetKeyId()).until(message.GetNotAfter())
		return true
	case *protocol.AdmissionConfirm:
		return self.confirmed(view, names, HarnessSaveWordDeviceConfirmed, "a new device is confirmed", id(message.GetSidecarId()))
	case *protocol.OwnerConfirm:
		return self.confirmed(view, names, HarnessSaveWordOwnerConfirmed, "a new device is confirmed by its person", id(message.GetSidecarId()))
	case *protocol.RecoveryVeto:
		proposalId := [sha256.Size]byte{}
		copy(proposalId[:], message.GetProposalId())
		held := state.proposals[proposalId]
		if held == nil {
			return false
		}
		memberBytes, _, _, _, _ := configRecoveryBindingFields(held.statement.body)
		if memberId = id(memberBytes); memberId == nil {
			return false
		}
		self.part(HarnessSaveWordRecoveryStopped, "a recovery is stopped").person(view, *memberId)
		return true
	case *protocol.DelegationRevoke:
		self.part(HarnessSaveWordDelegationRevoked, "an agent's access is taken back").code(HarnessSaveFactDelegation, message.GetDelegationId())
		if sinceN := message.GetSinceN(); sinceN != 0 {
			self.undoneFrom(nil, sinceN)
		}
		return true
	default:
		return false
	}
	if sidecarId == nil {
		return false
	}
	self.change(view, names, &TeamAccessProposal{Change: change, SidecarId: sidecarId})
	if revoke, ok := message.(*bridge.SidecarRevoke); ok && revoke.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
		self.undoneFrom(sidecarId, revoke.GetSinceN())
		self.filesLost(revoke)
	}
	return true
}

// Adds an auth key whose devices are let in without a question: their role, how many, and until when. False for any other
// Delegation, and for a role that the policy doesn't name.
func (self *harnessSaveFacts) keyLetsIn(view *TeamAccessView, delegation *protocol.Delegation) bool {
	tags := []string{}
	for _, tagBytes := range delegation.GetTagIds() {
		key := view.tagKey(tagBytes)
		if key == "" {
			return false
		}
		tags = append(tags, key)
	}
	if len(tags) == 0 || delegation.GetForward() != nil || len(delegation.GetGoApp()) != 0 {
		return false
	}
	self.part(HarnessSaveWordKeyLetsIn, "devices that show a new auth key are let in without a question").names(ApprovalLineTag, tags)
	self.number(HarnessSaveFactKeyDevices, HarnessSaveFactKeyDevices, int64(delegation.GetMaxAdmits()))
	self.until(delegation.GetNotAfter())
	return true
}

// Adds an id or a key's name as the log has it.
func (self *harnessSaveFacts) code(id string, held []byte) *harnessSaveFacts {
	self.add(id, id, &ApprovalNoteValue{Id: id, Kind: ApprovalValueCode, Text: hex.EncodeToString(held)})
	return self
}

// Adds that a device is confirmed, and whose the log says it is.
func (self *harnessSaveFacts) confirmed(view *TeamAccessView, names map[Id]string, word string, text string, sidecarId *Id) bool {
	if sidecarId == nil {
		return false
	}
	self.part(word, text).devices(ApprovalLineDevice, names, *sidecarId)
	if memberId, err := IdFromBytes(self.stateOf(view).sidecars[*sidecarId].GetMemberId()); err == nil {
		self.person(view, memberId)
	} else {
		self.unread(HarnessSaveFactAddress)
	}
	return true
}

// Adds that what a device or an agent did from entry n on counts no more, and when that entry was. sidecarId is nil for an
// agent's. A start after the newest entry is the one from which nothing that the device brought is lost.
func (self *harnessSaveFacts) undoneFrom(sidecarId *Id, n uint64) {
	self.word(ApprovalLineDetails, ApprovalLineDetails, HarnessSaveWordUndone, "what it did since it was lost counts no more")
	at := time.Time{}
	if revokes, ok := self.authority.(SidecarRevokeAuthority); ok {
		found := false
		if at, found = revokes.EntryTime(n); !found && sidecarId != nil && self.authority.Pin().GetVersion() < n {
			at = deviceKeepsFromTime(self.authority, *sidecarId)
		}
	}
	if at.IsZero() {
		self.unread(HarnessSaveFactUndoneFrom)
		return
	}
	self.add(HarnessSaveFactUndoneFrom, HarnessSaveFactUndoneFrom, &ApprovalNoteValue{Id: HarnessSaveFactUndoneFrom, Kind: ApprovalValueTime, Number: at.UnixMilli()})
}

// Adds a change of the network's people or devices as the access view describes it, and answers whether there are lines for
// its kind.
func (self *harnessSaveFacts) change(view *TeamAccessView, names map[Id]string, change *TeamAccessProposal) bool {
	switch change.Change {
	case TeamAccessChangeRoles:
		if change.NeededAfter != 0 {
			self.part(HarnessSaveWordAdminsNeeded, "how many admins must sign changes").
				count(ApprovalLineWas, ApprovalLineWas, change.NeededBefore)
			self.count(HarnessSaveFactAdminsNeeded, HarnessSaveFactAdminsNeeded, change.NeededAfter)
		}
		for _, role := range change.Roles {
			self.part(HarnessSaveWordRoleChanged, "a person's role changes").person(view, role.MemberId).
				role(ApprovalLineWas, role.Before).role(HarnessSaveFactRole, role.After)
		}
		if len(change.Roles) == 0 && change.NeededAfter == 0 {
			self.part(HarnessSaveWordRoleChanged, "a person's role changes").unread(HarnessSaveFactAddress)
		}
	case TeamAccessChangeMemberAdmit:
		if change.RoleBefore == "" {
			self.part(HarnessSaveWordMemberAdmitted, "a person is let in").person(view, *change.MemberId)
		} else {
			self.part(HarnessSaveWordRoleChanged, "a person's role changes").person(view, *change.MemberId).role(ApprovalLineWas, change.RoleBefore)
		}
		self.role(HarnessSaveFactRole, change.Role)
	case TeamAccessChangeMemberRemove:
		self.part(HarnessSaveWordMemberRemoved, "a person is removed").person(view, *change.MemberId).
			role(ApprovalLineWas, teamAccessRoleName(view.source.State.Member(*change.MemberId).GetRole()))
	case TeamAccessChangeRoleRights:
		if len(change.People) == 0 {
			self.part(HarnessSaveWordRightsChanged, "what a role may do changes").ownRole(view, *change.RoleId).rights(HarnessSaveFactRole, change.RightsAfter)
		}
		for _, person := range change.People {
			self.part(HarnessSaveWordRightsChanged, "what a role may do changes").ownRole(view, *change.RoleId).person(view, person.MemberId).
				rights(HarnessSaveFactGains, person.Gains).rights(HarnessSaveFactLoses, person.Loses)
		}
	case TeamAccessChangeRoleFollow:
		if change.Follows {
			self.part(HarnessSaveWordRoleFollows, "a role is taken from who leaves a group at the sign-in provider")
		} else {
			self.part(HarnessSaveWordRoleFollowsNone, "a role follows no group at the sign-in provider any more")
		}
		if change.RoleId != nil {
			self.ownRole(view, *change.RoleId)
		} else {
			self.role(HarnessSaveFactRole, change.Role)
		}
		if change.Follows {
			self.name(HarnessSaveFactGroup, change.FollowGroup)
		} else {
			self.word(HarnessSaveFactGroup, HarnessSaveFactGroup, ApprovalWordNone, "none")
		}
	case TeamAccessChangeDeviceAdmit:
		self.part(HarnessSaveWordDeviceAdmitted, "a device is let in").devices(ApprovalLineDevice, names, *change.SidecarId)
		if change.MemberId != nil {
			self.person(view, *change.MemberId)
		}
		if 0 < len(change.Tags) {
			self.names(ApprovalLineTag, change.Tags)
		}
	case TeamAccessChangeEnclaveAdmit:
		self.part(HarnessSaveWordEnclaveAdmitted, "a person's cloud computer is let in").devices(ApprovalLineDevice, names, *change.SidecarId).
			person(view, *change.MemberId)
		tags := []*ApprovalNoteValue{}
		for _, tag := range change.Tags {
			tags = append(tags, approvalFactText(ApprovalLineTag, tag)...)
		}
		self.add(ApprovalLineTag, ApprovalLineTag, append(tags, &ApprovalNoteValue{Id: ApprovalLineTag, Kind: ApprovalValueCode, Text: change.Enclave.TagId.String()})...)
		self.add(HarnessSaveFactIdentityKey, HarnessSaveFactIdentityKey,
			&ApprovalNoteValue{Id: HarnessSaveFactIdentityKey, Kind: ApprovalValueCode, Text: change.Enclave.IdentityKeySha256})
		self.until(change.Enclave.NotAfterMs).
			word(ApprovalLineDetails, ApprovalLineDetails, HarnessSaveWordEnclaveReach, "it can read and change all that the person's own devices can")
	case TeamAccessChangeDeviceRevoke:
		self.part(HarnessSaveWordDeviceRevoked, "a device is removed").devices(ApprovalLineDevice, names, *change.SidecarId)
	case TeamAccessChangeSuspend, TeamAccessChangeUnsuspend:
		// the log names a person and one of their devices alike
		person, again := self.stateOf(view).Member(*change.SidecarId) != nil, change.Change == TeamAccessChangeUnsuspend
		switch {
		case person && again:
			self.part(HarnessSaveWordMemberRestored, "a person gets their access to the Team back").person(view, *change.SidecarId)
		case person:
			self.part(HarnessSaveWordMemberSuspended, "a person's access to the Team ends for now").person(view, *change.SidecarId)
		case again:
			self.part(HarnessSaveWordDeviceUnsuspended, "a device goes on").devices(ApprovalLineDevice, names, *change.SidecarId)
		default:
			self.part(HarnessSaveWordDeviceSuspended, "a device is paused").devices(ApprovalLineDevice, names, *change.SidecarId)
		}
	case TeamAccessChangeRecoveryCode:
		self.part(HarnessSaveWordRecoveryCode, "a person gets a recovery code").person(view, *change.MemberId)
	default:
		return false
	}
	return true
}

// Adds what no device opens any more once this removal of a device that somebody else may have used is signed, and how many of
// each kind, as the removal's own plan finds them in the log. Where this device can't look, the line says so.
func (self *harnessSaveFacts) filesLost(revoke *bridge.SidecarRevoke) {
	var target *AclSidecar
	sidecarId, err := IdFromBytes(revoke.GetSidecarId())
	if err == nil && self.authority != nil {
		target = self.authority.Admission(sidecarId)
	}
	if target == nil {
		self.unread(HarnessSaveFactFilesLost)
		return
	}
	if loses := deviceRevokeLosesOf(self.authority, target, sidecarId, revoke.GetSinceN()); loses != nil {
		self.word(HarnessSaveFactFilesLost, HarnessSaveFactFilesLost, HarnessSaveWordFilesLost, "nobody can open these files any more, on any device")
		self.count(HarnessSaveFactLostProjects, HarnessSaveFactLostProjects, loses.Projects)
		self.count(HarnessSaveFactLostVaults, HarnessSaveFactLostVaults, loses.Vaults)
		self.count(HarnessSaveFactLostOthers, HarnessSaveFactLostOthers, loses.Others)
	}
}

// Adds a role of the Team's own by the name that the signed policy gives it, and by its id.
func (self *harnessSaveFacts) ownRole(view *TeamAccessView, roleId Id) *harnessSaveFacts {
	values := []*ApprovalNoteValue{}
	for _, role := range view.roles {
		if role.RoleId != nil && *role.RoleId == roleId {
			values = approvalFactText(HarnessSaveFactOwnRole, role.Name)
		}
	}
	self.add(HarnessSaveFactOwnRole, HarnessSaveFactOwnRole, append(values, &ApprovalNoteValue{Id: HarnessSaveFactOwnRole, Kind: ApprovalValueCode, Text: roleId.String()})...)
	return self
}

// What a save of the network's policy changes: each rule that comes or goes, whom a name stands for from now on, and the
// changed lines of the document, which hold everything else too. further adds what the save does beside the document.
func aclPolicyFacts(before []byte, after []byte, resolutions []AclSaveResolution, further ...func(facts *harnessSaveFacts)) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	was, wasRead := aclPolicyRulesOf(before)
	now, nowRead := aclPolicyRulesOf(after)
	if !wasRead || !nowRead {
		// beside one that doesn't read, every rule of the other would seem to come or go
		was, now = nil, nil
	}
	for text, rule := range aclPolicyRulesBeside(now, was) {
		word, english := HarnessSaveWordRuleAdded, "a rule is added"
		if strings.HasPrefix(text, TeamAccessRuleRequest) {
			word, english = HarnessSaveWordRequestRuleAdded, "a rule is added, for requests"
		}
		facts.part(word, english).rule(rule)
	}
	for _, rule := range aclPolicyRulesBeside(was, now) {
		facts.part(HarnessSaveWordRuleRemoved, "a rule is removed").rule(rule)
	}
	facts.part(HarnessSaveWordPolicyChanged, "the network's policy changes")
	if !wasRead || !nowRead {
		facts.unread(ApprovalLineDetails)
	}
	for _, resolution := range resolutions {
		values := append(approvalFactText(HarnessSaveFactStandsFor, resolution.Text), &ApprovalNoteValue{
			Id: HarnessSaveFactStandsFor, Kind: ApprovalValueCode, Text: resolution.Id.String(),
		})
		facts.add(HarnessSaveFactStandsFor, HarnessSaveFactStandsFor, values...)
	}
	facts.whole(HarnessSaveFactPolicyLines, aclPolicyChangedLines(string(before), string(after)))
	for _, add := range further {
		add(facts)
	}
	return facts.made()
}

// The rules of a policy's source by their kind and what they say, each with how often it is there, and whether the source
// reads.
func aclPolicyRulesOf(source []byte) (map[string][]*AclPolicyRuleFields, bool) {
	rules := map[string][]*AclPolicyRuleFields{}
	if len(source) == 0 {
		return rules, true
	}
	policy, err := ParseAclPolicy(source)
	if err != nil {
		return nil, false
	}
	add := func(kind string, rule *AclPolicyRuleFields) {
		if text, err := json.Marshal(rule); err == nil {
			key := kind + string(text)
			rules[key] = append(rules[key], rule)
		}
	}
	for i := range policy.Grants {
		add(TeamAccessRuleGrant, aclPolicyFieldsOfGrant(&policy.Grants[i]))
	}
	for i := range policy.Requests {
		add(TeamAccessRuleRequest, aclPolicyFieldsOfRequest(&policy.Requests[i]))
	}
	return rules, true
}

// The rules that are in rules more often than in others, in the order of what they say.
func aclPolicyRulesBeside(rules map[string][]*AclPolicyRuleFields, others map[string][]*AclPolicyRuleFields) func(yield func(string, *AclPolicyRuleFields) bool) {
	return func(yield func(string, *AclPolicyRuleFields) bool) {
		for _, key := range slices.Sorted(maps.Keys(rules)) {
			for range len(rules[key]) - len(others[key]) {
				if !yield(key, rules[key][0]) {
					return
				}
			}
		}
	}
}

// Adds a rule: for whom, to what, for which acts and ports, through what, how long, and who decides about a request.
func (self *harnessSaveFacts) rule(rule *AclPolicyRuleFields) {
	self.names(ApprovalLineConnectsFrom, rule.Src).names(ApprovalLineReaches, rule.Dst).names(ApprovalLineAllows, rule.Allow)
	if len(rule.Ports) != 0 {
		self.names("ports", rule.Ports)
	}
	if len(rule.Via) != 0 {
		self.names(ApprovalLineExits, rule.Via)
	}
	if len(rule.Approver) != 0 {
		self.names(HarnessSaveFactApprover, rule.Approver)
		self.count(HarnessSaveFactApprovers, HarnessSaveFactApprovers, rule.Approvers)
		self.count(HarnessSaveFactMostMinutes, HarnessSaveFactMostMinutes, int(rule.MaxExpiryMs/time.Minute.Milliseconds()))
		return
	}
	self.until(rule.ExpiresMs)
}

// The lines of a text that change, each behind its sign, with some of the lines around them: "…" stands for the rest.
func aclPolicyChangedLines(before string, after string) string {
	olds, news := strings.Split(before, "\n"), strings.Split(after, "\n")
	if before == "" {
		olds = nil
	}
	head := 0
	for head < min(len(olds), len(news)) && olds[head] == news[head] {
		head += 1
	}
	tail := 0
	for tail < min(len(olds), len(news))-head && olds[len(olds)-1-tail] == news[len(news)-1-tail] {
		tail += 1
	}
	type changedLine struct {
		sign byte
		text string
	}
	lines := []changedLine{}
	add := func(sign byte, texts ...string) {
		for _, text := range texts {
			lines = append(lines, changedLine{sign: sign, text: text})
		}
	}
	add(' ', olds[:head]...)
	oldMiddle, newMiddle := olds[head:len(olds)-tail], news[head:len(news)-tail]
	if aclPolicyLinesMaxPairs < len(oldMiddle)*len(newMiddle) {
		add('-', oldMiddle...)
		add('+', newMiddle...)
	} else {
		// the longest common subsequence, by its lengths from the end
		lengths := make([][]int, len(oldMiddle)+1)
		for i := range lengths {
			lengths[i] = make([]int, len(newMiddle)+1)
		}
		for i := len(oldMiddle) - 1; 0 <= i; i -= 1 {
			for j := len(newMiddle) - 1; 0 <= j; j -= 1 {
				if oldMiddle[i] == newMiddle[j] {
					lengths[i][j] = lengths[i+1][j+1] + 1
				} else {
					lengths[i][j] = max(lengths[i+1][j], lengths[i][j+1])
				}
			}
		}
		for i, j := 0, 0; i < len(oldMiddle) || j < len(newMiddle); {
			switch {
			case i < len(oldMiddle) && j < len(newMiddle) && oldMiddle[i] == newMiddle[j]:
				add(' ', oldMiddle[i])
				i, j = i+1, j+1
			case i < len(oldMiddle) && (j == len(newMiddle) || lengths[i][j+1] <= lengths[i+1][j]):
				add('-', oldMiddle[i])
				i += 1
			default:
				add('+', newMiddle[j])
				j += 1
			}
		}
	}
	add(' ', olds[len(olds)-tail:]...)

	near := make([]bool, len(lines))
	for i, line := range lines {
		if line.sign != ' ' {
			for k := max(0, i-aclPolicyLinesContext); k <= min(len(lines)-1, i+aclPolicyLinesContext); k += 1 {
				near[k] = true
			}
		}
	}
	shown, skipped := []string{}, false
	for i, line := range lines {
		if !near[i] {
			skipped = true
			continue
		}
		if skipped && len(shown) != 0 {
			shown = append(shown, "…")
		}
		skipped = false
		shown = append(shown, strings.TrimRight(string(line.sign)+" "+line.text, " "))
	}
	return strings.Join(shown, "\n")
}

// Adds what a share gives: each device, where it is reached and by what.
func (self *harnessSaveFacts) shared(names map[Id]string, targets []*BridgeShareListTarget) *harnessSaveFacts {
	for _, target := range targets {
		self.devices(ApprovalLineDevice, names, target.Host)
		where := target.Prefix.String()
		if !target.Prefix.IsValid() {
			self.unread(ApprovalLineReaches)
			continue
		}
		if target.Protocol != "" {
			where = strings.TrimSpace(where + " " + target.Protocol + " " + strings.Join(target.Ports, ", "))
		}
		self.name(ApprovalLineReaches, where)
	}
	if len(targets) == 0 {
		self.unread(ApprovalLineReaches)
	}
	return self
}

// What the addresses among a Go app's permissions open, on which device, for whom and until when.
func goAppPublishFacts(name string, names map[Id]string, permissions []*GoAppPermission) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	for _, permission := range permissions {
		if permission.Area != goAppAreaTls {
			continue
		}
		facts.parts += 1
		facts.entry = facts.parts
		facts.name(HarnessSaveFactGoApp, name).name(ApprovalLinePublicName, permission.Thing)
		if word := harnessSaveAudienceWords[permission.Audience]; word != "" {
			facts.word(ApprovalLineAudience, ApprovalLineAudience, word, permission.Audience)
		} else {
			facts.name(ApprovalLineAudience, permission.Audience)
		}
		if permission.DeviceId != nil {
			facts.devices(ApprovalLineDevice, names, *permission.DeviceId)
		}
		facts.until(permission.ExpiresMillis)
	}
	return facts.made()
}

// Which Go app starts on which device, and the addresses it keeps from the file before.
func goAppRunOnFacts(name string, names map[Id]string, deviceId Id, kept []*GoAppPermission) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	facts.name(HarnessSaveFactGoApp, name)
	facts.devices(ApprovalLineDevice, names, deviceId)
	return append(facts.made(), goAppPublishFacts(name, names, kept)...)
}

// What a Go app may spend in a day.
func goAppBudgetFacts(name string, nanoUsd int64) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	facts.name(HarnessSaveFactGoApp, name)
	facts.usd(ApprovalLineBudget, ApprovalLineBudget, uint64(max(nanoUsd, 0)))
	facts.word(ApprovalLineBudgetPeriod, ApprovalLineBudgetPeriod, ApprovalWordPerDay, "each day")
	return facts.made()
}

// A version of a program: its name, each agent's model and who advises and checks it, and the whole of what is written.
func programSaveFacts(program *Program, body proto.Message) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	facts.name(ApprovalLineProgram, program.Name)
	facts.entries(len(program.Agents), func(i int) {
		spec := &program.Agents[i].Spec
		facts.name(ApprovalLineAgent, spec.Name).model(ApprovalLineModel, spec.Model, "").whole(HarnessSaveFactInstructions, spec.Instructions)
		if spec.Mentor != "" {
			facts.model(HarnessSaveFactMentor, spec.Mentor, "")
		}
		if spec.Reviewer != nil {
			facts.reviewerChoice(*spec.Reviewer)
		}
	})
	return append(facts.lines, (&harnessSaveFacts{}).whole(HarnessSaveFactVersion, programSaveText(body)).lines...)
}

// Every field of what is written, by its name: a field that holds JSON as that, other bytes in hex.
func programSaveText(body proto.Message) string {
	var fieldsOf func(message protoreflect.Message) map[string]any
	valueOf := func(field protoreflect.FieldDescriptor, value protoreflect.Value) any {
		switch {
		case field.Message() != nil:
			return fieldsOf(value.Message())
		case field.Kind() == protoreflect.BytesKind && json.Valid(value.Bytes()):
			return json.RawMessage(value.Bytes())
		case field.Kind() == protoreflect.BytesKind:
			return hex.EncodeToString(value.Bytes())
		}
		return value.Interface()
	}
	fieldsOf = func(message protoreflect.Message) map[string]any {
		fields := map[string]any{}
		message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
			if field.IsList() {
				values := []any{}
				for i := range value.List().Len() {
					values = append(values, valueOf(field, value.List().Get(i)))
				}
				fields[string(field.Name())] = values
			} else {
				fields[string(field.Name())] = valueOf(field, value)
			}
			return true
		})
		return fields
	}
	text := &bytes.Buffer{}
	encoder := json.NewEncoder(text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(fieldsOf(body.ProtoReflect())); err != nil {
		return ""
	}
	return strings.TrimSpace(text.String())
}

// Adds who checks an agent's work, or that nobody does.
func (self *harnessSaveFacts) reviewerChoice(choice HarnessReviewer) *harnessSaveFacts {
	if !choice.On {
		self.word(ApprovalLineReviewer, ApprovalLineReviewer, ApprovalWordOff, "off")
		return self
	}
	return self.model(ApprovalLineReviewer, choice.Model, "")
}

// What a change of the settings of models writes: every setting by its name in the file, with its value.
func inferModelsFacts(change *InferModelsChange) []*ApprovalLine {
	facts, settings := &harnessSaveFacts{}, map[string]json.RawMessage{}
	encoded, err := json.Marshal(change)
	if err == nil {
		err = json.Unmarshal(encoded, &settings)
	}
	if err != nil {
		return facts.unread(ApprovalLineSetting).made()
	}
	for _, name := range slices.Sorted(maps.Keys(settings)) {
		facts.setTo(name, settings[name])
	}
	return facts.made()
}

// Adds one setting by its name in the file and its value there; the word for none for one that is taken away.
func (self *harnessSaveFacts) setTo(name string, value []byte) *harnessSaveFacts {
	values := approvalFactText(ApprovalLineSetting, name)
	if len(value) == 0 {
		values = append(values, approvalLineWord(ApprovalWordNone, "none"))
	} else {
		values = append(values, approvalFactWhole(ApprovalLineSetting, string(value))...)
	}
	self.add(ApprovalLineSetting, ApprovalLineSetting, values...)
	return self
}

// What the person's answers about settings that a device left open write: each setting by its name in the file, with the
// value that counts from now on, "none" for the default. The text that all agents follow stands as a text, and automatic
// approvals that go on stand by themselves too.
func memberSettingsFacts(answers []MemberSettingAnswer) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		approves := false
		for _, answer := range answers {
			text, value := "", bytes.TrimSpace(answer.Value)
			if bytes.Equal(value, []byte("null")) {
				value = nil
			}
			if answer.Name == harnessInstructionsKey && value != nil && json.Unmarshal(value, &text) == nil {
				facts.whole(HarnessSaveFactInstructions, text)
			} else {
				facts.setTo(answer.Name, value)
			}
			if mode, err := parseSafetyApprovalMode(value); answer.Name == harnessApprovalsKey && err == nil && mode == safetyApprovalModeAuto {
				approves = true
			}
		}
		if approves {
			facts.part(HarnessSaveWordApprovalsOn, "automatic approvals are turned on").agent("")
		}
	})
}

// The same facts for one line of its own.
func harnessSaveFact(add func(facts *harnessSaveFacts)) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	add(facts)
	return facts.made()
}

// A number of minutes that defaults hold.
func (self *harnessSaveFacts) minutes(id string, minutes int64) *harnessSaveFacts {
	self.number(id, id, minutes)
	return self
}

// Who a Go app's address is open to, by the audience's name in a permission.
var harnessSaveAudienceWords = map[string]string{
	TlsPublishAudienceMembers: ApprovalWordNetworkMembers, TlsPublishAudienceMembersDevice: ApprovalWordVerifiedMembers,
	TlsPublishAudienceLink: ApprovalWordSignedLink, TlsPublishAudienceInvited: ApprovalWordInvited, TlsPublishAudienceAccounts: ApprovalWordAnyAccount,
	TlsPublishAudiencePublic: ApprovalWordEveryone,
}

// Says what a request of kind does. A request is one thing, so the line has no number: the numbers beside it are those of
// the entries that the request's own page counts.
func (self *harnessSaveFacts) kind(kind SidecarActionKind) *harnessSaveFacts {
	name := approvalKindName(kind)
	self.word(HarnessSaveFactAct, HarnessSaveFactAct, harnessSaveWordKind+name, strings.ReplaceAll(name, "_", " "))
	return self
}

// What a request of this browser's own does, which its person's key approves with no approval page before it: the lines
// that the page would have, from the request's own bytes, without its ids and its deadline. nil where no browser asks.
func (self *ApprovalApprover) ownRequestFacts(ctx context.Context, request *StoredApprovalRequest) []*ApprovalLine {
	if !self.sidecar.asksInBrowser() {
		return nil
	}
	kind := SidecarActionKind(request.Action.Action.GetKind())
	facts := (&harnessSaveFacts{}).kind(kind)
	if render, _, err := self.render(ctx, request); err != nil || render == nil {
		facts.unread(ApprovalLineDetails)
	} else {
		for _, line := range render.pageLines() {
			if line.Support || line.Id == ApprovalLineAnswerBy {
				continue
			}
			if len(line.Values) == 0 {
				empty := *line
				empty.Values = []*ApprovalNoteValue{approvalLineWord(ApprovalWordNone, "none")}
				line = &empty
			}
			facts.lines = append(facts.lines, line)
		}
		if render.Kind == SidecarActionCalendarWrite {
			// its events stand on cards beside the page
			facts.unread(ApprovalLineDetails)
		}
	}
	if kind == SidecarActionEnclaveDelete {
		// the request names an incarnation that was let in, so agents may have worked there, and the page isn't to be trusted to say it
		facts.word(HarnessSaveFactWorkLost, HarnessSaveFactWorkLost, HarnessSaveWordWorkLost, "everything on its machine, and work that its agents haven't pushed to a repository")
	}
	return facts.made()
}

// What saves nothing without its lines.
func checkHarnessSaveFacts(save HarnessSave, facts []*ApprovalLine) error {
	if len(facts) == 0 || slices.ContainsFunc(facts, func(line *ApprovalLine) bool { return line == nil || len(line.Values) == 0 }) {
		return fmt.Errorf("%w: nothing says what %q does", ErrHarnessConfigRefused, save)
	}
	return nil
}

// Adds the network of this device by the name in its own token and its id: another one can have the same name.
func (self *Sidecar) networkFact(facts *harnessSaveFacts) {
	identity := self.Identity()
	if identity == nil {
		facts.unread(HarnessSaveFactNetwork)
		return
	}
	facts.network(HarnessSaveFactNetwork, self.TokenNetworkName(), identity.NetworkId)
}

// Automatic approvals, turned on for every agent of the person.
func approvalsOnFacts() []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordApprovalsOn, "automatic approvals are turned on").agent("")
	})
}

// Which provider's disclosure is accepted, its version, and its own words.
func (self *ComputeDisclosureRegistry) saveFacts(id string, version uint32) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		if provider := harnessSaveProvider(id); provider != "" {
			facts.name(ApprovalLineProvider, provider)
		} else {
			facts.name(ApprovalLineProvider, id)
		}
		if self == nil {
			facts.unread(ApprovalLineDisclosure)
			return
		}
		disclosure, err := self.Disclosure(id)
		if err != nil || disclosure.Version() != version {
			facts.unread(ApprovalLineDisclosure)
			return
		}
		text := disclosure.Text("en")
		if text == nil {
			facts.unread(ApprovalLineDisclosure)
			return
		}
		facts.whole(ApprovalLineDisclosure, strings.Join(slices.Concat([]string{text.Summary}, text.Exposed, text.Private), "\n"))
	})
}

// The names that stand for somebody or something else from now on.
func (self *AclSavePreview) changedResolutions() []AclSaveResolution {
	if self == nil {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(self.Resolutions), func(resolution AclSaveResolution) bool {
		return resolution.Id == resolution.PreviousId
	})
}
