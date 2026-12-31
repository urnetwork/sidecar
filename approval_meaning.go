//go:build !ios_extension

// What approving a request does, as sentences an app says in the person's language (owner decision 1161), each a note by
// its id with no value in it but a time: whom, where and how much stand on the lines (approval_lines.go), so that a name
// or an address somebody else chose is never part of our sentence. ApprovalRender.Meaning says the same in the terminal, in
// one English sentence with the values in it.
//
// Values nothing changes. Safe for concurrent use. On every leg but the ios_extension legs, as the render is.

package sidecar

import (
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The ids of what approving does.
const (
	// A device that waits to join the network, which is no request of the record (ApprovalAdmissionMeaning).
	ApprovalNoteDoesAdmitDevice = "does_admit_device"
	// Beside it where the device is a browser (ApprovalBrowserMeaning).
	ApprovalNoteDoesAdmitBrowser = "does_admit_browser"
	// A recovery that somebody started (ApprovalRecovery): whose code it was, the reader's own or another's; what
	// becomes of it, for an Owner's, whose code lets one device in by itself, for an Owner's that takes the other
	// signatures too, and for anybody else's; that this device can't stop it, since a code of the same
	// person's let it in; and when the new one gets in at the earliest.
	ApprovalNoteDoesRecoverMine     = "does_recover_mine"
	ApprovalNoteDoesRecoverAsk      = "does_recover_ask"
	ApprovalNoteDoesRecoverOwner    = "does_recover_owner"
	ApprovalNoteDoesRecoverCosign   = "does_recover_cosign"
	ApprovalNoteDoesRecoverSigned   = "does_recover_signed"
	ApprovalNoteDoesRecoverSameCode = "does_recover_same_code"
	ApprovalNoteDoesRecoverFrom     = "does_recover_from"
	// A recovery that went ahead though it was stopped, on a device that refuses it: what that costs this device, and that
	// removing the recovered one ends it.
	ApprovalNoteDoesRecoverRefused = "does_recover_refused"
	// The program's schedule asks, whatever the act is.
	ApprovalNoteDoesScheduled = "does_scheduled"
	// Mail: it is sent, an address is made, a list is left, and mail goes to a server that can't prove who it is.
	ApprovalNoteDoesSendMail = "does_send_mail"
	// Beside it, what the yes leaves standing: its recipients outside the network are approved (mail_approved.go, owner
	// decision 280), except by a computer's unlock.
	ApprovalNoteDoesMailAgain      = "does_mail_again"
	ApprovalNoteDoesCreateAddress  = "does_create_address"
	ApprovalNoteDoesUnsubscribe    = "does_unsubscribe"
	ApprovalNoteDoesMailUnverified = "does_mail_unverified"
	// What leaves for a web page, an agent, a command or a service.
	ApprovalNoteDoesOpenAddress  = "does_open_address"
	ApprovalNoteDoesSendEnclave  = "does_send_enclave"
	ApprovalNoteDoesSendMember   = "does_send_member"
	ApprovalNoteDoesSendDevice   = "does_send_device"
	ApprovalNoteDoesStartDevice  = "does_start_device"
	ApprovalNoteDoesStartEnclave = "does_start_enclave"
	ApprovalNoteDoesAttachedTask = "does_attached_task"
	ApprovalNoteDoesCallService  = "does_call_service"
	ApprovalNoteDoesSendReviewed = "does_send_reviewed"
	// A DNS record: a write takes the place of every value its name and type had, and a delete leaves none of them.
	ApprovalNoteDoesSetRecord    = "does_set_record"
	ApprovalNoteDoesDeleteRecord = "does_delete_record"
	// A budget, and a calendar's events: those whose switch is on, and for a session's first change to an account whose
	// service asks for one, that a yes to all of them holds for the session's further changes (calendar_session_yes.go).
	ApprovalNoteDoesRaiseBudget     = "does_raise_budget"
	ApprovalNoteDoesWriteEvents     = "does_write_events"
	ApprovalNoteDoesCalendarSession = "does_calendar_session"
	// How a device reaches the internet from then on, and what else that asks of it.
	ApprovalNoteDoesInternetOpen   = "does_internet_open"
	ApprovalNoteDoesInternetExits  = "does_internet_exits"
	ApprovalNoteDoesInternetKept   = "does_internet_kept"
	ApprovalNoteDoesInternetNone   = "does_internet_none"
	ApprovalNoteDoesInternetChange = "does_internet_change"
	ApprovalNoteDoesInternetAfter  = "does_internet_after"
	// A device that receives the network's mail from then on.
	ApprovalNoteDoesReceiveMail = "does_receive_mail"
	// Access between two networks, by which of them reaches the other, and to a device's agents.
	ApprovalNoteDoesShareOut     = "does_share_out"
	ApprovalNoteDoesShareIn      = "does_share_in"
	ApprovalNoteDoesManageAgents = "does_manage_agents"
	ApprovalNoteDoesSeeAgent     = "does_see_agent"
	ApprovalNoteDoesPromptAgent  = "does_prompt_agent"
	// An enclave: it is made, in the person's own cloud account where it names a region, and for an import; it reaches
	// the internet straight; it is deleted.
	ApprovalNoteDoesCreateEnclave = "does_create_enclave"
	ApprovalNoteDoesOwnCloud      = "does_own_cloud"
	ApprovalNoteDoesPriceUnknown  = "does_price_unknown"
	ApprovalNoteDoesImport        = "does_import"
	ApprovalNoteDoesStraight      = "does_straight"
	ApprovalNoteDoesDeleteEnclave = "does_delete_enclave"
	// A message to support, a program shared or run by the clock, and open work finished.
	ApprovalNoteDoesSupport      = "does_support"
	ApprovalNoteDoesShareProgram = "does_share_program"
	ApprovalNoteDoesSchedule     = "does_schedule"
	ApprovalNoteDoesFinishWork   = "does_finish_work"
	// A repository on an outside git host: that an agent asks for it, and what a yes opens, by why it is asked for
	// (GitHostAskReason).
	ApprovalNoteDoesGitUse     = "does_git_use"
	ApprovalNoteDoesGitList    = "does_git_list"
	ApprovalNoteDoesGitCloud   = "does_git_cloud"
	ApprovalNoteDoesGitSession = "does_git_session"
	ApprovalNoteDoesGitRun     = "does_git_run"
	ApprovalNoteDoesGitAway    = "does_git_away"
	// A push to one: that it only adds, or what it takes away there; that it changes what the host runs; and that the
	// session asked for it before.
	ApprovalNoteDoesPush           = "does_push"
	ApprovalNoteDoesReplaceCommits = "does_replace_commits"
	ApprovalNoteDoesDeleteRef      = "does_delete_ref"
	ApprovalNoteDoesMoveTag        = "does_move_tag"
	ApprovalNoteDoesHostRuns       = "does_host_runs"
	ApprovalNoteDoesPushAgain      = "does_push_again"

	// A file in a folder that the person gave their agents: what was in it is gone, or the file is.
	ApprovalNoteDoesGivenFolderReplace = "does_given_folder_replace"
	ApprovalNoteDoesGivenFolderDelete  = "does_given_folder_delete"

	// An assistant outside URnetwork: what it reads, that it may change things, and the code to compare. Whoever has the
	// address can ask at the same time, under the same name and site: the code alone tells them apart.
	ApprovalNoteDoesAssistantRead   = "does_assistant_read"
	ApprovalNoteDoesAssistantChange = "does_assistant_change"
	ApprovalNoteDoesAssistantCode   = "does_assistant_code"
	// The request for a cloud computer's address for them (acl_assistant_publish.go), which that computer files itself:
	// the approver's own device says these, by the address alone, and so also where it doesn't know who runs the computer.
	ApprovalNoteDoesAssistantsOpen = "does_assistants_open"
	ApprovalNoteDoesAssistantsWho  = "does_assistants_provider"

	// A map of a device's bridge: what is named is reached through it, or the whole internet is; and the request, of a
	// device older than the field, doesn't say which machine its port is on.
	ApprovalNoteDoesExpose         = "does_expose"
	ApprovalNoteDoesExposeInternet = "does_expose_internet"
	ApprovalNoteDoesExposeUnnamed  = "does_expose_unnamed"
	// A new repository that an agent asks for, and what it is for.
	ApprovalNoteDoesMakeRepository  = "does_make_repository"
	ApprovalNoteDoesRepositoryFiles = "does_repository_files"
	ApprovalNoteDoesRepositoryGit   = "does_repository_git"
)

// The English sentences by id.
var approvalMeaningSentences = map[string]string{
	ApprovalNoteDoesAdmitDevice:     "The new device gets access to your network. Approve only if it shows the same safety number.",
	ApprovalNoteDoesAdmitBrowser:    "This is a browser. While ur.io is open in it, the code that the site sends can act for the person who uses it, and can let in other devices that keep their access.",
	ApprovalNoteDoesRecoverMine:     "Somebody used your recovery code. If it wasn't you, it has to be stopped before the device gets in.",
	ApprovalNoteDoesRecoverAsk:      "Somebody used this person's recovery code. Ask them in another way whether it was them.",
	ApprovalNoteDoesRecoverOwner:    "The new device gets in three days after the recovery started, unless an Owner or another device of this person stops it.",
	ApprovalNoteDoesRecoverCosign:   "The new device gets in once three days have passed and enough admins have signed, unless an Owner or another device of this person stops it.",
	ApprovalNoteDoesRecoverSigned:   "The new device gets in once three days have passed and enough admins have signed, unless an Owner or an admin stops it.",
	ApprovalNoteDoesRecoverSameCode: "This device got in with one of this person's recovery codes, so denying doesn't stop this recovery. The new device then also needs an admin's signature. Another Owner can stop it, or a device of this person that got in another way.",
	ApprovalNoteDoesRecoverFrom:     "The device can get in from {time}.",
	ApprovalNoteDoesRecoverRefused:  "This recovery was stopped, so this device doesn't accept the new device. Until you remove the new device, this device gets no more changes to your network.",
	ApprovalNoteDoesScheduled:       "The program's schedule asks for your approval here.",
	ApprovalNoteDoesSendMail:        "Approving sends this email.",
	ApprovalNoteDoesMailAgain:       "After this, agents can send email from this address to these addresses outside your network without asking you again, unless they have read text from outside. Approving with a computer’s unlock allows this email only.",
	ApprovalNoteDoesCreateAddress:   "Approving creates this address.",
	ApprovalNoteDoesUnsubscribe:     "This asks the list to stop its mail to the address the message came to. The list learns nothing else, not even your IP address.",
	ApprovalNoteDoesMailUnverified:  "Mail to this domain is sent even though its server can't prove who it is. Someone in between could read it.",
	ApprovalNoteDoesSetRecord:       "This replaces every record that has this name and type.",
	ApprovalNoteDoesDeleteRecord:    "This deletes every record that has this name and type.",
	ApprovalNoteDoesOpenAddress:     "The agent put this address together itself. The site gets the whole address, with anything the agent wrote into it.",
	ApprovalNoteDoesSendEnclave:     "This goes into the enclave named here.",
	ApprovalNoteDoesSendMember:      "This goes to another member's agent.",
	ApprovalNoteDoesSendDevice:      "This goes to the device named here.",
	ApprovalNoteDoesStartDevice:     "An agent starts on the device named here. It works with that device’s files and programs until the task is done.",
	ApprovalNoteDoesStartEnclave:    "An agent starts in the enclave named here. It works with that enclave’s files and programs until the task is done.",
	ApprovalNoteDoesAttachedTask:    "The whole task goes to a session on that device. It runs on your plan, with that device's permissions.",
	ApprovalNoteDoesCallService:     "This goes to a service you connected, as your account.",
	ApprovalNoteDoesSendReviewed:    "The reviewer didn't pass this. If you approve, it still needs any other approval it usually needs.",
	ApprovalNoteDoesRaiseBudget:     "Up to the new budget can be spent after this.",
	ApprovalNoteDoesWriteEvents:     "Approving writes the events whose switch is on, and none of the others.",
	ApprovalNoteDoesCalendarSession: "If every switch is on, your yes also holds for the rest of this session on this calendar account. An event with other people in it still waits for you each time.",
	ApprovalNoteDoesInternetOpen:    "This device can reach the internet through URnetwork again.",
	ApprovalNoteDoesInternetExits:   "This device reaches the internet only through the exits named here.",
	ApprovalNoteDoesInternetKept:    "It has to keep its internet access through URnetwork turned on.",
	ApprovalNoteDoesInternetNone:    "This device can't reach the internet after this.",
	ApprovalNoteDoesInternetChange:  "This changes how this device reaches the internet.",
	ApprovalNoteDoesInternetAfter:   "It had read content from outside while it couldn't reach the internet.",
	ApprovalNoteDoesReceiveMail:     "This device receives your network's mail after this.",
	ApprovalNoteDoesShareOut:        "Your device can reach another network after this.",
	ApprovalNoteDoesShareIn:         "Another network can reach what is named here after this.",
	ApprovalNoteDoesManageAgents:    "This device can give tasks to the sessions there, steer them and stop them. They spend their sponsor's budget. It can't start new sessions or open a shell.",
	ApprovalNoteDoesSeeAgent:        "This device can see whether that one session works or waits, and nothing of what it works on.",
	ApprovalNoteDoesPromptAgent:     "This device can give that one session tasks and stop them. The session reads and changes the files it can use now, for this person too. What their tasks cost stops at the limit here, and none of them uses a plan of yours. For them it opens no web page, mail, calendar, connected service or shell, starts no other agent, and writes nothing where others in your team can read it. This person gets an answer only after you read it and send it. The files it changes stay, and you or your agents may run them later. What this person writes stays in the session too, and its agents read it at your next task there.",
	ApprovalNoteDoesCreateEnclave:   "This creates a private machine in the cloud.",
	ApprovalNoteDoesOwnCloud:        "Your own cloud account is billed for it.",
	ApprovalNoteDoesPriceUnknown:    "Its price isn't known here.",
	ApprovalNoteDoesImport:          "It runs what was imported, within the monthly budget named here. While it's stopped, it costs nothing.",
	ApprovalNoteDoesStraight:        "Its traffic goes to the internet straight from its provider, who can see which addresses it reaches.",
	ApprovalNoteDoesDeleteEnclave:   "The machine is destroyed with everything on it, and its settings are erased.",
	ApprovalNoteDoesSupport:         "Approving sends this message to support.",
	ApprovalNoteDoesShareProgram:    "People who have the link see the program as it is now, not what you change later.",
	ApprovalNoteDoesSchedule:        "The program runs at these times without asking you, within the limits named here, until it changes.",
	ApprovalNoteDoesFinishWork:      "Approving merges and pushes this work as the plan here says.",
	ApprovalNoteDoesGitUse:          "An agent asks to use the git repository named here.",
	ApprovalNoteDoesGitList:         "Your agents can read this repository from now on, until you remove it from your list. Each push still asks you.",
	ApprovalNoteDoesGitCloud:        "Agents on your cloud computers can read this repository from now on. What they read there can reach the internet.",
	ApprovalNoteDoesGitSession:      "This repository is on your list, but the session has read text from outside, which can mislead an agent. Approving allows it for this session.",
	ApprovalNoteDoesGitRun:          "This repository is on your list, but you didn't choose it for this scheduled program. Approving allows it for this run. To allow it for every run, change the program's schedule.",
	ApprovalNoteDoesGitAway:         "A cloud computer needs this repository now. Your SSH key stays on your devices, and none of them answered. Keep the app open after you approve.",
	ApprovalNoteDoesAssistantRead:   "This assistant can read these parts of your network from now on, and its company gets what it reads.",
	ApprovalNoteDoesAssistantChange: "It can also change files, sessions and settings there without asking. What reaches other people still asks you.",
	ApprovalNoteDoesAssistantsOpen:  "Claude, ChatGPT and other assistants can then ask to use your network through this cloud computer. You approve each one by itself.",
	ApprovalNoteDoesAssistantsWho:   "If this computer runs on Cathedral, URnetwork's account key and Cathedral's staff can run commands on it, so they could read what an assistant reads there.",
	ApprovalNoteDoesAssistantCode:   "Approve only if your browser shows this code now. Somebody else who has the address can ask too.",
	ApprovalNoteDoesPush:            "Approving sends this push to the git host, once.",
	ApprovalNoteDoesReplaceCommits:  "This push replaces commits that the git host has now.",
	ApprovalNoteDoesDeleteRef:       "This push deletes a branch or a tag on the git host.",
	ApprovalNoteDoesMoveTag:         "This push moves a tag that the git host has now.",
	ApprovalNoteDoesHostRuns:        "It changes files that tell the git host what to run.",
	ApprovalNoteDoesPushAgain:       "This session has asked for this same push before.",

	ApprovalNoteDoesGivenFolderReplace: "Approving replaces what is in this file now. Sidecar keeps no copy of it.",
	ApprovalNoteDoesGivenFolderDelete:  "Approving deletes this file. Sidecar keeps no copy of it.",

	ApprovalNoteDoesExpose:          "The devices your network's policy allows can reach what is named here, through the device named here.",
	ApprovalNoteDoesExposeInternet:  "The devices your network's policy allows can reach the internet through the device named here.",
	ApprovalNoteDoesExposeUnnamed:   "The request doesn't say which machine this port is on. It can be any machine that the device named here reaches.",
	ApprovalNoteDoesMakeRepository:  "An agent asks for a new, empty repository. Only you and your agents can open it.",
	ApprovalNoteDoesRepositoryFiles: "It is for files, and each one is saved as it is written.",
	ApprovalNoteDoesRepositoryGit:   "It is for Git, with commits and branches.",
}

// The note of an id of what approving does.
func approvalDoes(id string) *ApprovalNote {
	return approvalNoteSaying(id, approvalMeaningSentences[id])
}

// What letting in a device that waits does, for the page of its admission, which has no action to render.
func ApprovalAdmissionMeaning() *ApprovalNote {
	return approvalDoes(ApprovalNoteDoesAdmitDevice)
}

// What letting in a browser does beside it, said before the yes wherever one is given (SidecarApprovalItem.Browser; lead's
// decision 1550).
func ApprovalBrowserMeaning() *ApprovalNote {
	return approvalDoes(ApprovalNoteDoesAdmitBrowser)
}

// What a card of kind Kind says of the recovery it is about (SidecarApprovalItem's fields; owner decisions 1343, 1355 and
// 1376).
type ApprovalRecovery struct {
	Kind   string
	StopBy string
	Alone  bool
	// Deny is offered here and doesn't stop it: DenyAsksSignature of an item whose Decisions hold deny
	DenyAsksSignature bool
	// unix milliseconds, 0 for none
	ActivatesAfterMs int64
	// the code is said to be the reader's own
	Mine bool
	// this device refuses the recovery and stands before it (SidecarApprovalItem.Refused)
	Refused bool
}

// Whose code it was, what becomes of the recovery, who can stop it and when its device gets in at the earliest. None for
// an admission that no recovery key began, and for an item from before these facts. Of one that is over, only what it
// costs a device that refuses it.
func (self *ApprovalRecovery) Meanings() []*ApprovalNote {
	notes := []*ApprovalNote{}
	if self.Kind == SidecarApprovalRecoveryUnseen && self.Refused {
		return append(notes, approvalDoes(ApprovalNoteDoesRecoverRefused))
	}
	window := self.Kind == SidecarApprovalRecoveryWindow
	if !window && self.Kind != SidecarApprovalAdmission {
		return notes
	}
	if self.ActivatesAfterMs != 0 {
		// an admission's own card stops nothing, so it tells nobody to
		if !self.Mine {
			notes = append(notes, approvalDoes(ApprovalNoteDoesRecoverAsk))
		} else if window {
			notes = append(notes, approvalDoes(ApprovalNoteDoesRecoverMine))
		}
	}
	if window {
		switch {
		case self.StopBy == SidecarStopByOwner && self.DenyAsksSignature:
			notes = append(notes, approvalDoes(ApprovalNoteDoesRecoverSameCode))
		case self.StopBy == SidecarStopByOwner && self.Alone:
			notes = append(notes, approvalDoes(ApprovalNoteDoesRecoverOwner))
		case self.StopBy == SidecarStopByOwner:
			notes = append(notes, approvalDoes(ApprovalNoteDoesRecoverCosign))
		case self.StopBy == SidecarStopByAdmin && !self.Alone:
			notes = append(notes, approvalDoes(ApprovalNoteDoesRecoverSigned))
		}
	}
	if self.ActivatesAfterMs != 0 {
		at := &ApprovalNoteValue{Id: "time", Kind: ApprovalValueTime, Number: self.ActivatesAfterMs}
		text := strings.ReplaceAll(approvalMeaningSentences[ApprovalNoteDoesRecoverFrom], "{time}", time.UnixMilli(self.ActivatesAfterMs).UTC().Format(time.RFC3339))
		notes = append(notes, approvalNoteSaying(ApprovalNoteDoesRecoverFrom, text, at))
	}
	return notes
}

// What approving request does, the sentences in the order they are said; none for a kind whose name says it: a file.
// detail is what version 5's sealed detail opened to, nil where it did not.
func approvalMeaningNotes(request *StoredApprovalRequest, detail *protocol.CanonicalActionDetail5) []*ApprovalNote {
	action := request.Action.Action
	ids := []string{}
	add := func(id string, said bool) {
		if said {
			ids = append(ids, id)
		}
	}
	add(ApprovalNoteDoesScheduled, approvalScheduledScope(action))
	switch kind := SidecarActionKind(action.GetKind()); kind {
	case SidecarActionMail:
		add(ApprovalNoteDoesSendMail, request.Request.GetVersion() == approvalRequestVersion3)
		// a template's yes approves no recipient for later (MailApprovedRecipients.Record)
		add(ApprovalNoteDoesMailAgain, request.Request.GetVersion() == approvalRequestVersion3 && !action.GetScope())
	case SidecarActionAliasCreate:
		add(ApprovalNoteDoesCreateAddress, request.Request.GetVersion() == approvalRequestVersion3)
	case SidecarActionMailUnsubscribe:
		add(ApprovalNoteDoesUnsubscribe, true)
	case SidecarActionMailTlsUnauthenticated:
		add(ApprovalNoteDoesMailUnverified, true)
	case SidecarActionDnsSet:
		add(ApprovalNoteDoesSetRecord, true)
	case SidecarActionDnsDelete:
		add(ApprovalNoteDoesDeleteRecord, true)
	case SidecarActionFetchUnlistedUrl:
		add(ApprovalNoteDoesOpenAddress, !approvalScheduledScope(action))
	case SidecarActionTaintedSend:
		switch {
		case action.GetDeviceAction() != nil:
			add(ApprovalNoteDoesAttachedTask, true)
		case action.GetEnclave() != nil:
			// a prompt too: the person's yes to it starts the agent there that it goes to (agents_prompt_approved.go)
			starts := action.GetTool() == approvalUnlockLaunchTool || action.GetTool() == approvalUnlockPromptTool
			add(ApprovalNoteDoesStartEnclave, starts)
			add(ApprovalNoteDoesSendEnclave, !starts)
		case len(action.GetSend().GetTargetMemberId()) != 0:
			add(ApprovalNoteDoesSendMember, true)
		default:
			starts := action.GetTool() == approvalUnlockLaunchTool
			add(ApprovalNoteDoesStartDevice, starts)
			add(ApprovalNoteDoesSendDevice, !starts)
		}
	case SidecarActionServiceWrite:
		add(ApprovalNoteDoesCallService, true)
	case SidecarActionDeliveryReview:
		add(ApprovalNoteDoesSendReviewed, true)
	case SidecarActionComputeBudgetRaise:
		add(ApprovalNoteDoesRaiseBudget, true)
	case SidecarActionCalendarWrite:
		add(ApprovalNoteDoesWriteEvents, true)
		add(ApprovalNoteDoesCalendarSession, approvalAsksSessionYes(action))
	case SidecarActionEgressChange:
		mode := bridge.BridgeEgressMode(action.GetEgressMode())
		says := map[bridge.BridgeEgressMode]string{
			bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO:  ApprovalNoteDoesInternetOpen,
			bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS: ApprovalNoteDoesInternetExits,
			bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE:  ApprovalNoteDoesInternetNone,
		}
		add(says[mode], says[mode] != "")
		add(ApprovalNoteDoesInternetChange, says[mode] == "")
		add(ApprovalNoteDoesInternetKept, says[mode] == ApprovalNoteDoesInternetExits && action.GetRequireDefaultEgress())
		add(ApprovalNoteDoesInternetAfter, action.GetTookTainted())
	case SidecarActionExpose:
		// as bridgeExposeMeaning says it in the terminal
		internet, host := slices.Contains(action.GetCidrs(), bridgeExposeInternetCidr), bridgeExposeHost(action)
		add(ApprovalNoteDoesExposeInternet, internet)
		add(ApprovalNoteDoesExpose, !internet)
		add(ApprovalNoteDoesExposeUnnamed, len(action.GetCidrs()) == 0 && host == "")
	case SidecarActionListen:
		add(ApprovalNoteDoesReceiveMail, approvalListensForMail(action))
	case SidecarActionForward:
		if share := action.GetShareNetworkId(); len(share) != 0 {
			// its outbound half names the other network as the only destination
			out := !slices.ContainsFunc(action.GetGrantDst(), func(dst string) bool { return dst != "network:"+hex.EncodeToString(share) })
			add(ApprovalNoteDoesShareOut, out)
			add(ApprovalNoteDoesShareIn, !out)
		}
	case SidecarActionAccessRequest:
		add(ApprovalNoteDoesManageAgents, aclHarnessGrantAction(action))
		if terms := aclAgentRequestTerms(action); terms != nil {
			look := terms.level == protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK
			add(ApprovalNoteDoesSeeAgent, look)
			add(ApprovalNoteDoesPromptAgent, !look)
		}
	case SidecarActionEnclaveCreate:
		enclave := action.GetEnclave()
		add(ApprovalNoteDoesCreateEnclave, true)
		add(ApprovalNoteDoesOwnCloud, enclave.GetRegion() != "")
		add(ApprovalNoteDoesPriceUnknown, enclave.GetRegion() != "" && enclave.GetPricePerHour() == 0)
		add(ApprovalNoteDoesImport, detail.GetImport() != nil)
	case SidecarActionEnclaveEgressDirect:
		add(ApprovalNoteDoesStraight, true)
	case SidecarActionEnclaveDelete:
		add(ApprovalNoteDoesDeleteEnclave, true)
	case SidecarActionSupportSend:
		add(ApprovalNoteDoesSupport, true)
	case SidecarActionProgramShare:
		add(ApprovalNoteDoesShareProgram, true)
	case SidecarActionProgramSchedule:
		add(ApprovalNoteDoesSchedule, true)
	case SidecarActionThreadsFinish:
		add(ApprovalNoteDoesFinishWork, true)
	case SidecarActionGitRepositoryUse:
		use, err := parseGitRepositoryUse(action.GetDeviceAction())
		if err != nil {
			add(ApprovalNoteDoesGitUse, true)
			break
		}
		add(map[GitHostAskReason]string{GitHostAskFirst: ApprovalNoteDoesGitList, GitHostAskCloud: ApprovalNoteDoesGitCloud,
			GitHostAskAgain: ApprovalNoteDoesGitSession, GitHostAskScheduled: ApprovalNoteDoesGitRun, GitHostAskAway: ApprovalNoteDoesGitAway}[use.Reason], true)
	case SidecarActionPublish:
		// a cloud computer's address for assistants (acl_assistant_publish.go)
		opens := AssistantLabelReserved(action.GetHost())
		add(ApprovalNoteDoesAssistantsOpen, opens)
		add(ApprovalNoteDoesAssistantsWho, opens)
	case SidecarActionAssistantUse:
		use, err := parseAssistantUse(action.GetDeviceAction())
		add(ApprovalNoteDoesAssistantRead, true)
		add(ApprovalNoteDoesAssistantChange, err == nil && use.Change)
		add(ApprovalNoteDoesAssistantCode, true)
	case SidecarActionGitPush:
		push, err := parseGitPush(action.GetDeviceAction())
		if err != nil {
			add(ApprovalNoteDoesPush, true)
			break
		}
		does := map[string]bool{}
		for _, update := range push.Updates {
			does[update.change()] = true
		}
		// what is taken away there is said first
		add(ApprovalNoteDoesDeleteRef, does[ApprovalWordRefDeletes])
		add(ApprovalNoteDoesReplaceCommits, does[ApprovalWordRefReplaces])
		add(ApprovalNoteDoesMoveTag, does[ApprovalWordRefMoves])
		add(ApprovalNoteDoesPush, len(ids) == 0)
		add(ApprovalNoteDoesHostRuns, 0 < len(push.Runs))
		add(ApprovalNoteDoesPushAgain, 0 < push.Attempt)
	case SidecarActionGivenFolderChange:
		change, err := parseGivenFolderChange(action.GetDeviceAction())
		add(ApprovalNoteDoesGivenFolderDelete, err == nil && change.Deletes)
		add(ApprovalNoteDoesGivenFolderReplace, len(ids) == 0)
	case SidecarActionRepositoryCreate:
		create, err := parseRepositoryCreate(action.GetDeviceAction())
		add(ApprovalNoteDoesMakeRepository, true)
		add(ApprovalNoteDoesRepositoryGit, err == nil && create.Git)
		add(ApprovalNoteDoesRepositoryFiles, err == nil && !create.Git)
	}
	notes := make([]*ApprovalNote, 0, len(ids))
	for _, id := range ids {
		notes = append(notes, approvalDoes(id))
	}
	return notes
}
