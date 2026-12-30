//go:build !ios_extension

// What a request holds, as lines an app's approval page draws in the person's language (owner decision 1161): each field
// of the action a line, by an id the app has a label for, and typed values, so that the app writes a time, an amount, a
// device or a named choice as the person reads one. The values are the render's own (approval_compute_render.go,
// record_approval_render.go): a line shows what the text shows, already escaped, and binds nothing.
//
// approvalLineForms says how each field stands, by its record.proto name. The kinds in approvalLineKinds are finished:
// every field an action of theirs may set has a form, which a test holds. A field with no form still has its line,
// without an id, under the name the terminal prints, so that nothing stands in the text alone.
//
// A line for support only holds what tells a person nothing: a hash, an entry's id. The page draws those together, last,
// one without an id under the field's name, which is the same in every language. What a person needs to decide never
// stands there alone, which a test holds: a field this build has no form for stands in the open.
//
// A device and a member are values by their ids (approval_note.go says what an app shows of each, and for one it has no
// name for).
//
// Values nothing changes. Safe for concurrent use. On every leg but the ios_extension legs.

package sidecar

import (
	"encoding/hex"
	"math"
	"slices"
	"strings"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
)

// The line's values in English, one under the other, as an app that knows none of their kinds shows them.
func (self *ApprovalLine) Text() string {
	texts := make([]string, 0, len(self.Values))
	for _, value := range self.Values {
		texts = append(texts, value.english())
	}
	return strings.Join(texts, "\n")
}

// The ids of the lines, beside approval_note.go's.
const (
	// The agent's own reason for the act, and what its device showed of the act's text.
	ApprovalLineAgentReason = "agent_reason"
	ApprovalLinePreview     = "preview"
	// When the request ends unanswered.
	ApprovalLineAnswerBy = "answer_by"
	// The run and the agent that ask.
	ApprovalLineRunId   = "run_id"
	ApprovalLineAgentId = "agent_id"
	// A mail's recipients, the address it is from, and the addresses' group.
	ApprovalLineTo    = "to"
	ApprovalLineFrom  = "from"
	ApprovalLineGroup = "group"
	// A mail's subject, the conversation it goes into, by the subject of the message it answers, where answers to it go,
	// and its files: how many and how large together, their names, and how many more there are than are named. Its text is
	// content, and what of it no line shows is unshown.
	ApprovalLineSubject      = "subject"
	ApprovalLineConversation = "conversation"
	ApprovalLineAnswersTo    = "answers_to"
	ApprovalLineFiles        = "files"
	ApprovalLineFileNames    = "file_names"
	ApprovalLineFilesUnnamed = "files_unnamed"
	ApprovalLineUnshown      = "unshown"
	// The domain mail goes to.
	ApprovalLineMailDomain = "mail_domain"
	// When what the approval allows ends.
	ApprovalLineUntil = "until"
	// The SHA-256 of what is sent, or of the message acted on.
	ApprovalLineContentHash = "content_hash"
	// The record an act changes: its repository, its path and the version it was read at.
	ApprovalLineRepositoryId = "repository_id"
	ApprovalLinePath         = "path"
	ApprovalLineVersion      = "version"
	// Why a request that would otherwise need no answer asks: what its run read or did.
	ApprovalLineWhy = "why"
	// The whole of what is sent, a command's input beside it, and the tool that sends it.
	ApprovalLineContent = "content"
	ApprovalLineInput   = "input"
	ApprovalLineTool    = "tool"
	// Whose agent it goes to, and the device it goes to or a file came from.
	ApprovalLineMember = "member"
	ApprovalLineDevice = "device"
	// How it meets the work there, and what happens where the agent there is busy.
	ApprovalLineMode     = "mode"
	ApprovalLineWhenBusy = "when_busy"
	// Where and with what it runs.
	ApprovalLineFolder      = "folder"
	ApprovalLineFile        = "file"
	ApprovalLineFileText    = "file_text"
	ApprovalLineTainted     = "tainted"
	ApprovalLineModel       = "model"
	ApprovalLineEffort      = "effort"
	ApprovalLineTools       = "tools"
	ApprovalLineHarness     = "harness"
	ApprovalLineAgent       = "agent"
	ApprovalLineSession     = "session"
	ApprovalLineProject     = "project"
	ApprovalLinePermissions = "permissions"
	ApprovalLineReadOnly    = "read_only"
	// A budget, what it is now and what it counts by.
	ApprovalLineBudget       = "budget"
	ApprovalLineBudgetNow    = "budget_now"
	ApprovalLineBudgetPeriod = "budget_period"
	// An enclave: its name, its machine, who runs it, how it is protected, where it is and what it costs.
	ApprovalLineEnclave      = "enclave"
	ApprovalLineSize         = "size"
	ApprovalLineProvider     = "provider"
	ApprovalLineProtection   = "protection"
	ApprovalLineRegion       = "region"
	ApprovalLinePricePerHour = "price_per_hour"
	ApprovalLineMonthKept    = "month_kept"
	ApprovalLineAmountKept   = "amount_kept"
	// How its programs reach the internet.
	ApprovalLineInternet = "internet"
	// What a run's going on, or a command's crossing, takes along.
	ApprovalLineTakes        = "takes"
	ApprovalLineTakesSteps   = "takes_steps"
	ApprovalLineTakesFlagged = "takes_flagged"
	ApprovalLineTakesOutside = "takes_outside"
	ApprovalLineTakesMails   = "takes_mails"
	ApprovalLineTakesEvents  = "takes_events"
	ApprovalLineTakesPages   = "takes_pages"
	ApprovalLineTakesResults = "takes_results"
	// A call to a connected service.
	ApprovalLineConnection = "connection"
	ApprovalLineService    = "service"
	ApprovalLineAccount    = "account"
	ApprovalLineMethod     = "method"
	ApprovalLineQuery      = "query"
	ApprovalLineEffect     = "effect"
	// A failed review: the result it read, who read it and what that found.
	ApprovalLineResult    = "result"
	ApprovalLineReviewer  = "reviewer"
	ApprovalLineSeverity  = "severity"
	ApprovalLineCriterion = "criterion"
	// What it checked and found nothing against.
	ApprovalLineCriterionMet = "criterion_met"
	ApprovalLineFinding      = "finding"
	ApprovalLineEvidence     = "evidence"
	ApprovalLineReviewCost   = "review_cost"
	// What a device's own action holds, where its body does not read here.
	ApprovalLineDetails = "details"
	// Whose access to the gateway a budget is.
	ApprovalLineGatewayAccess = "gateway_access"
	// Whether a file keeps its earlier versions.
	ApprovalLineKeepsVersions = "keeps_versions"
	// The run whose changes are undone, and the files put back.
	ApprovalLineRestoredRun = "restored_run"
	ApprovalLineRestored    = "restored"
	// A DNS record: its name in the network's domain, its type, what it says, and for how many seconds others keep it.
	ApprovalLineRecordName  = "record_name"
	ApprovalLineRecordType  = "record_type"
	ApprovalLineRecordValue = "record_value"
	ApprovalLineRecordKept  = "record_kept"
	// A repository on an outside git host, by its host and path, and the others the session has read.
	ApprovalLineRepository = "repository"
	ApprovalLineAlsoRead   = "also_read"
	// A push: the branch or the tag, its name in plain letters where it has others, and what becomes of it.
	ApprovalLineBranch       = "branch"
	ApprovalLineTag          = "tag"
	ApprovalLinePlainLetters = "plain_letters"
	ApprovalLineRefChange    = "ref_change"
	// The commit it is at on the host now, and the one the push leaves it at.
	ApprovalLineCommitNow   = "commit_now"
	ApprovalLineCommitAfter = "commit_after"
	// The commits it no longer has afterwards, exactly or at least so many, and those it gets: how many, what the newest
	// say, and how many more there are.
	ApprovalLineReplacedCommits        = "replaced_commits"
	ApprovalLineReplacedCommitsAtLeast = "replaced_commits_at_least"
	ApprovalLineNewCommits             = "new_commits"
	ApprovalLineCommits                = "commits"
	ApprovalLineOlderCommits           = "older_commits"
	// The changed files that tell the host what to run, and how many more there are.
	ApprovalLineHostRuns     = "host_runs"
	ApprovalLineHostRunsMore = "host_runs_more"
	// A program, what a share of it holds, and who sees that.
	ApprovalLineProgram   = "program"
	ApprovalLineShares    = "shares"
	ApprovalLineGoal      = "goal"
	ApprovalLineHistory   = "history"
	ApprovalLineAudience  = "audience"
	ApprovalLineLinkShows = "link_shows"
	// How many of each a share holds, beside ApprovalLineTakesOutside to ApprovalLineTakesResults.
	ApprovalLineHoldsAgents    = "holds_agents"
	ApprovalLineHoldsLinks     = "holds_links"
	ApprovalLineHoldsInputs    = "holds_inputs"
	ApprovalLineHoldsSessions  = "holds_sessions"
	ApprovalLineHoldsMessages  = "holds_messages"
	ApprovalLineHoldsSearches  = "holds_searches"
	ApprovalLineHoldsFileReads = "holds_file_reads"
	ApprovalLineHoldsFiles     = "holds_files"
	// Files no scan can read, and what a build this one does not know counts.
	ApprovalLineHoldsUnread = "holds_unread"
	ApprovalLineHoldsOther  = "holds_other"
	// What the share leaves out or shows as removed.
	ApprovalLineLeftOutPrivate = "left_out_private"
	ApprovalLineLeftOut        = "left_out"
	ApprovalLineSecretsRemoved = "secrets_removed"
	// When and where a program runs; a number's unit is in its label.
	ApprovalLineRunsAt     = "runs_at"
	ApprovalLineRunsEvery  = "runs_every"
	ApprovalLineTimeZone   = "time_zone"
	ApprovalLineRunsOn     = "runs_on"
	ApprovalLineDueAfter   = "due_after"
	ApprovalLineTiming     = "timing"
	ApprovalLineCatchUp    = "catch_up"
	ApprovalLinePauseLimit = "pause_limit"
	// What an approval holds that the one it replaces did not, and lines of that which this build does not read.
	ApprovalLineNewAccess      = "new_access"
	ApprovalLineNewAgents      = "new_agents"
	ApprovalLineProgramChanged = "program_changed"
	ApprovalLineApprovedBefore = "approved_before"
	ApprovalLineWidens         = "widens"
	// What the setting of the line above was until now, or the label a category's address had.
	ApprovalLineWas = "was"
	// What a provider's disclosure says, which the approval acknowledges.
	ApprovalLineDisclosure = "disclosure"
	// The most one check of an agent's work may cost, and what is kept for two.
	ApprovalLineReviewCostMost = "review_cost_most"
	ApprovalLineReviewHold     = "review_hold"
	// How far a program's agents may reach.
	ApprovalLineMayMail           = "may_mail"
	ApprovalLineMayMailDomains    = "may_mail_domains"
	ApprovalLineMayWriteCalendars = "may_write_calendars"
	ApprovalLineMayCall           = "may_call"
	ApprovalLineMayFetch          = "may_fetch"
	ApprovalLineMayUseGit         = "may_use_git"
	ApprovalLineMayFinish         = "may_finish"
	ApprovalLineRunBudget         = "run_budget"
	ApprovalLineMonthBudget       = "month_budget"
	// A template of the release, what it puts into a repository, and the model that drafts for it.
	ApprovalLineTemplate      = "template"
	ApprovalLineTemplateFiles = "template_files"
	ApprovalLineBranchPrefix  = "branch_prefix"
	ApprovalLineFirstRun      = "first_run"
	ApprovalLineDraftsModel   = "drafts_model"
	ApprovalLineDraftsCost    = "drafts_cost"
	// Work on a branch of ApprovalLineRepository: where it goes, how, after what, and what the agent runs.
	ApprovalLineTargetBranch = "target_branch"
	ApprovalLineDestination  = "destination"
	ApprovalLineRemote       = "remote"
	ApprovalLinePractice     = "practice"
	ApprovalLineAppliesTo    = "applies_to"
	ApprovalLineAfterMerge   = "after_merge"
	ApprovalLineCommitFiles  = "commit_files"
	ApprovalLineDoesFirst    = "does_first"
	ApprovalLineChecks       = "checks"
	ApprovalLineCommands     = "commands"
	// What is opened to others: its port, what it is, whether a part of it needs no sign-in and who pays for the data.
	ApprovalLinePort        = "port"
	ApprovalLineAppMode     = "app_mode"
	ApprovalLineOpenRoutes  = "open_routes"
	ApprovalLineVisitorPays = "visitor_pays"
	// A grant: who may connect, to what, what for, and the other network of a share.
	ApprovalLineConnectsFrom  = "connects_from"
	ApprovalLineReaches       = "reaches"
	ApprovalLineAllows        = "allows"
	ApprovalLineAddressRanges = "address_ranges"
	ApprovalLineOtherNetwork  = "other_network"
	// The most that a teammate's work with an agent may cost.
	ApprovalLineSpendLimit = "spend_limit"
	// The devices whose internet access another one uses.
	ApprovalLineExits = "exits"
	// A named socket: its name, the port on the device behind it, what it speaks, and its share of the connections.
	ApprovalLineSocketName = "socket_name"
	ApprovalLineLocalPort  = "local_port"
	ApprovalLineProtocols  = "protocols"
	ApprovalLineWeight     = "weight"
	// A public name for a port (approval_lines_name.go): the whole name, the second one of a page on a person's own domain,
	// the program behind it, and that strangers can reach it.
	ApprovalLinePublicName     = "public_name"
	ApprovalLinePublicNameAlso = "public_name_also"
	ApprovalLinePortProgram    = "port_program"
	ApprovalLineStrangers      = "strangers"
	// A message to URnetwork's support: the item it continues, what it is about, who reads it, and the app's log and the
	// files in it.
	ApprovalLineSupportItem = "support_item"
	ApprovalLineSupportKind = "support_kind"
	ApprovalLineReadBy      = "read_by"
	ApprovalLineLogEvents   = "log_events"
	ApprovalLineLogFrom     = "log_from"
	ApprovalLineLogTo       = "log_to"
	ApprovalLineLogSize     = "log_size"
	ApprovalLineFileType    = "file_type"
	ApprovalLineFileSize    = "file_size"
	// What a new enclave is for, or the site of a mail category, and after how many minutes without work an enclave stops.
	ApprovalLineEnclaveFor = "enclave_for"
	ApprovalLineIdleStop   = "idle_stop"
	// Skills taken from the internet into an enclave: where they are from, which version, what they hold and under which
	// licence, which parts are on, and the settings they get.
	ApprovalLineImportSource  = "import_source"
	ApprovalLineImportVersion = "import_version"
	ApprovalLineImportFormats = "import_formats"
	ApprovalLineFeatured      = "featured"
	ApprovalLineLicence       = "licence"
	ApprovalLineTurnedOn      = "turned_on"
	ApprovalLineTurnedOff     = "turned_off"
	ApprovalLineSetting       = "setting"
	// The sites it needs while it is set up and those it may reach afterwards, and the repository it works on.
	ApprovalLineSetupSites       = "setup_sites"
	ApprovalLineLaterSites       = "later_sites"
	ApprovalLineImportRepository = "import_repository"
	// After how many minutes its setup stops.
	ApprovalLineSetupMinutes = "setup_minutes"
	// What an agent that sends a review or the check of a fix says beside its text: 1 to 5, and whether the fix works.
	ApprovalLineRating = "rating"
	ApprovalLineWorked = "worked"
	// An assistant outside URnetwork (assistant_use.go): its name, the site its sign-in returns to, the code the browser
	// shows too, what it may read, whether it may also change that, after how many days it ends, and the address it uses.
	ApprovalLineAssistant        = "assistant"
	ApprovalLineAssistantSite    = "assistant_site"
	ApprovalLineAssistantCode    = "assistant_code"
	ApprovalLineAssistantReads   = "assistant_reads"
	ApprovalLineAssistantChanges = "assistant_changes"
	ApprovalLineAssistantDays    = "assistant_days"
	ApprovalLineAssistantAddress = "assistant_address"
)

// The kinds of a line's value, beside a note's (approval_note.go).
const (
	// A named choice: Id its word, an ApprovalWord* id, Text its name in the terminal.
	ApprovalValueWord = "word"
	// Text, an id or a hash.
	ApprovalValueCode = "code"
)

// The words a value may be.
const (
	ApprovalWordYes = "yes"
	ApprovalWordNo  = "no"
	// What the approval allows never ends.
	ApprovalWordNoEnd = "no_end"
	// Why a request asks (RunTaintReason).
	ApprovalWordReadOutside     = "read_outside"
	ApprovalWordWebTool         = "web_tool"
	ApprovalWordUnwatched       = "unwatched"
	ApprovalWordSettingsChanged = "settings_changed"
	ApprovalWordSameProgram     = "same_program"
	ApprovalWordRecordUnread    = "record_unread"
	ApprovalWordProgramNew      = "program_not_trusted"
	ApprovalWordFromContainer   = "from_container"
	ApprovalWordFromEnclave     = "from_enclave"
	ApprovalWordFromAssistant   = "from_assistant"
	ApprovalWordReadsUnseen     = "reads_unseen"
	// The same line of a program's request that needs no reason but its schedule.
	ApprovalWordScheduled = "scheduled"
	// How a send meets the work at the other end.
	ApprovalWordNewTask     = "new_task"
	ApprovalWordIntoRunning = "into_running"
	ApprovalWordAfterwards  = "afterwards"
	// What happens where the other end is busy.
	ApprovalWordItDecides  = "it_decides"
	ApprovalWordWaits      = "waits"
	ApprovalWordNewSession = "new_session"
	// The folder the session is in.
	ApprovalWordSessionFolder = "session_folder"
	// How an enclave's programs reach the internet.
	ApprovalWordInternetExits    = "internet_exits"
	ApprovalWordInternetChosen   = "internet_chosen"
	ApprovalWordInternetNone     = "internet_none"
	ApprovalWordInternetStraight = "internet_straight"
	// What a budget counts by.
	ApprovalWordPerDay   = "per_day"
	ApprovalWordPerMonth = "per_month"
	ApprovalWordPerRun   = "per_run"
	// What a run's context goes to.
	ApprovalWordGoesOn  = "goes_on"
	ApprovalWordCrosses = "crosses"
	// What a call to a service does.
	ApprovalWordOwnData = "own_data"
	ApprovalWordReaches = "reaches_people"
	// How bad a review's finding is.
	ApprovalWordMajor   = "major"
	ApprovalWordBlocker = "blocker"
	// Who sees a calendar's events where the provider names nobody, and whom the calendar mails where it mails no one.
	ApprovalWordCalendarViewers = "calendar_viewers"
	ApprovalWordNobody          = "nobody"
	// What this device has no copy of.
	ApprovalWordNotRead = "not_read"
	// Another version of a mail's text, as mail programs send one with its formatting
	ApprovalWordOtherText = "other_text"
	// What becomes of a branch or a tag on a git host.
	ApprovalWordRefNew      = "ref_new"
	ApprovalWordRefAdds     = "ref_adds"
	ApprovalWordRefReplaces = "ref_replaces"
	ApprovalWordRefMoves    = "ref_moves"
	ApprovalWordRefDeletes  = "ref_deletes"
	// A list with nothing in it, and a setting that is off.
	ApprovalWordNone = "none"
	ApprovalWordOff  = "off"
	// How much of a program a share holds, who may open it, and what its link shows to anyone.
	ApprovalWordProgramWhole   = "program_whole"
	ApprovalWordProgramPart    = "program_part"
	ApprovalWordNetworkMembers = "network_members"
	ApprovalWordAnyAccount     = "any_account"
	ApprovalWordSharePreview   = "share_preview"
	// When a program runs.
	ApprovalWordEveryDay  = "every_day"
	ApprovalWordOnce      = "once"
	ApprovalWordMonday    = "monday"
	ApprovalWordTuesday   = "tuesday"
	ApprovalWordWednesday = "wednesday"
	ApprovalWordThursday  = "thursday"
	ApprovalWordFriday    = "friday"
	ApprovalWordSaturday  = "saturday"
	ApprovalWordSunday    = "sunday"
	// Whether it may wait for a lower price.
	ApprovalWordOnTime     = "on_time"
	ApprovalWordCheapestBy = "cheapest_by"
	// Who can read what a model is given (§6.3's labels).
	ApprovalWordNotInTee    = "not_in_tee"
	ApprovalWordTeePlatform = "tee_platform"
	ApprovalWordInTee       = "in_tee"
	ApprovalWordInTeeHolder = "in_tee_holder"
	ApprovalWordOnDevice    = "on_device"
	// How the model that checks an agent's work was picked.
	ApprovalWordChosenForYou = "chosen_for_you"
	ApprovalWordSameFamily   = "same_family"
	// What a template's request does, where it may push, and where its first run is.
	ApprovalWordTemplateInstall = "template_install"
	ApprovalWordTemplateUpdate  = "template_update"
	ApprovalWordDraftSettings   = "draft_settings"
	ApprovalWordOwnPulls        = "own_pulls"
	ApprovalWordInEnclave       = "in_enclave"
	// Beside the outside git repositories a program may use.
	ApprovalWordPushAsks = "push_asks"
	// How a branch's work is finished, for how long, and what comes first.
	ApprovalWordMergePush    = "merge_push"
	ApprovalWordPullOpened   = "pull_opened"
	ApprovalWordPullUpdated  = "pull_updated"
	ApprovalWordAllWork      = "all_work"
	ApprovalWordUpdateFirst  = "update_first"
	ApprovalWordConflict     = "conflict"
	ApprovalWordNothingFirst = "nothing_first"
	// Who may open what a device publishes, beside ApprovalWordNetworkMembers and ApprovalWordAnyAccount.
	ApprovalWordVerifiedMembers = "verified_members"
	ApprovalWordSignedLink      = "signed_link"
	ApprovalWordEveryone        = "everyone"
	ApprovalWordInvited         = "invited"
	// What it is, and whether visitors pay for its data.
	ApprovalWordWebSite          = "web_site"
	ApprovalWordAnyConnection    = "any_connection"
	ApprovalWordVisitorsAsked    = "visitors_asked"
	ApprovalWordVisitorsRequired = "visitors_required"
	// What a grant lets a device do.
	ApprovalWordMayConnect = "may_connect"
	ApprovalWordMayAnswer  = "may_answer"
	ApprovalWordMayPublish = "may_publish"
	ApprovalWordMayRoute   = "may_route"
	ApprovalWordMayRunHere = "may_run_agents"
	// What a teammate may do with one agent.
	ApprovalWordMaySeeAgent    = "may_see_agent"
	ApprovalWordMayPromptAgent = "may_prompt_agent"
	// What a message to support is about, who reads it, and what a file in it is.
	ApprovalWordBug          = "bug"
	ApprovalWordFeature      = "feature"
	ApprovalWordQuestion     = "question"
	ApprovalWordPraise       = "praise"
	ApprovalWordSecurity     = "security"
	ApprovalWordOtherTopic   = "other_topic"
	ApprovalWordReview       = "review"
	ApprovalWordFixCheck     = "fix_check"
	ApprovalWordReadByPerson = "read_by_person"
	ApprovalWordReadByTriage = "read_by_triage"
	ApprovalWordReadByOwn    = "read_by_own"
	ApprovalWordTextFile     = "text_file"
	ApprovalWordPicture      = "picture"
	// What an enclave is for, an import's internet access beside ApprovalWordInternetExits and ApprovalWordInternetNone,
	// and a repository it has not named yet.
	ApprovalWordRunsAgents     = "runs_agents"
	ApprovalWordRunsSearch     = "runs_search"
	ApprovalWordInternetListed = "internet_listed"
	ApprovalWordAsksLater      = "asks_later"
	// The parts of a person's data and devices an assistant may read, and whether it may also change them.
	ApprovalWordAssistantFiles     = "assistant_files"
	ApprovalWordAssistantMail      = "assistant_mail"
	ApprovalWordAssistantSessions  = "assistant_sessions"
	ApprovalWordAssistantNetwork   = "assistant_network"
	ApprovalWordAssistantReadsOnly = "assistant_reads_only"
	ApprovalWordAssistantChanges   = "assistant_also_changes"
)

// How one field stands on the page.
type approvalLineForm struct {
	// The line's id; empty for one that support alone reads, under its field's name.
	id string
	// An ApprovalValue* kind; content where empty. A bool is always a word, and bytes a code or a device.
	kind string
	// A number's named values, each an ApprovalWord* id. A number without one stays as the terminal shows it.
	words map[uint64]string
	// A text's named values, in the same way.
	texts map[string]string
	// The values of a text with parts, nil for one it does not read, which stays as it is.
	parts func(id string, text string) []*ApprovalNoteValue
	// The word for a field the action does not set; empty for no line then.
	unset string
	// Only support asks for it.
	support bool
	// No line of its own: another part of the page says it.
	said bool
}

// The kinds whose every field has a form.
var approvalLineKinds = []SidecarActionKind{
	SidecarActionMail, SidecarActionAliasCreate, SidecarActionAliasDelete, SidecarActionMailTlsUnauthenticated,
	SidecarActionMailUnsubscribe,
	SidecarActionDnsSet, SidecarActionDnsDelete,
	SidecarActionFetchUnlistedUrl, SidecarActionTaintedSend, SidecarActionServiceWrite, SidecarActionDeliveryReview,
	SidecarActionComputeBudgetRaise,
	SidecarActionCalendarWrite,
	SidecarActionAgentConfigWrite, SidecarActionAgentConfigDelete, SidecarActionRestore,
	SidecarActionGitRepositoryUse, SidecarActionGitPush, SidecarActionAssistantUse, SidecarActionGivenFolderChange,
	SidecarActionRepositoryCreate,
	SidecarActionProgramShare, SidecarActionProgramSchedule, SidecarActionThreadsFinish,
	SidecarActionPublish, SidecarActionListen, SidecarActionForward, SidecarActionExpose, SidecarActionEgressChange,
	SidecarActionAccessRequest, SidecarActionSupportSend,
	SidecarActionEnclaveCreate, SidecarActionEnclaveEgressDirect, SidecarActionEnclaveDelete,
}

// The words of a run's taint reasons, which several fields hold. Those in quotes are declared in files that are not on
// every leg this one is on (RunTaintUntrustedProgram, RunTaintEnclaveContainer, attachedEnclaveReasons,
// ServiceTaintSession).
var approvalLineReasons = map[string]string{
	string(RunTaintUntrustedData):    ApprovalWordReadOutside,
	string(RunTaintWebTool):          ApprovalWordWebTool,
	string(RunTaintCoverageLapse):    ApprovalWordUnwatched,
	string(RunTaintConfigChanged):    ApprovalWordSettingsChanged,
	string(RunTaintInherited):        ApprovalWordSameProgram,
	string(RunTaintFileMissing):      ApprovalWordRecordUnread,
	"untrusted_program":              ApprovalWordProgramNew,
	"enclave_container":              ApprovalWordFromContainer,
	"enclave_request":                ApprovalWordFromEnclave,
	string(RunTaintOutsideAssistant): ApprovalWordFromAssistant,
	"mcp_session":                    ApprovalWordReadsUnseen,
	approvalScheduledScopeReason:     ApprovalWordScheduled,
}

// What a version-2 write says of a file's earlier versions (§11.7): keeping them is unset, as every file has it.
var approvalLineVersioning = map[uint64]string{1: ApprovalWordNo}

// The forms by message and field name, a kind's own before the field's: "mail_send:CanonicalAction.alias".
var approvalLineForms = map[string]approvalLineForm{
	// the page's use_count and template say how often
	"ApprovalRequest.uses": {said: true},

	// mail: kinds 8, 9, 14, 18 and 30
	"CanonicalAction.recipients":      {id: ApprovalLineTo},
	"CanonicalAction.body_sha256":     {id: ApprovalLineContentHash, kind: ApprovalValueCode, support: true},
	"CanonicalAction.alias":           {id: ApprovalFieldAddress},
	"mail_send:CanonicalAction.alias": {id: ApprovalLineFrom},
	"CanonicalAction.alias_group":     {id: ApprovalLineGroup},
	"CanonicalAction.category_site":   {id: ApprovalLineEnclaveFor},
	"CanonicalAction.follows_label":   {id: ApprovalLineWas},
	"CanonicalAction.host":            {id: ApprovalFieldHost},
	"CanonicalAction.url":             {id: ApprovalFieldUrl},

	"alias_delete:CanonicalAction.repo_id":      {id: ApprovalLineRepositoryId, kind: ApprovalValueCode, support: true},
	"alias_delete:CanonicalAction.path":         {id: ApprovalLinePath, support: true},
	"alias_delete:CanonicalAction.base_version": {id: ApprovalLineVersion, kind: ApprovalValueCount, support: true},

	"mail_tls_unauthenticated:CanonicalAction.host":           {id: ApprovalLineMailDomain},
	"mail_tls_unauthenticated:CanonicalAction.expires_millis": {id: ApprovalLineUntil, kind: ApprovalValueTime, unset: ApprovalWordNoEnd},

	// a DNS record: kinds 12 and 13
	"CanonicalAction.dns_name":                  {id: ApprovalLineRecordName},
	"CanonicalAction.dns_type":                  {id: ApprovalLineRecordType},
	"CanonicalAction.dns_value":                 {id: ApprovalLineRecordValue},
	"CanonicalAction.dns_ttl":                   {id: ApprovalLineRecordKept, kind: ApprovalValueCount},
	"dns_set:CanonicalAction.expires_millis":    {id: ApprovalLineUntil, kind: ApprovalValueTime},
	"dns_delete:CanonicalAction.expires_millis": {id: ApprovalLineUntil, kind: ApprovalValueTime},

	// what leaves for an agent, a command, a web page or a connected service: kinds 23, 24, 26 and 31
	"CanonicalAction.taint_reasons": {id: ApprovalLineWhy, texts: approvalLineReasons},
	"CanonicalAction.tool":          {id: ApprovalLineTool},
	"CanonicalAction.egress_mode": {id: ApprovalLineInternet, words: map[uint64]string{1: ApprovalWordInternetExits, 2: ApprovalWordInternetChosen,
		3: ApprovalWordInternetNone, uint64(approvalComputeEgressModeDirect): ApprovalWordInternetStraight}},
	"tainted_send:CanonicalAction.subject": {id: ApprovalLineDevice, kind: ApprovalValueDevice},
	"AutoFields.basis":                     {support: true, kind: ApprovalValueCode},
	"AutoFields.rules":                     {support: true, kind: ApprovalValueCode},

	"SendFields.target_agent":     {id: ApprovalLineTo},
	"SendFields.target_agent_id":  {support: true},
	"SendFields.target_member_id": {id: ApprovalLineMember, kind: ApprovalValueMember},
	"SendFields.mode": {id: ApprovalLineMode, words: map[uint64]string{1: ApprovalWordNewTask, 2: ApprovalWordIntoRunning,
		uint64(approvalComputeSendModeFollowUp): ApprovalWordAfterwards}},
	"SendFields.text":   {id: ApprovalLineContent},
	"SendFields.stdin":  {id: ApprovalLineInput},
	"SendFields.cwd":    {id: ApprovalLineFolder},
	"SendFields.model":  {id: ApprovalLineModel},
	"SendFields.tools":  {id: ApprovalLineTools},
	"RefFields.repo_id": {id: ApprovalLineRepositoryId, support: true},
	"RefFields.path":    {id: ApprovalLineFile},
	"RefFields.version": {id: ApprovalLineVersion, kind: ApprovalValueCount, support: true},

	"BudgetFields.agent_id": {support: true},
	"BudgetFields.period": {id: ApprovalLineBudgetPeriod, words: map[uint64]string{uint64(approvalComputeBudgetPeriodDay): ApprovalWordPerDay,
		uint64(approvalComputeBudgetPeriodMonth): ApprovalWordPerMonth, uint64(approvalComputeBudgetPeriodRun): ApprovalWordPerRun}},
	"BudgetFields.amount":  {id: ApprovalLineBudget, kind: ApprovalValueAmount},
	"BudgetFields.current": {id: ApprovalLineBudgetNow, kind: ApprovalValueAmount},

	"EnclaveFields.enclave_id":     {support: true},
	"EnclaveFields.name":           {id: ApprovalLineEnclave},
	"EnclaveFields.shape":          {id: ApprovalLineSize},
	"EnclaveFields.provider":       {id: ApprovalLineProvider},
	"EnclaveFields.label":          {id: ApprovalLineProtection},
	"EnclaveFields.region":         {id: ApprovalLineRegion},
	"EnclaveFields.price_per_hour": {id: ApprovalLinePricePerHour, kind: ApprovalValueAmount},
	"EnclaveFields.incarnation":    {support: true},
	"EnclaveFields.reserve_month": {id: ApprovalLineMonthKept, words: map[uint64]string{uint64(enclaveReserveOn): ApprovalWordYes,
		uint64(enclaveReserveOff): ApprovalWordNo}},
	"EnclaveFields.reserve_nano_usd": {id: ApprovalLineAmountKept, kind: ApprovalValueAmount},

	"ContextFields.run_id":          {support: true},
	"ContextFields.entry_id":        {support: true},
	"ContextFields.nodes":           {id: ApprovalLineTakesSteps, kind: ApprovalValueCount},
	"ContextFields.flagged":         {id: ApprovalLineTakesFlagged, kind: ApprovalValueCount},
	"ContextFields.untrusted":       {id: ApprovalLineTakesOutside, kind: ApprovalValueCount},
	"ContextFields.mail_messages":   {id: ApprovalLineTakesMails, kind: ApprovalValueCount},
	"ContextFields.calendar_events": {id: ApprovalLineTakesEvents, kind: ApprovalValueCount},
	"ContextFields.fetched_pages":   {id: ApprovalLineTakesPages, kind: ApprovalValueCount},
	"ContextFields.service_results": {id: ApprovalLineTakesResults, kind: ApprovalValueCount},
	"ContextFields.act": {id: ApprovalLineTakes, words: map[uint64]string{uint64(approvalComputeContextActContinue): ApprovalWordGoesOn,
		uint64(approvalComputeContextActCross): ApprovalWordCrosses}},

	"ServiceCallFields.connection":   {support: true},
	"ServiceCallFields.label":        {id: ApprovalLineConnection},
	"ServiceCallFields.service":      {id: ApprovalLineService},
	"ServiceCallFields.account":      {id: ApprovalLineAccount},
	"ServiceCallFields.method":       {id: ApprovalLineMethod},
	"ServiceCallFields.path":         {id: ApprovalLinePath},
	"ServiceCallFields.query":        {id: ApprovalLineQuery},
	"ServiceCallFields.content_type": {support: true},
	"ServiceCallFields.body":         {id: ApprovalLineContent},
	"ServiceCallFields.class": {id: ApprovalLineEffect, words: map[uint64]string{uint64(approvalComputeServiceClassWrite): ApprovalWordOwnData,
		uint64(approvalComputeServiceClassSend): ApprovalWordReaches}},
	"ServiceCallFields.feature": {support: true},

	// a budget: kind 21
	"compute_budget_raise:BudgetFields.agent_id": {id: ApprovalLineAgent, kind: ApprovalValueCode},
	"CanonicalActionDetail5.grant_id":            {id: ApprovalLineGatewayAccess, kind: ApprovalValueCode},

	// an enclave: kinds 19, 20 and 22, and what an import brings into one
	"enclave_egress_direct:CanonicalAction.subject": {support: true},
	"enclave_delete:CanonicalAction.subject":        {support: true},
	"CanonicalActionDetail5.name":                   {id: ApprovalLineEnclave},
	"CanonicalActionDetail5.role": {id: ApprovalLineEnclaveFor, words: map[uint64]string{uint64(approvalComputeDetailRoleAgents): ApprovalWordRunsAgents,
		uint64(approvalComputeDetailRoleIndexer): ApprovalWordRunsSearch}},
	"CanonicalActionDetail5.harness": {id: ApprovalLineHarness},
	"ImportFields.source":            {id: ApprovalLineImportSource},
	"ImportFields.ref":               {id: ApprovalLineImportVersion},
	"ImportFields.commit":            {support: true},
	"ImportFields.tree_sha256":       {support: true},
	"ImportFields.formats":           {id: ApprovalLineImportFormats},
	"ImportFields.harness":           {id: ApprovalLineHarness},
	"ImportFields.model":             {id: ApprovalLineModel},
	"ImportFields.size":              {id: ApprovalLineSize},
	"ImportFields.setup_hosts":       {id: ApprovalLineSetupSites},
	"ImportFields.egress": {id: ApprovalLineInternet, texts: map[string]string{"default": ApprovalWordInternetExits, "none": ApprovalWordInternetNone,
		"hosts": ApprovalWordInternetListed}},
	"ImportFields.runtime_hosts": {id: ApprovalLineLaterSites},
	"ImportEnv.name":             {id: ApprovalLineSetting},
	"ImportEnv.value":            {id: ApprovalLineRecordValue},
	"ImportFields.repo":          {id: ApprovalLineImportRepository, texts: map[string]string{"ask": ApprovalWordAsksLater, "none": ApprovalWordNone}},
	"ImportFields.on":            {id: ApprovalLineTurnedOn},
	"ImportFields.off":           {id: ApprovalLineTurnedOff},
	"ImportFields.idle_stop":     {id: ApprovalLineIdleStop, kind: ApprovalValueCount},
	"ImportFields.budget_month":  {id: ApprovalLineMonthBudget, kind: ApprovalValueAmount},
	"ImportFields.setup_minutes": {id: ApprovalLineSetupMinutes, kind: ApprovalValueCount},
	"FeaturedRef.name":           {id: ApprovalLineFeatured},
	"FeaturedRef.release":        {id: ApprovalLineVersion},
	"FeaturedRef.sha256":         {support: true},
	"ImportLicence.path":         {id: ApprovalLinePath},
	"ImportLicence.spdx":         {id: ApprovalLineLicence},
	"ImportFields.update_of":     {support: true},

	// a calendar's events: kind 25, whose cards say each field (approval_compute_calendar.go)
	"CanonicalAction.calendar_label":    {said: true},
	"CanonicalAction.calendar_host":     {said: true},
	"CanonicalAction.calendar_audience": {said: true},
	"CanonicalAction.calendar_name":     {said: true},
	"CanonicalAction.calendar_link":     {support: true},
	"CanonicalAction.calendar_target":   {support: true},

	// an agent's settings, and files put back: kinds 10, 11 and 17
	"agent_config_write:CanonicalAction.repo_id":         {id: ApprovalLineRepositoryId, kind: ApprovalValueCode, support: true},
	"agent_config_write:CanonicalAction.path":            {id: ApprovalLineFile},
	"agent_config_write:CanonicalAction.content_sha256":  {id: ApprovalLineContentHash, kind: ApprovalValueCode, support: true},
	"agent_config_write:CanonicalAction.base_version":    {id: ApprovalLineVersion, kind: ApprovalValueCount, support: true},
	"agent_config_write:CanonicalAction.versioning":      {id: ApprovalLineKeepsVersions, words: approvalLineVersioning},
	"agent_config_delete:CanonicalAction.repo_id":        {id: ApprovalLineRepositoryId, kind: ApprovalValueCode, support: true},
	"agent_config_delete:CanonicalAction.path":           {id: ApprovalLineFile},
	"agent_config_delete:CanonicalAction.content_sha256": {id: ApprovalLineContentHash, kind: ApprovalValueCode, support: true},
	"agent_config_delete:CanonicalAction.base_version":   {id: ApprovalLineVersion, kind: ApprovalValueCount, support: true},
	"agent_config_delete:CanonicalAction.versioning":     {id: ApprovalLineKeepsVersions, words: approvalLineVersioning},
	"CanonicalAction.restore_run_id":                     {id: ApprovalLineRestoredRun, kind: ApprovalValueCode},
	"CanonicalAction.restore_paths":                      {id: ApprovalLineRestored},
	"CanonicalAction.restore_preview_id":                 {support: true},

	// a device's own action, whose body's values take the place of its lines where it reads (deviceLines)
	"DeviceActionFields.tool":              {id: ApprovalLineTool, support: true},
	"DeviceActionFields.title":             {id: ApprovalFieldTitle},
	"DeviceActionFields.lines":             {id: ApprovalLineDetails},
	"DeviceActionFields.body":              {id: ApprovalLineDetails},
	"tainted_send:DeviceActionFields.body": {id: ApprovalLineContent},
	"DeviceActionFields.body_sha256":       {id: ApprovalLineContentHash, support: true},
	"DeviceActionFields.taint_reasons":     {id: ApprovalLineWhy, texts: approvalLineReasons},
	// an id or a hash for each of these, or what the body's lines say; a kind whose target is what a person decides on
	// says so with a form of its own
	"tainted_send:DeviceActionFields.target":     {support: true},
	"delivery_review:DeviceActionFields.target":  {support: true},
	"program_share:DeviceActionFields.target":    {support: true},
	"program_schedule:DeviceActionFields.target": {support: true},
	"threads_finish:DeviceActionFields.target":   {support: true},

	"git_repository_use:DeviceActionFields.target":  {id: ApprovalLineRepository},
	"git_push:DeviceActionFields.target":            {id: ApprovalLineRepository},
	"given_folder_change:DeviceActionFields.target": {id: ApprovalLineFolder},
	"assistant_use:DeviceActionFields.target":       {id: ApprovalLineAssistant},
	"repository_create:DeviceActionFields.target":   {id: ApprovalLineRepository},

	// what others may reach: kinds 1 to 5 and 15
	"CanonicalAction.port": {id: ApprovalLinePort},
	"CanonicalAction.audience": {id: ApprovalLineAudience, words: map[uint64]string{
		uint64(protocol.AclAudience_ACL_AUDIENCE_MEMBERS): ApprovalWordNetworkMembers, uint64(protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE): ApprovalWordVerifiedMembers,
		uint64(protocol.AclAudience_ACL_AUDIENCE_LINK): ApprovalWordSignedLink, uint64(protocol.AclAudience_ACL_AUDIENCE_PUBLIC): ApprovalWordEveryone,
		uint64(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS): ApprovalWordAnyAccount, uint64(protocol.AclAudience_ACL_AUDIENCE_INVITED): ApprovalWordInvited}},
	"CanonicalAction.app_mode": {id: ApprovalLineAppMode, words: map[uint64]string{
		uint64(protocol.AclAppMode_ACL_APP_MODE_HTTP): ApprovalWordWebSite, uint64(protocol.AclAppMode_ACL_APP_MODE_RAW): ApprovalWordAnyConnection}},
	"CanonicalAction.open_routes": {id: ApprovalLineOpenRoutes},
	"CanonicalAction.visitor_pays": {id: ApprovalLineVisitorPays, words: map[uint64]string{
		uint64(protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF): ApprovalWordOff, uint64(protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK): ApprovalWordVisitorsAsked,
		uint64(protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED): ApprovalWordVisitorsRequired}},
	"publish:CanonicalAction.expires_millis":        {id: ApprovalLineUntil, kind: ApprovalValueTime, unset: ApprovalWordNoEnd},
	"listen:CanonicalAction.expires_millis":         {id: ApprovalLineUntil, kind: ApprovalValueTime, unset: ApprovalWordNoEnd},
	"forward:CanonicalAction.expires_millis":        {id: ApprovalLineUntil, kind: ApprovalValueTime, unset: ApprovalWordNoEnd},
	"expose:CanonicalAction.expires_millis":         {id: ApprovalLineUntil, kind: ApprovalValueTime, unset: ApprovalWordNoEnd},
	"access_request:CanonicalAction.expires_millis": {id: ApprovalLineUntil, kind: ApprovalValueTime, unset: ApprovalWordNoEnd},
	"CanonicalAction.cidrs":                         {id: ApprovalLineAddressRanges},
	"CanonicalAction.grant_dst":                     {id: ApprovalLineReaches, parts: approvalReachParts},
	"CanonicalAction.grant_allow": {id: ApprovalLineAllows, texts: map[string]string{"dial": ApprovalWordMayConnect, "listen": ApprovalWordMayAnswer,
		"publish": ApprovalWordMayPublish, "route": ApprovalWordMayRoute, "ssh": ApprovalWordMayRunHere}},
	"access_request:CanonicalAction.agent_id": {id: ApprovalLineAgent, kind: ApprovalValueCode},
	"CanonicalAction.agent_level": {id: ApprovalLineAllows, words: map[uint64]string{
		uint64(protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK): ApprovalWordMaySeeAgent, uint64(protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT): ApprovalWordMayPromptAgent}},
	"CanonicalAction.spend_limit_nano_usd":    {id: ApprovalLineSpendLimit, kind: ApprovalValueAmount},
	"CanonicalAction.rule_id":                 {support: true},
	"CanonicalAction.link_spki_sha256":        {support: true},
	"CanonicalAction.predecessor_grant_id":    {support: true},
	"CanonicalAction.publish_generation":      {support: true},
	"publish:CanonicalAction.subject":         {id: ApprovalLineDevice, kind: ApprovalValueDevice},
	"listen:CanonicalAction.subject":          {id: ApprovalLineDevice, kind: ApprovalValueDevice},
	"egress_change:CanonicalAction.subject":   {id: ApprovalLineDevice, kind: ApprovalValueDevice},
	"forward:CanonicalAction.subject":         {id: ApprovalLineConnectsFrom, kind: ApprovalValueDevice},
	"access_request:CanonicalAction.subject":  {id: ApprovalLineConnectsFrom, kind: ApprovalValueDevice},
	"egress_change:CanonicalAction.grant_dst": {id: ApprovalLineExits, parts: approvalReachParts},
	"CanonicalAction.target_sidecar_id":       {id: ApprovalLineDevice, kind: ApprovalValueDevice},
	"CanonicalAction.target_port":             {id: ApprovalLinePort},
	"access_request:CanonicalAction.repo_id":  {support: true},
	"CanonicalAction.share_network_id":        {id: ApprovalLineOtherNetwork, kind: ApprovalValueCode},
	"CanonicalActionDetail.cidrs":             {id: ApprovalLineAddressRanges},
	"CanonicalActionDetail.target_port":       {id: ApprovalLinePort},
	"CanonicalActionDetail.grant_dst":         {id: ApprovalLineReaches, parts: approvalReachParts},
	"ApprovalRequest.local_port":              {id: ApprovalLineLocalPort},
	"ApprovalRequest.weight":                  {id: ApprovalLineWeight, kind: ApprovalValueCount},
	"ApprovalRequest.alpn":                    {id: ApprovalLineProtocols},
	"ApprovalRequest.socket_name":             {id: ApprovalLineSocketName},
	// the meanings say these two (does_internet_kept, does_internet_after)
	"CanonicalAction.require_default_egress": {said: true},
	"CanonicalAction.took_tainted":           {said: true},

	// a message to support: kind 27
	"SupportFields.product": {support: true},
	"SupportFields.entry":   {id: ApprovalLineSupportItem},
	"SupportFields.kind": {id: ApprovalLineSupportKind, words: map[uint64]string{1: ApprovalWordBug, 2: ApprovalWordFeature, 3: ApprovalWordQuestion,
		4: ApprovalWordPraise, 5: ApprovalWordSecurity, 6: ApprovalWordOtherTopic, 7: ApprovalWordReview, 8: ApprovalWordFixCheck}},
	"SupportFields.rating": {id: ApprovalLineRating, kind: ApprovalValueCount},
	"SupportFields.worked": {id: ApprovalLineWorked, words: map[uint64]string{uint64(supportWorkedNumberYes): ApprovalWordYes,
		uint64(supportWorkedNumberNo): ApprovalWordNo}},
	"SupportFields.text":       {id: ApprovalLineContent},
	"SupportFields.client_ref": {support: true},
	"SupportFields.readers": {id: ApprovalLineReadBy, words: map[uint64]string{supportReaderPerson: ApprovalWordReadByPerson,
		supportReaderTriage: ApprovalWordReadByTriage, supportReaderOwn: ApprovalWordReadByOwn}},
	"SupportFields.reader_scope": {support: true},
	"BundleManifest.events":      {id: ApprovalLineLogEvents, kind: ApprovalValueCount},
	"BundleManifest.first":       {id: ApprovalLineLogFrom, kind: ApprovalValueTime},
	"BundleManifest.last":        {id: ApprovalLineLogTo, kind: ApprovalValueTime},
	"BundleManifest.bytes":       {id: ApprovalLineLogSize, kind: ApprovalValueSize},
	"BundleManifest.sha256":      {support: true},
	"BundleCodeCount.component":  {support: true},
	"BundleCodeCount.code":       {support: true},
	"BundleCodeCount.count":      {support: true},
	"FileFields.name":            {id: ApprovalLineFile},
	"FileFields.type":            {id: ApprovalLineFileType, words: map[uint64]string{1: ApprovalWordTextFile, 2: ApprovalWordPicture, 3: ApprovalWordPicture}},
	"FileFields.size":            {id: ApprovalLineFileSize, kind: ApprovalValueSize},
	"FileFields.sha256":          {support: true},
}

// What a grant's destination names (§8.4): a device, with its port where one is named, a range of addresses, a host or a
// socket. Any other stays as it is.
func approvalReachParts(id string, text string) []*ApprovalNoteValue {
	if named, ok := strings.CutPrefix(text, "sidecar:"); ok {
		device, port, _ := strings.Cut(named, ":")
		decoded, err := hex.DecodeString(device)
		if err != nil || len(decoded) != recordIdByteCount || hex.EncodeToString(decoded) != device {
			return nil
		}
		values := []*ApprovalNoteValue{{Id: id, Kind: ApprovalValueDevice, Text: recordIdOf(decoded).String()}}
		if port != "" {
			values = append(values, approvalContent(id, ApprovalPrintable(port)))
		}
		return values
	}
	for _, prefix := range []string{"ip:", "dns:", "sock:"} {
		if named, ok := strings.CutPrefix(text, prefix); ok && named != "" {
			return []*ApprovalNoteValue{approvalContent(id, ApprovalPrintable(named))}
		}
	}
	return nil
}

// The form of a field of an action of kind, false for none.
func approvalLineFormOf(kind SidecarActionKind, field protoreflect.FieldDescriptor) (approvalLineForm, bool) {
	switch field.ContainingMessage().Name() {
	case "CalendarEventAction", "CalendarEventFields":
		// a calendar write's cards hold every field of an event
		return approvalLineForm{said: true}, true
	}
	key := string(field.ContainingMessage().Name()) + "." + string(field.Name())
	if form, ok := approvalLineForms[approvalKindName(kind)+":"+key]; ok {
		return form, true
	}
	form, ok := approvalLineForms[key]
	return form, ok
}

// Adds the line of a field that the action sets, by the name the terminal prints: texts are its values as the render
// shows them, beside the values they came from. None where another part of the page says it.
func (self *ApprovalRender) addLine(name string, field protoreflect.FieldDescriptor, values []protoreflect.Value, texts []string) *ApprovalLine {
	form, _ := approvalLineFormOf(self.Kind, field)
	if self.Version == canonicalActionVersionAgentRequest && field.Name() == "grant_allow" {
		// a request for one agent says what it allows by its level
		form.said = true
	}
	line := &ApprovalLine{Id: form.id, Name: name, Support: form.support}
	for i, value := range values {
		if form.parts != nil && field.Kind() == protoreflect.StringKind {
			if parts := form.parts(form.id, value.String()); parts != nil {
				line.Values = append(line.Values, parts...)
				continue
			}
		}
		line.Values = append(line.Values, approvalLineValue(form, field, value, texts[i]))
	}
	if !form.said {
		self.Lines = append(self.Lines, line)
	}
	return line
}

// A line of the page's own, about no field of the action.
func approvalLineSaying(id string, name string, value *ApprovalNoteValue) *ApprovalLine {
	return &ApprovalLine{Id: id, Name: name, Values: []*ApprovalNoteValue{value}}
}

// One value of a field, text as the render shows it. A number too large for the page stays text.
func approvalLineValue(form approvalLineForm, field protoreflect.FieldDescriptor, value protoreflect.Value, text string) *ApprovalNoteValue {
	number, numbered := int64(0), false
	switch field.Kind() {
	case protoreflect.BoolKind:
		word := ApprovalWordNo
		if value.Bool() {
			word = ApprovalWordYes
		}
		return &ApprovalNoteValue{Id: word, Kind: ApprovalValueWord, Text: text}
	case protoreflect.BytesKind:
		if form.kind == ApprovalValueDevice || form.kind == ApprovalValueMember {
			return &ApprovalNoteValue{Id: form.id, Kind: form.kind, Text: recordIdOf(value.Bytes()).String()}
		}
		return &ApprovalNoteValue{Id: form.id, Kind: ApprovalValueCode, Text: text}
	case protoreflect.Uint32Kind, protoreflect.Uint64Kind, protoreflect.Fixed32Kind, protoreflect.Fixed64Kind:
		number, numbered = int64(value.Uint()), value.Uint() <= math.MaxInt64
	case protoreflect.Int32Kind, protoreflect.Int64Kind, protoreflect.Sint32Kind, protoreflect.Sint64Kind,
		protoreflect.Sfixed32Kind, protoreflect.Sfixed64Kind:
		number, numbered = value.Int(), true
	}
	if word := form.words[uint64(number)]; numbered && word != "" {
		return &ApprovalNoteValue{Id: word, Kind: ApprovalValueWord, Text: text}
	}
	if field.Kind() == protoreflect.StringKind {
		if word := form.texts[value.String()]; word != "" {
			return &ApprovalNoteValue{Id: word, Kind: ApprovalValueWord, Text: text}
		}
	}
	switch form.kind {
	case ApprovalValueCount, ApprovalValueSize, ApprovalValueTime, ApprovalValueAmount:
		if numbered {
			shown := &ApprovalNoteValue{Id: form.id, Kind: form.kind, Number: number}
			if form.kind == ApprovalValueTime && slices.Contains(approvalComputeSecondsFields, string(field.ContainingMessage().Name())+"."+string(field.Name())) {
				shown.Number *= 1000
			}
			if form.kind == ApprovalValueAmount {
				shown.Text = approvalCurrencyUsd
			}
			if form.kind == ApprovalValueTime && form.unset == ApprovalWordNoEnd && AclGrantHasNoEnd(number) {
				// a grant with no end names a time in the year 2200
				return &ApprovalNoteValue{Id: form.unset, Kind: ApprovalValueWord, Text: strings.ReplaceAll(form.unset, "_", " ")}
			}
			return shown
		}
	case ApprovalValueCode:
		return &ApprovalNoteValue{Id: form.id, Kind: ApprovalValueCode, Text: text}
	}
	return approvalContent(form.id, text)
}

// Adds the lines for what the action leaves unset, where that says something: an allowance without an end.
func (self *ApprovalRender) addUnsetLines(message protoreflect.Message) {
	fields := message.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if form, ok := approvalLineFormOf(self.Kind, field); ok && form.unset != "" && !message.Has(field) {
			self.Lines = append(self.Lines, approvalLineSaying(form.id, string(field.Name()),
				&ApprovalNoteValue{Id: form.unset, Kind: ApprovalValueWord, Text: strings.ReplaceAll(form.unset, "_", " ")}))
		}
	}
}

// A mail's preview as lines of the act: what it says, the conversation it goes into, its files. Nil for a text that no
// mail's preview is, which the page shows whole.
func approvalMailLines(preview string) []*ApprovalLine {
	parts := parseMailSendPreview(preview)
	if parts == nil {
		return nil
	}
	lines := []*ApprovalLine{}
	content := func(id string, name string, text string) {
		if text != "" {
			line := approvalLineSaying(id, name, approvalContent(id, strings.Join(ApprovalUntrustedLines(text), "\n")))
			line.Outside = true
			lines = append(lines, line)
		}
	}
	content(ApprovalLineSubject, "preview.subject", parts.subject)
	content(ApprovalLineConversation, "preview.reply", parts.reply)
	content(ApprovalLineAnswersTo, "preview.answers_to", parts.answersTo)
	if parts.fileCount != 0 {
		lines = append(lines, &ApprovalLine{Id: ApprovalLineFiles, Name: "preview.files", Values: []*ApprovalNoteValue{
			{Id: ApprovalLineFiles, Kind: ApprovalValueCount, Number: parts.fileCount},
			{Id: ApprovalLineFiles, Kind: ApprovalValueSize, Number: parts.fileByteCount},
		}})
		content(ApprovalLineFileNames, "preview.file_names", parts.fileNames)
		if parts.fileUnnamedCount != 0 {
			lines = append(lines, approvalLineSaying(ApprovalLineFilesUnnamed, "preview.files_unnamed",
				&ApprovalNoteValue{Id: ApprovalLineFilesUnnamed, Kind: ApprovalValueCount, Number: parts.fileUnnamedCount}))
		}
	}
	if parts.textUnshown {
		lines = append(lines, approvalLineSaying(ApprovalLineUnshown, "preview.unshown",
			&ApprovalNoteValue{Id: ApprovalWordOtherText, Kind: ApprovalValueWord, Text: "another version of the text, which can say something else"}))
	}
	content(ApprovalLineContent, "preview.text", parts.text)
	return lines
}

// The page's lines: the act's, then what the agent wrote, then until when it can be answered and, for support, who asks.
func (self *ApprovalRender) pageLines() []*ApprovalLine {
	mail := approvalMailLines(self.mailPreview)
	lines := append(append([]*ApprovalLine{}, self.Lines...), mail...)
	preview, summary := self.Preview, self.Summary
	if mail != nil {
		preview = ""
	}
	if self.name != nil {
		lines, summary = append(lines, self.name.lines(self.strangers)...), ""
	}
	for _, said := range []struct{ id, name, text string }{
		{id: ApprovalLineAgentReason, name: "summary", text: summary}, {id: ApprovalLinePreview, name: "preview", text: preview},
	} {
		if said.text != "" {
			line := approvalLineSaying(said.id, said.name, approvalContent(said.id, said.text))
			line.Outside = true
			lines = append(lines, line)
		}
	}
	if end := self.NotAfter.UnixMilli(); !self.NotAfter.IsZero() {
		// a review's answer may end before its request: the page says the earlier time alone
		lines = slices.DeleteFunc(lines, func(line *ApprovalLine) bool {
			return line.Id == ApprovalLineAnswerBy && end <= line.Values[0].Number
		})
		if !slices.ContainsFunc(lines, func(line *ApprovalLine) bool { return line.Id == ApprovalLineAnswerBy }) {
			lines = append(lines, approvalLineSaying(ApprovalLineAnswerBy, "expires",
				&ApprovalNoteValue{Id: ApprovalLineAnswerBy, Kind: ApprovalValueTime, Number: end}))
		}
	}
	for _, asked := range []struct {
		id, name string
		value    Id
	}{{id: ApprovalLineRunId, name: "run", value: self.RunId}, {id: ApprovalLineAgentId, name: "agent", value: self.AgentId}} {
		if asked.value != (Id{}) {
			line := approvalLineSaying(asked.id, asked.name, &ApprovalNoteValue{Id: asked.id, Kind: ApprovalValueCode, Text: asked.value.String()})
			line.Support = true
			lines = append(lines, line)
		}
	}
	return lines
}
