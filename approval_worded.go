//go:build !ios_extension

// Whether an app says all of a request in its own words (owner decision 1161), so that it draws no English block beside
// them. An app asks its own build: a newer `ur` may send an id, a named choice or a kind of value this build has no words
// for, and an older one no page at all. Every doubt answers no, which shows the person the block too: a page never asks
// for an approval of less than the request holds. The lists below name every id of this build, which a test holds, and
// localizations has the words of each.
//
// Values nothing changes. Safe for concurrent use. On every leg but the ios_extension legs, as the render is.

package sidecar

import (
	"slices"
)

// Whether the render's page can say all its text does: every field of its kind has a form, the render holds their lines,
// and the text holds no disclosure without a line and no card of the device's check without its notes.
func (self *ApprovalRender) finished() bool {
	return slices.Contains(approvalLineKinds, self.Kind) && len(self.Lines) != 0 &&
		(self.Compute == nil || (self.Compute.Auto == nil || len(self.Compute.Auto.Notes) != 0) && (self.Compute.DisclosureId == "" ||
			slices.ContainsFunc(self.Lines, func(line *ApprovalLine) bool { return line.Id == ApprovalLineDisclosure })))
}

// Whether this build has words for all the page says: a finished kind, each note, each line, each named choice. cards
// are a calendar write's, without which its page holds no event. A line for support may have no id, since its field's
// name stands there in every language.
func (self *ApprovalPage) Worded(cards *CalendarActionCards) bool {
	if self == nil || !self.Finished || self.Cards && !cards.worded() ||
		!approvalNotesWorded(slices.Concat(self.Reasons, self.Warnings, self.Meanings), nil) {
		return false
	}
	for _, line := range self.Lines {
		if line == nil || len(line.Values) == 0 || !approvalWordedLines[line.Id] && (line.Id != "" || !line.Support || line.Name == "") ||
			!approvalValuesWorded(line.Values) {
			return false
		}
	}
	return true
}

// The same for a calendar write's cards, beside its page: no sentence without a note, as a core from before the notes
// sends one.
func (self *CalendarActionCards) worded() bool {
	if self == nil || len(self.Events) == 0 || self.AudienceWord != "" && !approvalWordedChoices[self.AudienceWord] ||
		(self.Changed != "") != (self.Reason != nil) || !approvalNotesWorded(self.Warnings, self.Flags) {
		return false
	}
	if self.Reason != nil && !approvalNotesWorded([]*ApprovalNote{self.Reason}, nil) {
		return false
	}
	return !slices.ContainsFunc(self.Events, func(card *CalendarActionCard) bool {
		return card == nil || !approvalNotesWorded(card.Warnings, card.Flags)
	})
}

// Whether each note has words, with its field and its values, and each of the sentences is one of the notes.
func approvalNotesWorded(notes []*ApprovalNote, sentences []string) bool {
	said := []string{}
	for _, note := range notes {
		if note == nil || !approvalWordedNotes[note.Id] || note.Field != "" && !approvalWordedLines[note.Field] || !approvalValuesWorded(note.Values) {
			return false
		}
		said = append(said, note.Text)
	}
	return !slices.ContainsFunc(sentences, func(sentence string) bool { return !slices.Contains(said, sentence) })
}

// Whether an app knows how to draw each value.
func approvalValuesWorded(values []*ApprovalNoteValue) bool {
	return !slices.ContainsFunc(values, func(value *ApprovalNoteValue) bool {
		return value == nil || !approvalWordedValues[value.Kind] || value.Kind == ApprovalValueWord && !approvalWordedChoices[value.Id]
	})
}

// The notes an app of this build has words for.
var approvalWordedNotes = map[string]bool{
	ApprovalNoteCalendarHost: true, ApprovalNoteEventHidden: true, ApprovalNoteEventHiddenBefore: true,
	ApprovalNoteEventAddress: true, ApprovalNoteEventAddressBefore: true, ApprovalNoteEventLink: true,
	ApprovalNoteEventLinkHost: true, ApprovalNoteEventLinkUnknown: true, ApprovalNoteEventSourceUnread: true,
	ApprovalNoteEventSourceTitle: true, ApprovalNoteEventSourceLocation: true, ApprovalNoteRequestHidden: true,
	ApprovalNoteRequestHighRisk: true, ApprovalNoteRequestReadOutside: true, ApprovalNoteHostInternational: true,
	ApprovalNoteHolderReads: true, ApprovalNoteHolderReadsMail: true, ApprovalNoteCathedralCommands: true,
	ApprovalNoteCathedralReadsMail: true, ApprovalNoteIndexerReadsMail: true, ApprovalNoteRunsUnwatched: true,
	ApprovalNoteSupportReaders: true, ApprovalNoteSupportReadersPerson: true, ApprovalNoteSupportReadersTriage: true, ApprovalNoteSupportReadersOwn: true,
	ApprovalNoteImportOffline: true, ApprovalNoteImportOnline: true, ApprovalNoteImportReadsAll: true,
	ApprovalNoteImportReadsRepos: true, ApprovalNoteImportPrice: true, ApprovalNoteImportPriceUnread: true, ApprovalNoteRequestLong: true, ApprovalNoteRequestNewer: true,
	ApprovalNoteRequestSealed: true, ApprovalNoteRequestUnread: true, ApprovalNoteRequestMismatch: true,
	ApprovalNoteRequestName: true, ApprovalNoteDisclosureMissing: true, ApprovalNoteLinkHost: true,
	ApprovalNoteLinkUnknown: true, ApprovalNoteSupportFiles: true, ApprovalNoteSupportImage: true, ApprovalNoteCalendarLinkUnread: true,
	ApprovalNoteCalendarLinkGone: true, ApprovalNoteCalendarLinkChanged: true, ApprovalNoteCheckAsks: true,
	ApprovalNoteCheckMember: true, ApprovalNoteCheckPeople: true, ApprovalNoteCheckNewDestination: true,
	ApprovalNoteCheckCopied: true, ApprovalNoteCheckUnclassified: true, ApprovalNoteCheckOwnDefinition: true,
	ApprovalNoteCheckSession: true, ApprovalNoteCheckContinues: true, ApprovalNoteCheckCrosses: true,
	ApprovalNoteCheckAttached: true, ApprovalNoteCheckBudget: true, ApprovalNoteCheckSecret: true,
	ApprovalNoteCheckHidden: true, ApprovalNoteCheckInstructions: true, ApprovalNoteCheckFile: true,
	ApprovalNoteCheckCalendarShared: true, ApprovalNoteCheckEventLink: true, ApprovalNoteCheckSupportPrivate: true,
	ApprovalNoteCheckSupportTee: true, ApprovalNoteCheckReadMissing: true, ApprovalNoteCheckAlways: true,
	ApprovalNoteCheckLimit: true, ApprovalNoteCheckAskedBefore: true, ApprovalNoteCheckUnavailable: true,
	ApprovalNoteCheckNotAcknowledged: true, ApprovalNoteCheckMarked: true, ApprovalNoteCheckOther: true, ApprovalNoteDoesAdmitDevice: true,
	ApprovalNoteDoesAdmitBrowser: true,
	ApprovalNoteDoesRecoverMine:  true, ApprovalNoteDoesRecoverAsk: true, ApprovalNoteDoesRecoverOwner: true,
	ApprovalNoteDoesRecoverCosign: true, ApprovalNoteDoesRecoverSigned: true, ApprovalNoteDoesRecoverFrom: true,
	ApprovalNoteDoesRecoverSameCode: true, ApprovalNoteDoesRecoverRefused: true,
	ApprovalNoteDoesScheduled: true, ApprovalNoteDoesSendMail: true, ApprovalNoteDoesMailAgain: true, ApprovalNoteDoesCreateAddress: true,
	ApprovalNoteDoesUnsubscribe: true, ApprovalNoteDoesMailUnverified: true, ApprovalNoteDoesOpenAddress: true,
	ApprovalNoteDoesSendEnclave: true, ApprovalNoteDoesSendMember: true, ApprovalNoteDoesSendDevice: true,
	ApprovalNoteDoesStartDevice: true, ApprovalNoteDoesStartEnclave: true,
	ApprovalNoteDoesAttachedTask: true, ApprovalNoteDoesCallService: true, ApprovalNoteDoesSendReviewed: true,
	ApprovalNoteDoesSetRecord: true, ApprovalNoteDoesDeleteRecord: true, ApprovalNoteDoesRaiseBudget: true,
	ApprovalNoteDoesWriteEvents: true, ApprovalNoteDoesCalendarSession: true, ApprovalNoteDoesInternetOpen: true, ApprovalNoteDoesInternetExits: true,
	ApprovalNoteDoesInternetKept: true, ApprovalNoteDoesInternetNone: true, ApprovalNoteDoesInternetChange: true,
	ApprovalNoteDoesInternetAfter: true, ApprovalNoteDoesShareOut: true, ApprovalNoteDoesShareIn: true,
	ApprovalNoteDoesReceiveMail:  true,
	ApprovalNoteDoesManageAgents: true, ApprovalNoteDoesSeeAgent: true, ApprovalNoteDoesPromptAgent: true, ApprovalNoteDoesCreateEnclave: true, ApprovalNoteDoesOwnCloud: true,
	ApprovalNoteDoesPriceUnknown: true, ApprovalNoteDoesImport: true, ApprovalNoteDoesStraight: true,
	ApprovalNoteDoesDeleteEnclave: true, ApprovalNoteDoesSupport: true, ApprovalNoteDoesShareProgram: true,
	ApprovalNoteDoesSchedule: true, ApprovalNoteDoesFinishWork: true, ApprovalNoteDoesGitUse: true,
	ApprovalNoteDoesGitList: true, ApprovalNoteDoesGitCloud: true, ApprovalNoteDoesGitSession: true,
	ApprovalNoteDoesGitRun: true, ApprovalNoteDoesGitAway: true, ApprovalNoteInsteadGitList: true, ApprovalNoteInsteadRulesFile: true, ApprovalNoteInsteadBudget: true, ApprovalNoteDoesPush: true, ApprovalNoteDoesReplaceCommits: true,
	ApprovalNoteDoesDeleteRef: true, ApprovalNoteDoesMoveTag: true, ApprovalNoteDoesHostRuns: true,
	ApprovalNoteDoesAssistantRead: true, ApprovalNoteDoesAssistantChange: true, ApprovalNoteDoesAssistantCode: true,
	ApprovalNoteDoesAssistantsOpen: true, ApprovalNoteDoesAssistantsWho: true,
	ApprovalNoteDoesPushAgain: true, ApprovalNoteActUnconfirmed: true, ApprovalNoteActUnconfirmedSimilar: true,
	ApprovalNoteDoesGivenFolderReplace: true, ApprovalNoteDoesGivenFolderDelete: true,
	ApprovalNoteDoesMakeRepository: true, ApprovalNoteDoesRepositoryFiles: true, ApprovalNoteDoesRepositoryGit: true, ApprovalNoteInsteadRepository: true,
	ApprovalNoteActUncertain: true, ApprovalNoteActUncertainSimilar: true, ApprovalNoteActDone: true,
	ApprovalNoteActDoneSimilar: true, ApprovalNoteActOffline: true,
	ApprovalNoteDoesExpose: true, ApprovalNoteDoesExposeInternet: true, ApprovalNoteDoesExposeUnnamed: true,
}

// The labels, a note's field among them.
var approvalWordedLines = map[string]bool{
	ApprovalFieldHost: true, ApprovalFieldEventId: true, ApprovalFieldOccurrence: true, ApprovalFieldRevision: true,
	ApprovalFieldTitle: true, ApprovalFieldStart: true, ApprovalFieldEnd: true, ApprovalFieldZone: true,
	ApprovalFieldRecurrence: true, ApprovalFieldLocation: true, ApprovalFieldReminders: true,
	ApprovalFieldAttendees: true, ApprovalFieldDescription: true, ApprovalFieldMails: true, ApprovalFieldSource: true,
	ApprovalFieldAddress: true, ApprovalFieldUrl: true, ApprovalLineAgentReason: true, ApprovalLinePreview: true,
	ApprovalLineAnswerBy: true, ApprovalLineRunId: true, ApprovalLineAgentId: true, ApprovalLineTo: true,
	ApprovalLineFrom: true, ApprovalLineGroup: true, ApprovalLineSubject: true, ApprovalLineConversation: true,
	ApprovalLineAnswersTo: true, ApprovalLineFiles: true, ApprovalLineFileNames: true, ApprovalLineFilesUnnamed: true,
	ApprovalLineUnshown: true, ApprovalLineMailDomain: true, ApprovalLineUntil: true, ApprovalLineContentHash: true,
	ApprovalLineRepositoryId: true, ApprovalLinePath: true, ApprovalLineVersion: true, ApprovalLineWhy: true,
	ApprovalLineContent: true, ApprovalLineInput: true, ApprovalLineTool: true, ApprovalLineMember: true,
	ApprovalLineDevice: true, ApprovalLineMode: true, ApprovalLineWhenBusy: true, ApprovalLineFolder: true,
	ApprovalLineFile: true, ApprovalLineFileText: true, ApprovalLineTainted: true, ApprovalLineModel: true,
	ApprovalLineEffort: true, ApprovalLineTools: true, ApprovalLineHarness: true, ApprovalLineAgent: true,
	ApprovalLineSession: true, ApprovalLineProject: true, ApprovalLinePermissions: true, ApprovalLineReadOnly: true,
	ApprovalLineBudget: true, ApprovalLineBudgetNow: true, ApprovalLineBudgetPeriod: true, ApprovalLineEnclave: true,
	ApprovalLineSize: true, ApprovalLineProvider: true, ApprovalLineProtection: true, ApprovalLineRegion: true,
	ApprovalLinePricePerHour: true, ApprovalLineMonthKept: true, ApprovalLineAmountKept: true,
	ApprovalLineInternet: true, ApprovalLineTakes: true, ApprovalLineTakesSteps: true, ApprovalLineTakesFlagged: true,
	ApprovalLineTakesOutside: true, ApprovalLineTakesMails: true, ApprovalLineTakesEvents: true,
	ApprovalLineTakesPages: true, ApprovalLineTakesResults: true, ApprovalLineConnection: true,
	ApprovalLineService: true, ApprovalLineAccount: true, ApprovalLineMethod: true, ApprovalLineQuery: true,
	ApprovalLineEffect: true, ApprovalLineResult: true, ApprovalLineReviewer: true, ApprovalLineSeverity: true,
	ApprovalLineCriterion: true, ApprovalLineCriterionMet: true, ApprovalLineFinding: true,
	ApprovalLineEvidence: true, ApprovalLineReviewCost: true, ApprovalLineDetails: true,
	ApprovalLineGatewayAccess: true, ApprovalLineKeepsVersions: true, ApprovalLineRestoredRun: true,
	ApprovalLineRestored: true, ApprovalLineRecordName: true, ApprovalLineRecordType: true,
	ApprovalLineRecordValue: true, ApprovalLineRecordKept: true, ApprovalLineRepository: true,
	ApprovalLineAlsoRead: true, ApprovalLineBranch: true, ApprovalLineTag: true, ApprovalLinePlainLetters: true,
	ApprovalLineRefChange: true, ApprovalLineCommitNow: true, ApprovalLineCommitAfter: true, ApprovalLineReplacedCommits: true, ApprovalLineReplacedCommitsAtLeast: true,
	ApprovalLineNewCommits: true, ApprovalLineCommits: true, ApprovalLineOlderCommits: true,
	ApprovalLineHostRuns: true, ApprovalLineHostRunsMore: true, ApprovalLineProgram: true, ApprovalLineShares: true,
	ApprovalLineGoal: true, ApprovalLineHistory: true, ApprovalLineAudience: true, ApprovalLineLinkShows: true,
	ApprovalLineHoldsAgents: true, ApprovalLineHoldsLinks: true, ApprovalLineHoldsInputs: true,
	ApprovalLineHoldsSessions: true, ApprovalLineHoldsMessages: true, ApprovalLineHoldsSearches: true,
	ApprovalLineHoldsFileReads: true, ApprovalLineHoldsFiles: true, ApprovalLineHoldsUnread: true,
	ApprovalLineHoldsOther: true, ApprovalLineLeftOutPrivate: true, ApprovalLineLeftOut: true,
	ApprovalLineSecretsRemoved: true, ApprovalLineRunsAt: true, ApprovalLineRunsEvery: true,
	ApprovalLineTimeZone: true, ApprovalLineRunsOn: true, ApprovalLineDueAfter: true, ApprovalLineTiming: true,
	ApprovalLineCatchUp: true, ApprovalLinePauseLimit: true, ApprovalLineNewAccess: true, ApprovalLineNewAgents: true,
	ApprovalLineProgramChanged: true, ApprovalLineApprovedBefore: true, ApprovalLineWidens: true,
	ApprovalLineWas: true, ApprovalLineDisclosure: true, ApprovalLineReviewCostMost: true,
	ApprovalLineReviewHold: true, ApprovalLineMayMail: true, ApprovalLineMayMailDomains: true,
	ApprovalLineMayWriteCalendars: true, ApprovalLineMayCall: true, ApprovalLineMayFetch: true,
	ApprovalLineMayUseGit: true, ApprovalLineMayFinish: true, ApprovalLineRunBudget: true,
	ApprovalLineMonthBudget: true, ApprovalLineTemplate: true, ApprovalLineTemplateFiles: true,
	ApprovalLineBranchPrefix: true, ApprovalLineFirstRun: true, ApprovalLineDraftsModel: true,
	ApprovalLineDraftsCost: true, ApprovalLineTargetBranch: true, ApprovalLineDestination: true,
	ApprovalLineRemote: true, ApprovalLinePractice: true, ApprovalLineAppliesTo: true, ApprovalLineAfterMerge: true,
	ApprovalLineCommitFiles: true, ApprovalLineDoesFirst: true, ApprovalLineChecks: true, ApprovalLineCommands: true,
	ApprovalLinePort: true, ApprovalLineAppMode: true, ApprovalLineOpenRoutes: true, ApprovalLineVisitorPays: true,
	ApprovalLineConnectsFrom: true, ApprovalLineReaches: true, ApprovalLineAllows: true, ApprovalLineSpendLimit: true,
	ApprovalLineAddressRanges: true, ApprovalLineOtherNetwork: true, ApprovalLineExits: true,
	ApprovalLineSocketName: true, ApprovalLineLocalPort: true, ApprovalLineProtocols: true, ApprovalLineWeight: true,
	ApprovalLinePublicName: true, ApprovalLinePublicNameAlso: true, ApprovalLinePortProgram: true, ApprovalLineStrangers: true,
	ApprovalLineSupportItem: true, ApprovalLineSupportKind: true, ApprovalLineReadBy: true,
	ApprovalLineLogEvents: true, ApprovalLineLogFrom: true, ApprovalLineLogTo: true, ApprovalLineLogSize: true,
	ApprovalLineFileType: true, ApprovalLineFileSize: true, ApprovalLineEnclaveFor: true, ApprovalLineIdleStop: true,
	ApprovalLineImportSource: true, ApprovalLineImportVersion: true, ApprovalLineImportFormats: true,
	ApprovalLineFeatured: true, ApprovalLineLicence: true, ApprovalLineTurnedOn: true, ApprovalLineTurnedOff: true,
	ApprovalLineSetting: true, ApprovalLineSetupSites: true, ApprovalLineLaterSites: true,
	ApprovalLineImportRepository: true,
	ApprovalLineAssistant:        true, ApprovalLineAssistantSite: true, ApprovalLineAssistantCode: true, ApprovalLineAssistantReads: true,
	ApprovalLineAssistantChanges: true, ApprovalLineAssistantDays: true, ApprovalLineAssistantAddress: true,
	ApprovalLineSetupMinutes: true, ApprovalLineRating: true, ApprovalLineWorked: true,
}

// The named choices.
var approvalWordedChoices = map[string]bool{
	ApprovalWordYes: true, ApprovalWordNo: true, ApprovalWordNoEnd: true, ApprovalWordReadOutside: true,
	ApprovalWordWebTool: true, ApprovalWordUnwatched: true, ApprovalWordSettingsChanged: true,
	ApprovalWordSameProgram: true, ApprovalWordRecordUnread: true, ApprovalWordProgramNew: true,
	ApprovalWordFromContainer: true, ApprovalWordFromEnclave: true, ApprovalWordFromAssistant: true, ApprovalWordReadsUnseen: true,
	ApprovalWordScheduled: true, ApprovalWordNewTask: true, ApprovalWordIntoRunning: true,
	ApprovalWordAfterwards: true, ApprovalWordItDecides: true, ApprovalWordWaits: true, ApprovalWordNewSession: true,
	ApprovalWordSessionFolder: true, ApprovalWordInternetExits: true, ApprovalWordInternetChosen: true,
	ApprovalWordInternetNone: true, ApprovalWordInternetStraight: true, ApprovalWordPerDay: true,
	ApprovalWordPerMonth: true, ApprovalWordPerRun: true, ApprovalWordGoesOn: true, ApprovalWordCrosses: true,
	ApprovalWordOwnData: true, ApprovalWordReaches: true, ApprovalWordMajor: true, ApprovalWordBlocker: true,
	ApprovalWordCalendarViewers: true, ApprovalWordNobody: true, ApprovalWordNotRead: true,
	ApprovalWordOtherText: true, ApprovalWordRefNew: true, ApprovalWordRefAdds: true, ApprovalWordRefReplaces: true,
	ApprovalWordAssistantFiles: true, ApprovalWordAssistantMail: true, ApprovalWordAssistantSessions: true,
	ApprovalWordAssistantNetwork: true, ApprovalWordAssistantReadsOnly: true, ApprovalWordAssistantChanges: true,
	ApprovalWordRefMoves: true, ApprovalWordRefDeletes: true, ApprovalWordNone: true, ApprovalWordOff: true,
	ApprovalWordProgramWhole: true, ApprovalWordProgramPart: true, ApprovalWordNetworkMembers: true,
	ApprovalWordAnyAccount: true, ApprovalWordSharePreview: true, ApprovalWordEveryDay: true, ApprovalWordOnce: true,
	ApprovalWordMonday: true, ApprovalWordTuesday: true, ApprovalWordWednesday: true, ApprovalWordThursday: true,
	ApprovalWordFriday: true, ApprovalWordSaturday: true, ApprovalWordSunday: true, ApprovalWordOnTime: true,
	ApprovalWordCheapestBy: true, ApprovalWordNotInTee: true, ApprovalWordTeePlatform: true, ApprovalWordInTee: true,
	ApprovalWordInTeeHolder: true, ApprovalWordOnDevice: true, ApprovalWordChosenForYou: true,
	ApprovalWordSameFamily: true, ApprovalWordTemplateInstall: true, ApprovalWordTemplateUpdate: true,
	ApprovalWordDraftSettings: true, ApprovalWordOwnPulls: true, ApprovalWordInEnclave: true,
	ApprovalWordPushAsks: true, ApprovalWordMergePush: true, ApprovalWordPullOpened: true,
	ApprovalWordPullUpdated: true, ApprovalWordAllWork: true, ApprovalWordUpdateFirst: true,
	ApprovalWordConflict: true, ApprovalWordNothingFirst: true, ApprovalWordVerifiedMembers: true,
	ApprovalWordSignedLink: true, ApprovalWordEveryone: true, ApprovalWordInvited: true, ApprovalWordWebSite: true,
	ApprovalWordAnyConnection: true, ApprovalWordVisitorsAsked: true, ApprovalWordVisitorsRequired: true,
	ApprovalWordMayConnect: true, ApprovalWordMayAnswer: true, ApprovalWordMayPublish: true,
	ApprovalWordMayRoute: true, ApprovalWordMayRunHere: true, ApprovalWordMaySeeAgent: true, ApprovalWordMayPromptAgent: true, ApprovalWordBug: true, ApprovalWordFeature: true,
	ApprovalWordQuestion: true, ApprovalWordPraise: true, ApprovalWordSecurity: true, ApprovalWordOtherTopic: true,
	ApprovalWordReadByPerson: true, ApprovalWordReadByTriage: true, ApprovalWordReadByOwn: true, ApprovalWordTextFile: true,
	ApprovalWordPicture: true, ApprovalWordRunsAgents: true, ApprovalWordRunsSearch: true,
	ApprovalWordInternetListed: true, ApprovalWordAsksLater: true, ApprovalWordReview: true, ApprovalWordFixCheck: true,
}

// The kinds of value.
var approvalWordedValues = map[string]bool{
	ApprovalValueContent: true, ApprovalValueCount: true, ApprovalValueTime: true, ApprovalValueAmount: true,
	ApprovalValueSize: true, ApprovalValueDevice: true, ApprovalValueMember: true, ApprovalValueWord: true,
	ApprovalValueCode: true, ApprovalValueDay: true,
}
