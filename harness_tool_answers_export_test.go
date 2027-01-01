//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_testhooks && !ur_enclave

// What the Harness's tools answer over the made-up data of their own tests, for the check of the one written form
// (harness_tool_answers_test.go; INTEGRATION.md SKL-20).
package sidecar

import (
	"maps"
	"slices"
	"sync"
	"testing"
)

// One answer that a model reads.
type HarnessToolAnswerForTest struct {
	Tool string
	Text []byte
}

// The tests whose calls show the tools' answers.
var testHarnessAnsweringTests = []func(t *testing.T){
	// repositories, files and the record
	TestHarnessEvsListAnswersWhatOtherToolsTake, TestHarnessEvsReadTakesEveryNameOfAFile, TestHarnessReadAndLsTakeThePathsOfTheNetwork, TestSearchesThatFindNothingSayWhereTheyLooked,
	TestHarnessWriteAndEditTakeAPathOfTheNetwork, TestHarnessHistoryAndFoldersNameWhatOtherToolsTake, TestHarnessExactAgentConfigToolsKeepApprovalScope,
	TestHarnessSearchMatchesMcpResults, TestHarnessGnuGrepFrontendNative, TestHarnessAttemptsRejectLaterVerdict, TestHarnessAmplifierPatchAndSignature,
	TestToolDetailsForDiffAndStatus, TestJjToolInGitsPlace, TestGivenFolderChangesAskThePerson, TestGivenFolderReadMarksTheRun,
	TestHarnessRecordAppendCoordinationKindsOnly, TestHarnessRecordQueryStubsUntrustedRows, TestHarnessRecordQueryIncludeTaintsFirst,
	// agents, runs and jobs
	TestThreeQuestionsInTheHarness, TestAgentsToolsAnswerWhatEveryToolTakes, TestHarnessTaintedPromptTaintsReceiver, TestHarnessAgentWaitSet,
	TestAgentCallsByAnIdOfTwoAgentsMeetNeither, TestHarnessCrossingAheadOfRoomAndJob, TestHarnessJobQueueStopAndWait, TestHarnessJobReadAnswersOnceTheJobsMessageIsQueued,
	TestHarnessUrRunsSizesOnly, TestHarnessListLiveNamesTheVersion, TestHarnessResultCapLongOutputReadsBack, TestAgentWorkGoalHistoryAndStableSteps,
	TestHarnessUrCommandThroughRun, TestHarnessContextEditThroughTheWeakLoop, TestHarnessToolsLoadThroughTheWeakLoop,
	// the person, their mail and calendar, and what is open
	TestHarnessParallelQuestionAfterTurn, TestHarnessMailSummaryCitedAndNot, TestHarnessMailSendRelease, TestHarnessCalendarProposalCardsRequireTheirOwnHostAndResult, TestCalendarProposalIcs,
	TestHarnessSupportReadTaintsFirstAndListTaintsNothing, TestHarnessSupportListNamesMessagesAsSupportSendDid,
	TestThreadEndCheckFollowUpNeedsNoPlan, TestThreadsListShowsDroppedAndFlagsUntrustedTitles,
	TestHarnessProblemReportsReachProgramAndEnd,
	// services, the web, models and money
	TestListenersHarnessTool, TestModelsListReportsHarnessStrength, TestHarnessGoAppBuildsAndRuns,
	TestComputeBalanceToolHidesTheNetworksBalance, TestComputeSpendToolMarksUnsignedLabels, TestComputeBudgetRaiseToolFilesKind21,
	TestSkillFindAnswersInWords, TestSkillReadHarnessEnclaveProfiles, TestWebSearchToolDisclosureAttached,
	TestWebFetchUntaintedComposedIsRead,
}

// Every tool that is registered, and the answers of the tests above and of more, made anew.
func HarnessToolAnswersForTest(t *testing.T, more ...func(t *testing.T)) ([]string, []*HarnessToolAnswerForTest) {
	t.Helper()
	stateLock, answers := sync.Mutex{}, []*HarnessToolAnswerForTest{}
	for _, specs := range []map[string]*HarnessToolSpec{harnessToolSpecs, harnessNetworkSearchSpecs} {
		for name, spec := range specs {
			spec.observe = func(_ *HarnessCall, _ []byte, result *HarnessToolResult) {
				stateLock.Lock()
				defer stateLock.Unlock()
				answers = append(answers, &HarnessToolAnswerForTest{Tool: name, Text: []byte(result.Text)})
			}
			defer func() { spec.observe = nil }()
		}
	}
	for _, test := range slices.Concat(testHarnessAnsweringTests, more) {
		test(t)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	names := map[string]bool{}
	for _, specs := range []map[string]*HarnessToolSpec{harnessToolSpecs, harnessNetworkSearchSpecs} {
		for name := range specs {
			names[name] = true
		}
	}
	return slices.Sorted(maps.Keys(names)), slices.Clone(answers)
}
