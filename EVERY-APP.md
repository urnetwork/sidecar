# Everything that a person does, from each app alone

Decision 1423: a person who has only one of our apps can use all of Sidecar from it. This list is what "all" means, a row each. sdk/cgo/alone/list_test.go reads it and fails while something is missing.

**A row** is one thing that a person or their agent does. *Design* names the rows of DESIGN-UI.md that show it, *Cases* those of INTEGRATION.md. *Pages* are the sdk's Open...ViewController, *Kinds* the numbers of sidecar_gate.go's actions that a person approves, *Settings* the rows of Account and Settings.

**Journeys** are the TestJourney functions in sdk/cgo/alone that prove the row, without "TestJourney". Each runs as all nine builds that people get: iPhone and iPad, Android from our own site and from Google Play, the browser, Windows, Linux, the Mac from our own site and from the App Store, and `ur`. It has the real sdk and core, opened with that app's own settings, against our own server's code; no app's screens are in it. An empty cell is a row that nothing proves. A journey stands here only for what it really does: a page that opens isn't yet the thing done on it, and a "no, because" isn't the thing either.

An app that can't do a row stays red. "Can't" needs the design's sentence or the platform's own documentation, quoted under "Why an app can't". It frees the app of the button alone: the row's journey still passes in that app, and shows there what the person has instead, the same thing on their computer or a plain word.

A journey drives the sdk, so each run also notes which pages and calls it made in which app, and the check looks for each of them in that app's own screens. A journey that passes in an app without the button proves nothing.

## Start

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| start-community | Make an account and set the network up on Community, its data on this device | A1 T68 | START-1 HOME-1 | SetUp SidecarShell SignInMethods |  |  | StartOnCommunity |
| start-pro | The same with Pro | A1 T68 | START-1 | SetUp SidecarShell |  |  | StartOnPro |
| buy-pro | Choose Pro in the app and pay for it | A6 | PAY-6 | ProFeatures PlanChange CryptoInvoice TrialQuestion |  |  | BuysPro RenewsAndEndsPro |
| words | See the 12 recovery words and write them down |  | START-1 START-5 | SetUp |  | recovery_code | StartOnPro MakesANewRecoveryCode |
| restart | Quit and open the app again, in the middle of the set-up and after it: nothing is lost |  | START-1 START-6 HOME-12 | SetUp SidecarShell |  |  | StartOnCommunity StartOnPro AsksForTheAccountOnceAStart |
| unlock | Open the app again with the device's own unlock |  | HOME-12 SITE-11 | Waiting |  |  | UnlocksAfterAWhile UnlocksAtItsStart |
| who-reads | Be told once, plainly, who can read what leaves the device, and agree or not | T86 T12 T22 S3 T59 | SAFE-2 | Disclosures RunPrivacy |  | disclosures | KeepsADisclosure ReadsWhoReadsAlong |

## The person's own devices

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| device-in | Let a second device of one's own in, by the number that both show | TM3 | START-2 | WaitingDevices TeamWaiting Waiting Approvals OtherDevices DeviceClock |  | other_devices | LetsASecondDeviceIn LetsNobodyInWithoutTheComputersUnlock |
| device-refuse | Turn a strange device away | TM3 | START-2 | WaitingDevices Approvals |  |  | TurnsAStrangeDeviceAway |
| limit-devices | Be told how many devices the plan connects at once, and what helps, where one more is refused |  | START-2 | SidecarShell |  |  | IsToldTheLimitOfDevices ReachesTheStorageAtTheLimitOfDevices |
| device-remove | Remove a lost or stolen device | D2 | START-4 | OtherDevices ManageDevices SidecarManageDevices HiddenTexts |  | other_devices | RemovesADevice FindsADevice |
| device-settings | Keep what a removed device had set, or confirm it afterwards: a limit that it set holds until then |  | START-4 | SettingsToConfirm OtherDevices |  | other_devices | KeepsWhatARemovedDeviceSet ConfirmsWhatARemovedDeviceSet |
| words-back | Lose the only device, and come back with the 12 words alone |  | START-5 | SetUp Waiting |  |  | ComesBackWithTheWords |
| words-new | Make a new recovery code |  | START-5 | SetUp |  | recovery_code | MakesANewCode MakesANewRecoveryCode |
| keys-lost | Get going again on a device that lost its keys and is still signed in |  | START-5 | LostKeys |  |  | OpensLostKeysWithTheWords StartsNewAfterLostKeys |
| export | Export the network's storage to a folder or disk | ST5 | HOME-6 HOME-13 | Storage StorageRestore |  | storage | RestoresFromAnExport |
| takeout | Take everything out, as files that open without us, also after a plan has ended (decisions 1497, 1500 to 1502) | ST21 |  | Takeout |  | storage | TakesEverythingOut TakesEverythingOutAfterThePlanEnded |
| restore | Bring an export back, also when it stopped halfway | ST16 | HOME-6 | StorageRestore |  | storage | RestoresFromAnExport RestoresWithAnotherAttemptOpen |
| sign-out | Sign out, and in again; also on the only device and on one that holds the storage |  | START-7 | SignOut Kept KeptStorage TakeBack SignedOutStorage |  | account | SignsOutAndInAgain SignsTheOnlyDeviceOut SignsOutWithItsOwnStorage |
| left-behind | Erase what a signed-out network left on this device: each network is asked for by its name, and one can stay (decision 1471) |  | START-7 | LeftData |  | account | ErasesWhatASignedOutNetworkLeft |
| approval-key | Make this device's approval key, by its own unlock |  | SAFE-1 START-5 | PresenceKey |  | pending_approvals | MakesAnAddressWhenApproved IsAskedForACodeBeforeTheFirstKey |

## Mail and calendar

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| mail-on | Turn mail on and choose the first address | B1 B2 | MAIL-1 | BurnerHome MailReceiving | 2 |  | MakesMailAddresses |
| mail-off | Turn mail off and on again, for this device or the whole network | B21 | MAIL-1 |  |  |  | TurnsMailOffHere TurnsMailOffForTheNetwork AColleagueReadsThatMailIsOff |
| mail-address | Make an address or inbox, change and remove it | B9 B3 B4 | MAIL-2 | BurnerHome MailInboxEdit MailList | 8 9 |  | MakesMailAddresses MakesAnAddressWhenApproved |
| mail-category | Make a category for a site | B8 B6 B14 | MAIL-2 | NewCategory MailCategory | 8 |  | MakesAMailCategory |
| mail-group | Make a group, add and remove people | B15 B16 B17 | MAIL-5 | NewGroup MailGroup | 8 9 |  | MakesMailAddresses |
| mail-read | Receive mail and read it, also what came while the app was closed | B12 B3 B4 | MAIL-1 HOME-9 | MailList MailMessage |  |  | MailWithTheInternetOnCommunity MailWithTheInternetOnPro MailComesWhileTheAppIsClosedAndASenderIsBlocked |
| mail-search | Find a message | B5 | FIND-1 | MailSearch |  |  | MailWithTheInternetOnCommunity MailWithTheInternetOnPro |
| mail-send | Write, answer and send, with and without "Send when approved" | B12 | MAIL-3 MAIL-4 | MailCompose MailOutbox | 14 |  | MailWithTheInternetOnCommunity MailWithTheInternetOnPro |
| mail-allowed | Let mail go for some days to a domain whose mail server can't be authenticated, and end that | B12 | MAIL-3 | MailAllowed | 18 |  | AllowsAMailServerThatCantBeChecked |
| mail-login | See, copy and make a login's password; be done with the login | B7 B8 B13 | MAIL-2 | MailCategory LoginSheet | 8 9 |  | LoginsPassword |
| mail-deletions | Decide about what a removed device had deleted: it goes only by the person's answer (proved beside the journeys) | B7 | START-4 | RemovedDeletions RemovedDeletionsSheet |  |  |  |
| mail-fill | Have a site's form filled, and a passkey made there, by the app as the system's password manager | B8 | SITE-4 MAIL-2 | FillSettings |  |  | FillsASitesForm |
| browser-fill | Let a web browser on the computer ask Burner, by the number that both show, and have a site's form filled through it after the unlock | B7 B8 | SITE-4 MAIL-2 | Browsers PasskeyUse |  |  | FillsThroughTheWebBrowser |
| find-login | Find a login over any program and copy its password, which leaves the clipboard after a while | B6 B8 | MAIL-2 | QuickLogin |  |  | FindsALogin |
| mail-rotate | Change a category's address, or burn it | B13 B6 | MAIL-3 | MailCategory | 8 9 |  | LeavesAListRotatesAndBurns |
| mail-forwarding | Have all mail of an address or a category go on to an address elsewhere, by the code that went there, and end it | B18 | MAIL-3 | MailTools MailForwarding | 14 |  | SendsTheirMailOnToAnotherAddress |
| mail-send-on | Send a message on with its files, and answer from a category's address | B12 B6 | MAIL-3 | MailCompose | 14 |  | SendsAMessageOnAndAnswersFromACategory |
| agent-address | Give an agent an email address of its own, see it and delete it | T8 B9 | MAIL-2 | AgentMailAddress MailInboxEdit | 8 9 |  | GivesAnAgentAnAddress |
| mail-leave | Leave a mailing list | B19 | MAIL-6 | MailMessage MailTools | 30 |  | LeavesAListRotatesAndBurns |
| mail-block | Block a sender, and unblock | B25 B26 B18 | MAIL-6 | MailBlocked |  |  | MailComesWhileTheAppIsClosedAndASenderIsBlocked |
| mail-wizard | Go through the senders one at a time | B23 B24 | MAIL-6 | MailCleanup | 30 |  | GoesThroughTheSenders |
| mail-spam | See what is spam and why, and say what isn't | B20 B18 | MAIL-6 | MailList MailMessage |  |  | SeesSpamAndPutsItRight |
| mail-rules | Rules that sort mail with a model on the device |  | MAIL-6 | MailRules |  |  | ARuleLeavesTheListsNobodyOpens |
| mail-spam-model | Choose the model that looks for spam, and whom a report of spam tells | B18 B20 | MAIL-6 | MailSpam |  |  | ChoosesWhatLooksForSpam |
| mail-records | See the mail's records, and let one be repaired | B21 B22 | MAILDNS-8 MAILDNS-9 | MailRecords |  |  | MailToTheirOwnDomain |
| mail-domain | Mail at a domain of one's own | TM9 TM10 TM11 | TEAM-7 MAILDNS-13 | TeamDomains MailRecords SidecarNetworkMail |  |  | MailToTheirOwnDomain |
| own-domain | Add, check and remove a domain of one's own without a Team, on every plan (decision 1527) | TM9 TM10 TM11 | TEAM-7 | TeamDomains SidecarTeamDomains |  | domains | AddsADomainWithoutATeam |
| page-own-domain | Put a web page at a domain of one's own | BR2 BR6 |  | PublishName | 1 | bridge | ServesAPageAtTheirOwnDomain |
| mail-indexer | Have the mail received while every device sleeps: an indexer | B10 B11 | ENC-3 ENC-4 | MailIndexer | 3 19 |  | LetsTheMailIndexerIn StartsAnEnclaveForTheNetworksMail OtherComputerTakesTheMailWhileTheAppIsClosed |
| mail-indexer-notice | Be told that the network's mail indexer receives the mail, whoever set it up; it gets in by the yes of an Owner or Admin (decisions 1491 and 1499) | B1 B10 B11 | ENC-3 ENC-4 | BurnerHome MailIndexer | 3 19 |  | HearsOfTheMailIndexer LetsTheMailIndexerIn |
| calendar | Link a calendar, and read it | B18 | TOOL-3 | MailTools Calendars |  | calendars | LinksACalendar |
| calendar-agent | An agent changes the calendar, each time after the person's yes | B18 | TOOL-3 | Approvals | 25 | calendars | AnAgentChangesTheCalendar |
| calendar-proposed | See the events that an agent proposed while no calendar takes any, and add each to the device's calendar app or say no (§23.11) | T3 |  | CalendarOffer |  |  | TakesAnEventThatAnAgentProposed |

## Bot

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| bot-run | Talk with the bot from start to end; stop it; go on later | T1 T9 T10 T11 | BOT-1 BOT-4 | BotRun Sessions SessionThread HarnessThread |  |  | TalksWithTheBot StopsTheBot GoesOnWithTheBot ItsBotGoesOnBehindAnotherApp |
| given-folders | Give an agent a folder of the phone, and answer for what it changes there |  | BOT-1 REC-2 | GivenFolders | 36 |  | GivesAnAgentAFolderOfThePhone |
| bot-question | Answer an agent's question, also after a restart | T32 T33 | PAR-2 THR-1 | RunQuestions |  |  | AnswersItsBot AnswersItsBotAfterARestart |
| bot-approve | Say yes or no to what an agent wants to do outside | T1 T5 T21 | REC-2 SAFE-1 | AgentApprovals RunRequests Approvals | 33 | pending_approvals | AnAgentAsksForARepository AnAgentChangesTheCalendar RaisesASpendingLimit |
| bot-rules-file | Say yes or no when an agent wants to change its own rules |  | REC-2 | Approvals | 10 11 |  | RefusesNewRules AllowsNewRules AnAgentCantAllowItself AnotherDeviceAnswersFirst AsksAgainForAChangedRequest ANewRuleWaitsThroughARestart |
| bot-crossing | Say yes or no when an agent that read outside text wants to send something on |  | SAFE-4 | Approvals | 24 |  | AnAgentTellsTheTeam AStoppedAgentsRequestIsOver |
| bot-long-text | Read a long talk back from its beginning | T9 | BOT-4 | SessionThread |  |  | ReadsBackALongTalk |
| bot-plan | See the plan, the deadline and the steps of a run | T25 T26 T27 T33 | PROG-3 DUE-1 | RunPlan ProgramPlan RunDeadline |  |  | FollowsThePlan OrdersThePlan |
| bot-agents | See all agents, open one, speak to one by its name | T5 T6 T8 D2 | BOT-3 BOT-2 | AgentsFeed Agent |  |  | SpeaksToAnAgentByItsName EndsAnAgent |
| harness-sessions | See each harness with its sessions and how many there are; helpers count with their session (decision 1525) | D2 T5 BR1 | BOT-2 BOT-3 | Harnesses AgentsFeed Bridge Sessions |  |  | CountsTheSessionsOfAHarness |
| bot-left-open | See what is left open; finish it, drop it, bring it back | T35 T36 T37 T85 | THR-9 THR-10 THR-12 | LeftOpen | 32 |  | FinishesWhatIsLeftOpen FinishesABranchThatWasLeft |
| bot-page | Let the bot read a page, and open an address of its own making with a yes | T12 | TOOL-2 | BotRun Approvals | 23 |  | ReadsAPageAndOpensAnAddress RefusesAnAddress ARefusedAddressStaysRefused |
| bot-search | Let the bot search the web | T12 | TOOL-1 | BotRun |  |  | SearchesTheWeb SearchesWhereBraveRefuses SearchesWhereBraveIsGone PaysNoStrangerForASearch SearchesWithBraveAloneWithNotPrivateOff |
| search-engine | Choose who searches the web, Brave or Parallel, once a person has read and taken its terms (decision 1498) | T49 T12 | TOOL-1 | ModelSettings Compute SidecarCompute |  | models | ChoosesASearchEngine TakesTheTermsOfASearch SearchesNothingWhereTheChosenCompanysTierIsOff |
| bot-secret | Give a value that no agent sees | T42 | HUMAN-1 | HumanInput SidecarHumanInput |  |  | GivesAValueNoAgentSees |
| bot-redact | Take a secret out of all history, or keep it as it is | T38 T39 T40 | SCRUB-3 SCRUB-4 | Privacy SidecarPrivacy |  | privacy | RedactsAToken KeepsAToken RedactsWords |
| record-erase | Erase a session from the record for good, after seeing what goes and what stays (decision 1614) | T9 T38 |  | RecordErase |  |  | ErasesASession |
| secret-saved | Keep a value saved by its name for one destination, and erase it | T41 |  | Privacy SidecarPrivacy SecretSave SecretSaveSheet |  | privacy | SavesAValueByNameAndErasesIt |
| bot-review | See a result checked, and a review that didn't pass | T29 T69 T70 T71 | BOT-10 | Deliveries Reviewer AgentReviewer ProgramReviewer | 31 |  | HasADeliveryReviewed TriesAReviewedDeliveryAgain DecidesAHeldDelivery |
| bot-memory | See, erase and switch off what the bot remembers | T30 | BOT-12 | Memory |  | memory | KeepsMemoryOff |
| bot-attached | Run in a harness of one's own computer, answer what it asks (our code proved with a stand-in list; a released app offers it only after the live check) | T2 T19 T20 T21 T22 | BOT-5 BOT-6 | Harnesses AttachedRuns |  |  | AnswersItsOwnHarness SeesAnAgentOnAnotherComputer SendsATaskWithNoSessionOpen |
| assistants | Let an assistant outside URnetwork (Claude, ChatGPT) use the private tools through one's own computer or cloud computer; say no to one, remove one, turn it off (decisions 1596, 1597 and 1613) | T2 |  | Assistants | 1 35 | assistants | LetsAnAssistantIn TurnsAssistantsOff LetsAnAssistantInOnACloudComputer |
| bot-elsewhere | An agent in one's own harness starts work on another device of the person's, once they said yes in the app | T2 |  | Approvals |  |  | AnAgentStartsWorkOnAnotherDevice |

## Models, limits and pay

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| model-pick | Choose a model for a task | T4 T47 T48 T49 | PICK-1 PICK-7 | ModelPicker ModelSettings |  | models | TalksWithTheBot UsesAKeyOfItsOwn |
| model-local | Use a model on this device, for nothing | T4 T68 | MODEL-1 MODEL-2 | ModelPicker |  | models | UsesAModelOnThisDevice |
| model-none | Be told why, where the device runs no model of its own: for the bot and for a mail rule | T4 | MODEL-1 | ModelPicker MailRules |  |  | LooksForALocalModel ARuleWithNoModelLeavesNoList |
| model-private | Use a model that nobody else can read along with | T86 T62 T24 | MODEL-4 MODEL-9 | ModelTiers ModelSettings |  | models | ReadsWhoReadsAlong |
| model-where | Say where models may run | T49 T62 |  | ModelSettings |  | models | KeepsWhereModelsMayRun |
| model-key | Use a key of one's own at a provider | A7 A8 A9 | MODEL-3 | ProviderKeys ProviderKeySheet |  | plans | UsesAKeyOfItsOwn LimitsAKeyOfItsOwn |
| model-plan | Use one's own ChatGPT or Grok plan, on the device one signs in on | A6 T23 | MODEL-7 MODEL-8 | PersonalPlans |  | plans | UsesItsOwnPlan KeepsAPlanOnItsDevice SeesThatNoPlanConnects |
| model-providers | Keep or stop a provider that charged more than its budget | T60 | OVR-3 OVR-4 | ModelProviders |  | model_providers | DecidesOnAProviderThatChargedMore |
| weekly-digest | Turn on the weekly summary of open work, with its day and time | T72 | HSTR-6 | AgentSettings |  | agents | KeepsTheAgentsSettings |
| digest-notice | Get the notice of the week's open work, and put it away (proved beside the journeys) | T72 T35 |  | LeftOpen LeftOpenNotice |  | agents |  |
| agent-settings | How agents work: while busy, minutes, first pass | T72 | HSTR-6 | AgentSettings |  | agents | KeepsTheAgentsSettings |
| agent-instructions | One's own instructions for every run | T34 |  | AgentInstructions |  | agents | KeepsTheAgentsInstructions |
| agent-mentor | Pair a stronger model as mentor | T28 T31 | BOT-11 | Mentor AgentMentor |  | default_mentor | PairsAMentor |
| tune | Tune a model for one's own work |  | TMPL-15 | Tuning ModelTuning ModelTuningOn |  | models | TunesAModel |
| compute-balance | See the compute balance, under the data balance, and where the money went | T7 | PAY-1 | Compute SidecarCompute ComputeSpend ComputeBar SidecarComputeBar |  | compute_balance | SeesTheComputeBalance SeesTheBalance |
| compute-storage | Use the storage in one's plan before paying for more | T7 ST3 | PAY-6 | Compute Storage |  | storage | UsesItsPlansStorageFirst |
| compute-buy | Buy credits or a compute plan; ask the admin for it | T63 T64 T65 T66 T67 | PAY-1 PAY-6 | ComputePlans SidecarComputePlans |  | balance_codes | BuysAComputePlan BuysCredits APaymentArrivesLate RunsOutOfMoneyAndGoesOn GetsUnspentCreditsBack SeesThatNothingIsSold AStorePurchaseStaysItsNetworks FindsAPaymentAgain APaymentIsItsPersonsAlone |
| compute-change-plan | Have another compute plan from the next month on, see it wait, change it again, take it back; in the App Store's app through the person's Apple subscriptions | T7 T64 | PAY-1 PAY-6 | ComputePlans |  |  | ChangesThePlanFromTheNextMonth TakesThePlansChangeBack |
| paygo | Turn pay as you go on and off; the App Store's and Google Play's app can only turn it off, and leads nobody to a payment elsewhere (decision 1478) | T7 | PAY-1 | ComputePlans Compute |  | compute_balance | TurnsPayAsYouGoOnAndOff |
| pay-sign-in | Sign in to the account before a payment on a network that keeps its files itself, and be told why; without it nothing is bought | T7 T64 | PAY-1 PAY-6 | ComputePlans |  |  | SignsInToTheAccountBeforeAPayment |
| compute-limit | Set a spending limit, and say yes or no to more | T7 T3 | PAY-4 | Compute | 21 |  | RaisesASpendingLimit IsToldWhereItsBudgetIsSet |

## Work: files, Git, programs, computers

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| file-share | Share a file with one's agent, and see its change | T43 T46 | STORE-2 OPEN-2 | FileEditor |  |  | SharesAFileWithItsAgent |
| file-edit | Open and edit a file; choose where two edits meet | T44 T45 | OPEN-1 OPEN-7 | FileEditor |  |  | EditsWhileAnAgentWaits DecidesWhereTwoEditsMeet |
| file-documents | Write on a Markdown page, change a cell of a workbook, a word of a document and a field of a form; the agent changes the same files | T44 T45 | OPEN-1 | FileEditor |  |  | WritesOnAPage ChangesAWorkbook WritesInADocumentAndAForm |
| file-find | Find a file by its name or words | T46 | FILE-1 FIND-1 | FileEditor |  |  | FindsAFile |
| git-key | Make or bring an SSH key, and add it to a host | T78 T79 T80 T81 T82 | STORE-1 | Git GitKeySheet |  |  | PushesWithThePersonsKey |
| git-push | Clone, commit and push to an outside host with one's own key | T83 T84 | STORE-1 | Git | 33 34 |  | PushesWithThePersonsKey AnAgentAsksForARepository |
| git-unsaved | See work that isn't saved anywhere else, and save it | T85 | THR-4 | LeftOpen Kept UnsavedWork |  |  | SavesWorkThatWasLeft DeletesWorkThatWasLeft |
| git-terminal | Mount a folder on a computer that has only `ur`, and let any git there clone the repository and push to it; keep git's ports on that computer alone |  | STORE-1 | Storage |  |  | ServesARepositoryToAnyGit |
| program-make | Keep a run as a program, run it, see it run, stop it | T13 T14 D4 T15 T17 | PROG-3 | Programs Program ProgramNotices |  |  | SchedulesAProgram TakesOverAProgram ReadsWhyAProgramDoesNotStart |
| program-schedule | Run a program at its times | T18 | PROG-2 | ProgramSchedule StandingApprovals | 29 | lasting_approvals | SchedulesAProgram |
| program-share | Share or export a program; the person's own computer answers the link, a Mac alone too (1423) | T15 T16 | PROG-1 | ProgramShare ProgramExport | 28 |  | SharesAProgramOnOwnStorage SharesAProgramOnCompute |
| program-import | Take a program over from a file or link | T17 | PROG-1 | ProgramImport |  |  | TakesOverAProgram ReadsWhyAProgramDoesNotStart |
| template | Install a template, see its checks and its report, take an update | T50 T51 T52 T53 | TMPL-1 TMPL-2 | Templates TemplateChecks TemplateReport TemplateReviewer TemplateDrafts TemplateUpdate |  |  | InstallsATemplate UpdatesATemplate LetsAModelDraft |
| skill-open | Open and read the skills that come with the app | T54 T55 | IMP-1 | Skills SkillGet SkillFile |  |  | OpensASkill |
| skill-get | Get a skill from the list or a link, update and remove it | T56 T57 T58 T59 | IMP-1 IMP-12 | SkillGet SkillImport SkillCopy SkillLink |  |  | GetsASkill UpdatesAndRemovesASkill |
| goapp | Write, build and run a Go app; publish it; keep it running | T73 T74 T75 T76 T77 |  | GoApps GoApp GoAppLog GoCompiler | 1 |  | MakesAGoApp RunsAGoAppOnAnotherDevice |
| enclave | Start a computer in the cloud at a provider, use it, stop and delete it | T2 T3 T67 B11 | ENC-1 ENC-2 | Harnesses ComputePlans EnclaveLaunch | 19 20 22 |  | UsesAComputerInTheCloud RefusesAComputer ComputerDoesNotCome ComputerNeverStarts RemovesAComputer QuitsWhileAComputerStarts ComputerWithoutMoney CommunityIsRentedNoComputer |
| enclave-as-home | An agent on a computer in the cloud pushes to a git host by SSH, gives a port a public name, and uses the person's provider key once they let that computer | T78 T80 BR5 | ENC-1 | Bridge Git Approvals ProviderKeys | 34 |  | AnAgentInTheCloudWorksAsAtHome |
| cloud-own | Make a computer in one's own Google Cloud or AWS | CL1 CL2 CL3 CL4 CL5 CL6 CL7 CL8 CL9 CL10 | ENC-5 ENC-6 | CloudSetup CloudMachines CloudUnfinished CloudSignIn |  |  | OwnCloudAtGoogle OwnCloudAtAws OwnCloudSealedSearchAtAws |
| service | Connect an account once (Google and others), and let an agent use it (our code proved with a made-up service; a released app connects none until a signed policy names one) |  | TOOL-4 | Connections | 26 | connected_services | ConnectsAServiceOnce |
| service-asked | Read what an agent wants a service for, and connect it from there, or decline |  | TOOL-4 | RunRequests Connections | 26 |  | AnswersAnAgentWhoAsksForAService |
| auto-approve | Let the check approve the ordinary; get it, see what it decided and why, say that something should have been asked; see and take back what lasts |  | SAFE-1 SAFE-4 | AutoApprovals StandingApprovals AutoApprovalsSheet |  | automatic_approvals lasting_approvals | KeepsAutomaticApprovals LetsTheCheckApprove TakesBackALinkOnOwnStorage TakesBackALinkOnCompute |

## Network, Bridge and storage

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| network-name | Give the network another name |  |  | NetworkUser |  | profile | RenamesTheNetwork |
| name-claim | Claim the network name of one's X account, and answer somebody else's claim on one's own (DESIGN-NAMES.md, N1 to N6) |  |  | NetworkUser SidecarNamePage SidecarNameCase SidecarNameRights SidecarNameReport NameAddresses |  |  | ClaimsANameWithX AnswersAClaimOnItsName |
| bridge-see | See every device and what it offers | BR1 BR2 BR3 D3 | NET-1 NET-6 | Bridge |  | bridge | ShowsAPort |
| port-label | Label, hide and show a port of one's own device | BR2 | NET-6 | Bridge |  | bridge | ShowsAPort |
| reach-home | Use a server on a computer of one's own by the network's private name for it, with the VPN off: a calendar at home | BR1 B18 | NET-1 TOOL-3 | Bridge Calendars |  |  | LinksACalendarAtHome |
| direct-links | Keep one's devices from connecting directly, for all of them from any app, and let them again (owner decision 296) | BR1 |  | DirectLinks |  |  | TurnsDirectConnectionsOff |
| bridge-open | Open a colleague's port by one rule, and close it | BR4 | NET-6 | Bridge |  | bridge | OpensAPort |
| bridge-sign-in | Let people sign in to a published name | BR5 | WEB-1 WEB-2 | BridgeSignIn | 1 | bridge | SignsPeopleInToAName ChangesANamesRules |
| bridge-publish | Give a port of one's own computer a public name, from any app; stop it, give it again | BR2 BR3 BR6 |  | PublishName |  | bridge | GivesAPortAName GivesALinkToAName SignsPeopleInToAName |
| limit-address | Be told how many public addresses the plan has, where one more is refused, and add one after ending another | BR2 BR6 |  | PublishName | 1 | bridge | IsToldTheLimitOfPublicAddresses |
| share-outside | Share a device or service with another network, each side's storage at home or with us (decision 1593) |  | NET-4 | Bridge NetworkShares | 6 7 | bridge | GivesAShare TakesAShare WithdrawsAShare GivesAShareFromHome TakesAShareAtHome SharesFromHomeToHome EndsAShareWithTheStorageAway |
| share-repo | Share a repository in the Team, and keep one to oneself |  | TEAM-5 | TeamProjects |  |  | SharesARepository KeepsARepositoryInATeam |
| repo-for-team | Show a repository of one's own to the Team, and keep one "not for the team" (decisions 1487 and 1535) |  | TEAM-5 | TeamProjects Git Storage |  | team | ShowsARepositoryToTheTeam KeepsARepositoryNotForTheTeam |
| repo-folders | Say who may change files in which folders of a repository, see it for a person, be refused outside them, and take the rule away; the page says that whoever has access reads all of it (decisions 1593 and 1595) |  |  | RepositoryFolders |  | team | HoldsAColleagueToAFolder IsHeldToAFolder |
| share-link | Share a file by a link in one's own network, open one, end it (decision 1433) | BR1 |  | FileLinks |  |  | SharesAFileByLink |
| storage-see | See what is stored and where; delete some of it | ST3 ST1 ST2 ST17 ST14 ST19 | STORE-4 HOME-8 | Storage OldVersions StorageEnclave |  | storage | SeesWhatIsStored DeletesOldVersions StopsADeletionFromAnotherDevice |
| storage-unsent | Decide about a change that never got into the storage, of a file, a message or what was left for somebody else: it changed on another device too, or the storage refused it. Send it again, save it, delete it (decisions 1466 and 1480) | T45 ST20 |  | StorageConflicts |  | storage | DecidesWhereTwoDevicesChangedAFile SendsARefusedChangeAgain KeepsAMessageThatWasRefused |
| storage-offline | Keep a repository offline on a device that reads from another | ST3 |  | Storage |  | storage | KeepsARepositoryOffline |
| storage-cap | Set how much this device keeps | ST4 | HOME-5 | Storage |  | storage | CapsItsStorage |
| storage-backup | Not in this release (decisions 1122 and 1451): no app offers a phone's backup of its data or says that there is one |  | HOME-11 | Storage |  | storage | OffersNoBackupOfADevice |
| storage-move | Move the network's storage, also after buying a plan | ST7 ST8 ST9 ST10 ST11 ST12 ST13 ST6 ST15 | HOME-4 HOME-7 | StorageMove SidecarStorageMove |  | storage | MovesItsStorage |
| storage-home | Bring the network's storage back from our servers to one's own device, up again after paying, or to another of one's own devices (decision 1593) | ST7 ST8 | HOME-4 HOME-7 | StorageMove SidecarStorageMove |  | storage | BringsItsStorageHomeAndUpAgain FollowsItsStorageHome MovesItsStorageToAnotherDevice LeavesEachColleagueTheirOwnToMove |
| storage-pair | Pair two devices that hold their own data | ST18 | HOME-2 | StoragePairing |  | storage | PairsTwoDevices |
| storage-join | Bring a device that already has files into the network's storage, wherever that is: everything comes along, and of two things with one name both stay (decision 1593) | ST18 ST7 ST8 ST9 | HOME-2 HOME-7 | StorageJoin |  | storage | BringsItsFilesIntoTheNetworksStorage |
| storage-bring-back | Bring an export or a takeout back into the storage in use, all of it or chosen parts (decision 1593) | ST5 ST16 ST21 | HOME-6 | StorageBringBack |  | storage | BringsAnExportBackIntoTheStorageInUse |
| storage-copies | Keep a full copy of the network's storage on another computer, and have it take the lost device's place (decision 1593) | ST18 ST6 | HOME-5 HOME-7 | StorageCopies |  | storage | GoesOnWithAFullCopyOfTheStorage |

## Team

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| team-make | Make a Team and pay for it | A4 A3 | TEAM-1 | SidecarTeamPlan TeamBilling SidecarTeamBilling |  | team | MakesATeam FindsATeamsPaymentAgain |
| team-invite | Invite people, and join by an invite | TM1 TM2 | TEAM-1 | Team SidecarTeam TeamAdd SidecarTeamAdd SidecarTeamJoin TeamPeople SidecarTeamPeople TeamGroup TeamMembership TeamSheet TeamAsk TeamInvites SidecarTeamInvites TeamJoin | 6 | team | JoinsATeam InvitesAndRemovesAPerson TakesAnInvitationBack |
| team-role | Give a person another role | TM5 TM6 | TEAM-1 | TeamPeople |  | team | ChangesARole |
| team-own-role | Make a role of the Team's own, and hold one | TM5 TM6 | TEAM-4 | TeamRoles TeamRoleEdit |  | team | MakesAnOwnRole HoldsAnOwnRole |
| team-rules | Change who reaches what | TM7 | TEAM-4 | TeamRules |  | team | ChangesTheRules |
| team-ask | Ask for access to a teammate's repository, answer, and end it |  | TEAM-6 | TeamProjects Approvals | 15 | team | AsksForARepository SharesARepository |
| team-ask-agent | Ask to use a teammate's session, answer with a spending limit and an end, give it a task, read the answer once they sent it, and end it; or be told no (decision 1490) |  |  | TeamAgents Approvals | 15 | team | AsksATeammatesSession GivesATeammateASession IsRefusedATeammatesSession EndsTheUseOfASession |
| team-ask-harness | Let a teammate use a session that is open in a harness of one's own (Claude Code, Codex and others): what they ask for is worked on in a copy, with a spending limit and an end, and the harness hears nothing of it |  |  | TeamAgents Approvals | 15 | team | AsksForATeammatesClaudeCode GivesATeammateTheirClaudeCode |
| team-remove | Remove a person | TM1 | TEAM-5 | TeamPeople TeamMembership TeamSheet |  | team | RemovesAPerson InvitesAndRemovesAPerson |
| team-leave | Leave a Team oneself (decision 1431) | A3 | TEAM-9 | Team SidecarTeamLeave TeamLeave |  | team | LeavesATeam CantLeaveAsTheLastOwner |
| team-code | Recovery codes in a Team, by role |  |  | SetUp |  | recovery_code | MakesCodesInATeam |
| team-sign-in | Sign in through the company's provider, take it alone, and repair it | TM8 | TEAM-2 | TeamLogin TeamRepair TeamSignIn SidecarTeamSignIn |  | team | SignsInThroughTheCompany SignsInWithTheTeamsKey RequiresTheCompany RepairsTheCompanysSignIn GivesTheCompanysNewSecret RemovesTheCompany LetsSomebodyBackIn EndsAccessByTheDirectory |
| team-group-roles | Let a role follow a group at the company's provider: give it by name, and whoever leaves the group loses it with nobody asked | TM8 TM6 TM5 | TEAM-2 | TeamGroupRoles |  | team | LetsARoleFollowAGroup |
| team-domain | The Team's own domain | TM9 | TEAM-7 | TeamDomains SidecarTeamDomains |  | team | AddsTheTeamsDomain |
| team-own-keys | Allow or forbid the members' own provider keys, by the Team's switch, from every app and ur.io (decisions 1136 and 1554) | TM1 A7 | TEAM-1 MODEL-3 | Team TeamOwnKeys |  | team | SwitchesTheMembersOwnKeys |
| team-key | Bring devices in by a key | TM4 | TEAM-3 START-3 | TeamAdd |  | team | BringsADeviceInByAKey |
| team-key-lets-in | Let servers in by a key without a question, with a role and a name; see which key let each one in, and end it | TM3 TM4 TM6 | TEAM-3 START-3 | TeamAdd TeamRoles TeamKeys TeamKeySheet |  | team | LetsServersInWithoutAQuestion |
| team-audit | See what happened | TM1 | TEAM-8 | TeamAudit SidecarTeamAudit |  | team | SeesWhatHappened |
| team-delete | Close a Team |  | TEAM-9 | TeamDeletion |  | team | ClosesATeam |

## Support, settings and the account

| Row | What | Design | Cases | Pages | Kinds | Settings | Journeys |
|---|---|---|---|---|---|---|---|
| support-write | Write to support, get an answer | S1 S3 | HELP-1 | Support SupportAutomatic | 27 |  | WritesToSupport |
| support-attach | Send support a file, or the log | S2 | HELP-1 | Support | 27 |  | SendsSupportAFile SendsSupportTheLog SendsSupportThisDevicesLogs |
| support-delete | Delete a message to support, and the own record of it | S1 | HELP-1 | Support |  |  | DeletesAMessageToSupport |
| feedback | Send feedback, with logs if wanted; the support form |  | HELP-1 | Feedback SidecarSupportForm |  |  | SendsFeedback SendsFeedbackWithLogs WritesWithTheSupportForm |
| settings-open | Open every setting, and every row of the account | A1 |  | SidecarShell SidecarAccountRows |  | privacy disclosures models memory agents account profile settings network sessions plans | OpensEverySetting OpensEveryAccountRow |
| sessions | See where one is signed in, and end a session | A1 | START-4 | AccountPreferences |  | sessions | EndsASignIn |
| api-keys | Make and end an API key | A1 |  |  |  | api_keys | MakesAnApiKey |
| connected-apps | See the sites signed in to with URnetwork; stop one, take a charge back | A5 | WEB-2 | ConnectedApps SidecarConnectedApps SidecarApplications |  | connected_apps | LeavesASite |
| shell | Have Burner and Bot from the first sign-in on, with nobody asked and nothing to wait for |  |  | SidecarShell |  |  | HasBurnerAndBotAtOnce HasBurnerAndBotAfterALostAnswer |
| notices | Hear about what matters while the app is closed |  | LIFE-7 | NoticeSettings |  | notices | HearsOfWhatCameWhileItWasClosed HearsOfWhatEndedWhileItWasClosed |
| program-told | Be told once when a program ends, if one asked for it | T14 |  | ProgramNotices |  |  | IsToldWhenAProgramEnds |
| menu | The desktop menu, and keeping the app running | D1 D2 D3 D4 |  | NetworkMenu |  | keep_running | SeesTheNetworkInTheMenu RunsOnWithItsWindowClosed |
| account-terminal | Sign in to one command of `ur` on ur.io, as who has no password does, and find no sign-in left afterwards |  |  |  |  | sessions | SignsInToATerminalOnOurSite |
| account-delete | See what a deletion loses, then delete the account | A1 | LIFE-4 | AccountDeletion DeletedNetwork AccountSignIns |  | account | ReadsWhatADeletionLosesOnCommunity ReadsWhatADeletionLosesOnPro ReadsWhatADeletionLosesInATeam DeletesTheAccount DeletesTheirAccountFromATeam |

## No row of a person's

Named here so that the check finds nothing unnamed.

| What | Why |
|---|---|
| journeys SeesThatNoPlanConnects | what an app says of a plan that the signed list doesn't offer: Grok, until xAI gives URnetwork a way to sign a person in under its own name |
| journeys CommunityIsRentedNoComputer ComputerWithoutMoney RefusesAComputer ComputerDoesNotCome ComputerNeverStarts QuitsWhileAComputerStarts RemovesAComputer | the noes to a cloud computer of ours, on Community, without money, after the person's no, and where the seller gives none that runs. No computer runs in the journeys, so none is used, stopped or deleted at work: the row enclave stays unproven |
| journeys StartsAnEnclaveForTheNetworksMail OtherComputerTakesTheMailWhileTheAppIsClosed | the first gets as far as the seller, since no app program there has a tunnel. The second shows mail taken by the person's other computer, which stays awake, and not by an indexer: the row mail-indexer stays unproven. In the row mail-indexer-notice, HearsOfTheMailIndexer is told of a colleague's computer, which the journeys' server runs with no seller and no mail receiver behind it, and LetsTheMailIndexerIn ends at the seller: that the app's own is let in after the yes isn't shown |
| journeys SeesAnAgentOnAnotherComputer SendsATaskWithNoSessionOpen | an agent that is seen and a task that finds no session. No session of the person's own harness is open in the journeys, so nothing it asks is answered: the row bot-attached stays unproven |
| journeys OwnCloudAtGoogle OwnCloudAtAws OwnCloudSealedSearchAtAws | the page up to Google's sign-in, and to the place at AWS; a sealed search machine at AWS up to AWS's own page, with our server's one-time key for it (decision 1628). No machine runs in the journeys, and the release names no client, image or template yet: the row cloud-own stays unproven |
| C1 | the VPN's own page |
| C2 | the VPN's own service |
| A2 | the leaderboard of the VPN's providers |
| L1 | a picture on ur.io |
| L2 | a picture on ur.io |
| L3 | a picture on ur.io |
| L4 | a picture on ur.io |
| L5 | a picture on ur.io |
| L6 | a picture on ur.io |
| CN1 | the console's form of another row |
| CN2 | the console's form of another row |
| CN3 | the console's form of another row |
| CN4 | the console's form of another row |
| CN5 | the console's form of another row |
| CN6 | the console's form of another row |
| CN7 | the console's form of another row |
| CN8 | the console's form of another row |
| CN9 | the console's form of another row |
| CN10 | the console's form of another row |
| CN11 | the console's form of another row |
| CN12 | the console's form of another row |
| CN13 | the console's form of another row |
| CN14 | the console's form of another row |
| CN15 | the console's form of another row |
| CN16 | the console's form of another row |
| CN17 | the console's form of another row |
| CN18 | the console's form of another row |
| CN19 | the console's form of another row |
| CN20 | the console's form of another row |
| CN21 | the console's form of another row |
| kind 4 | a bridge runs in ur's daemon |
| kind 5 | a bridge runs in ur's daemon |
| kind 12 | no app changes DNS by itself |
| kind 13 | no app changes DNS by itself |
| kind 16 | no call files it |
| kind 17 | only an agent's tool files it, and no app has that tool |
| pages AccountPoints Account AdvancedSettings AppSplit BlockAction BlockedLocations ClientContractDetails ClientSession ConnectPillStack Connect ContractDetails Contract CrashReport DataLeaderboard Devices DnsLookup Extender Locations NetworkMenuWithDaemon NetworkMenuWithDaemonSettings NetworkMenuWithSidecar Optimize Peer PointsLeaderboard PostQuantumIdentity ProviderContractDetails ProviderLocations ProviderSpeedCheck ProviderStatus Provide Proxy ReferralCode SnTopStanding SplitRules SubscriptionBalance Wallet Update | the VPN's own, older than Sidecar |
| settings provider blocked_locations embed widgets extenders check_ip review survey leaderboard referrals earnings developer | the VPN's own, older than Sidecar |

## Proved beside the journeys

A row stands here only where no journey can walk it, by the word of who leads the release, and list_test.go names it too. Its proof is the tests named here and each app's own test of it, under "The apps' own tests". It stays red until all of them have passed in one trial, and it is red again as soon as one of them is gone, fails or is skipped.

- digest-notice: proved beside the journeys, because work counts only after 24 hours. Tests: sidecar/thread_opening_test.go: TestThreadDigestAfterWeeksClosed, sidecar/cli/cmd_threads_test.go: TestUrThreadsSaysTheWeeklySummaryOnce, windows/tests/sidecar_programs_test.go: TestSidecarPrograms
- mail-deletions: proved beside the journeys, because the row appears only after a removed device ran altered software, and every device of a journey is an honest one. Tests: sidecar/mail_unchecked_test.go: TestMailUncheckedDeletionsWaitForThePerson, sidecar/mail_unchecked_test.go: TestMailUncheckedDeletionsLeaveWhatChangedSince, sidecar/mail_unchecked_test.go: TestMailUncheckedDeletionsFromAPairedDevice, sidecar/mail_unchecked_daemon_test.go: TestMailUncheckedDaemonDeletesAfterAnUnlock, sidecar/mail_erase_unchecked_test.go: TestMailUncheckedEraseLeavesTheMail, sidecar/cli/cmd_mail_deletions_test.go: TestUrMailDeletionsLists, sidecar/cli/cmd_mail_deletions_test.go: TestUrMailDeletionsAnswerWhatWasShown, sidecar/cli/cmd_mail_deletions_test.go: TestUrMailDeletionsSaysWhatWasNotDone

## Why an app can't

| Row | App | Sentence | Where |
|---|---|---|---|
| unlock | browser | An open page keeps its keys, so mail goes on arriving when nobody uses the page for a while (§5.9). | DESIGN.md |
| mail-fill | browser | ur.io has B8a alone and says so in one line, and there a login's password or code is copied from B6 after the unlock (Q-UI-10). | DESIGN-UI.md |
| browser-fill | ios | Only a computer's app has this page: a phone fills through its system, and ur.io's page can't start a program. | DESIGN-UI.md |
| browser-fill | android | Only a computer's app has this page: a phone fills through its system, and ur.io's page can't start a program. | DESIGN-UI.md |
| browser-fill | browser | Only a computer's app has this page: a phone fills through its system, and ur.io's page can't start a program. | DESIGN-UI.md |
| find-login | ios | Only a computer's app has this window: on a phone the system's own sheet fills in every app, and in `ur` a login's password is one command. | DESIGN-UI.md |
| find-login | android | Only a computer's app has this window: on a phone the system's own sheet fills in every app, and in `ur` a login's password is one command. | DESIGN-UI.md |
| find-login | browser | Only a computer's app has this window: on a phone the system's own sheet fills in every app, and in `ur` a login's password is one command. | DESIGN-UI.md |
| menu | ios | The menu on macOS's menu bar, Windows' notification-area icon and Linux's tray icon shows the network at a glance, as Tailscale's menu does | DESIGN-UI.md |
| menu | android | The menu on macOS's menu bar, Windows' notification-area icon and Linux's tray icon shows the network at a glance, as Tailscale's menu does | DESIGN-UI.md |
| menu | browser | The menu on macOS's menu bar, Windows' notification-area icon and Linux's tray icon shows the network at a glance, as Tailscale's menu does | DESIGN-UI.md |
| port-label | browser | A port's label, whether it is hidden, and the yes to the text that comes before both are set in an app on the device that has the port. A browser has none to announce: ur.io shows the ports of the person's computers and has no control for these. | DESIGN-UI.md |
| model-local | browser | A browser runs no local model, so ur.io offers none to choose. | DESIGN-UI.md |
| team-ask-agent | browser | A browser shares no session of its own, since its page would have to stay open | DESIGN-UI.md |
| given-folders | mac | Only a phone's app has this page: on a computer an agent works in the folders of its session, and a browser has no folder to give. | DESIGN-UI.md |
| given-folders | windows | Only a phone's app has this page: on a computer an agent works in the folders of its session, and a browser has no folder to give. | DESIGN-UI.md |
| given-folders | linux | Only a phone's app has this page: on a computer an agent works in the folders of its session, and a browser has no folder to give. | DESIGN-UI.md |
| given-folders | browser | Only a phone's app has this page: on a computer an agent works in the folders of its session, and a browser has no folder to give. | DESIGN-UI.md |
| model-plan | browser | OpenAI returns a ChatGPT sign-in only to an app on the person's own device, so ur.io connects no ChatGPT plan and says to do it in an app. | DESIGN-UI.md |

## Calls that apps make outside of a page

The sdk's Sidecar calls that no page makes for the app, each at the row that needs it.

| Row | Calls |
|---|---|
| who-reads | AckDisclosureShown |
| mail-fill | CreateCategory CreatePasskey DeleteEntry FillCategories FillChanged FillCredential FillLogins GeneratePassword NobodySignedIn PutEntry SetInboxSettings SetEntry AddAlgorithm AddCredential AuthenticatorData CredentialId ErrorId SetUser SetWithoutPerson UserHandle |
| browser-fill | ServeBrowsers |
| approval-key | RegisterPresenceKey RegisteredPresenceKeyIds SetPersonUnlock NotSigned NotUnlocked |
| sign-out | LeftStorage LostNetwork BeginSignOut SignedOut NoticeSeen DismissAccountNotice |
| mail-read | RunWindow RunBackgroundSync SetConditions QuitStopsMail SetMailStoreReceiver CanSetUpMailStore |
| mail-send | LeaveForeground |
| mail-wizard | SetContactAddresses |
| notices | SetPushToken AddNotificationListener SetNotificationsAllowed MayShowNotice NoticeShown |
| bot-run | SetPower BeginWork EndWork |
| bot-approve | SayFileShown |
| program-told |  |
| storage-backup | SetBackup |
| file-share | SetStorageFolders SetFolders SetFileHost AttachEditorWithHost FileCard |
| compute-change-plan | ChangePlan |
| enclave | QuitLosesEnclave |
| port-label | HideDevice |
| bridge-sign-in | SetSignIn |
| device-in | SetForwardingDevice DeviceClock |
| template | TemplateChecks TemplateReport |
| bot-plan | EarlierGoals |
| connected-apps | ConnectedApps |
| cloud-own | CloudSetup CloudConsoleLink |
| goapp | SetGoAppsHidden |
| shell | SetShell |
| unlock | SetUserUnlocked |
| bridge-open | SetRuns |
| restart | SignInChanged AddEventListener AddComponentsListener LowMemory SetMetered SetNetworkSpace |

## The apps' own tests

A journey proves that the call does it. That the app's own screen makes this call and shows its answer is proven by the app's own test: file and test. A name with "?" before it was found by the page's name and read by nobody: the cell counts as empty until somebody has read the test, seen that it is this call, and taken the "?" away. The main things need such a test in every app that can do them: start-community, start-pro, buy-pro, words, restart, unlock, who-reads, device-in, device-remove, words-back, keys-lost, sign-out, export, restore, mail-on, mail-address, mail-read, mail-search, mail-send, mail-block, bot-run, bot-question, bot-approve, bot-search, bot-attached, bot-left-open, compute-balance, compute-buy, compute-change-plan, paygo, compute-limit, storage-see, storage-cap, storage-move, storage-home, storage-bring-back, storage-copies. For any other row an empty cell is listed and fails nothing (owner decision 1724). `ur` has no column: its journeys type at the real program's terminal and read what it prints.

| Row | iPhone, iPad and Mac | Android | Browser | Windows | Linux |
|---|---|---|---|---|---|
| start-community | ScreenPressTests.swift: theSetUpPressBeginsAndARefusalIsSaid | ScreenPressSetUpTest.kt: theSetUpPressBeginsAndARefusalIsSaid | app-setup.test.mjs: on the free plan the start has no words, and a code is offered after it with what it is good for | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: ADeviceIsSetUpAndShowsItsWords |
| start-pro | ScreenPressTests.swift: theSetUpPressBeginsAndARefusalIsSaid | ScreenPressSetUpTest.kt: theSetUpPressBeginsAndARefusalIsSaid | app-setup.test.mjs: the start is the key origin's sheet, in the page's language and theme, and its words open again on a press | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: ADeviceIsSetUpAndShowsItsWords |
| buy-pro | CryptoInvoiceStoreTests.swift: aCoinStartsAnInvoiceAndShowsIt | ScreenPressComputeTest.kt: proIsChosenAndBoughtAndAFailedPurchaseIsSaid | checkout-refusal.test.mjs: a refused trial says why in the reader's words, stops reporting, and tries again with a new checkout for the same plan | sidecar_screen_rows_test.go: TestScreenOfComputeAndPlans | SidecarPressTest.cpp: ProIsBoughtFromItsSheetAndARefusalIsSaid |
| words | ScreenPressTests.swift: theWordsAreShownAndWroteThemDownTellsTheSdk | SetUpTest.kt: theWordsStandInTheirOrderAndNothingActsOffline | app-setup.test.mjs: the start is the key origin's sheet, in the page's language and theme, and its words open again on a press | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: ADeviceIsSetUpAndShowsItsWords |
| restart | ScreenPressTests.swift: theAppOpenedAgainShowsTheSetUpWhereItStood | ScreenPressSetUpTest.kt: aPageOpenedAgainShowsTheSetUpWhereItStood | app-setup.test.mjs: a page that is opened again in the middle of the set-up goes on where it stood, and after it nothing is asked again | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: TheSetUpOpenedAgainShowsWhereItStood |
| unlock | ScreenPressTests.swift: retrySaysThatTheDeviceIsUnlockedAndAsksAgain | ScreenPressSetUpTest.kt: aDeviceThatWasNotUnlockedSaysSoAndRetryAsksAgain |  | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: LockedKeysOpenWithThisComputersUnlock |
| who-reads | ScreenPressTests.swift: theYesToTheDisclosureIsOfTheWordsThatWereRead | ScreenPressSetUpTest.kt: aDisclosureIsReadWholeAndAgreedToOrLeft | app-tiers.browser.test.mjs: over an act the page is read to its end, names the text that was shown, and is gone once it was accepted | sidecar_screen_rows_test.go: TestScreenOfOnesDevices | SidecarPressTest.cpp: WhoCanReadIsReadAndAgreedToOrNot |
| device-in | ScreenPressTests.swift: aDeviceIsLetInByTheYesToItsRequest | ScreenPressDeviceTest.kt: aWaitingDeviceIsLetInByTheNumberThatBothShow | app-settings.browser.test.mjs: an approval names the number that was compared, and only once it was | sidecar_screen_rows_test.go: TestScreenOfOnesDevices | SidecarPressTest.cpp: ASecondDeviceIsLetInByTheNumberBothShow |
| device-refuse |  |  |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| limit-devices |  |  |  |  |  |
| device-remove | ScreenPressTests.swift: removingADeviceTellsTheSdkWhichAndSaysWhyNot | ScreenPressDeviceTest.kt: aLostDeviceIsRemovedAfterAYesAndARefusalIsSaid | app-settings.browser.test.mjs: a device is taken away only after the person said whether they still have it | sidecar_screen_rows_test.go: TestScreenOfOnesDevices | SidecarPressTest.cpp: ALostDeviceIsRemoved |
| device-settings |  |  |  |  |  |
| words-back | ScreenPressTests.swift: theRecoveryCodeLetsThisDeviceBackIn | WaitingTest.kt: theCodeSaysWhatItDoesAndThenAsks | app-setup.test.mjs: the recovery code is typed into the key origin's sheet, and the page says where it stands | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: TheWordsAloneAreEnteredAndAWrongOneIsSaid |
| words-new | ? SetUpTests.swift: aPressThatChangedNothingSaysWhy | ? ShellWiringTest.kt: theFirstSetUpOpensInTheShellAndStaysOpenOverItsNewEnrollments |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd | ? SidecarRestoreTest.cpp: SidecarRestoreTest |
| keys-lost | ScreenPressTests.swift: lostKeysOpenByTheCodeOrStartAnewAndSayWhyNot | ScreenPressSetUpTest.kt: theRecoveryCodeOpensALostDeviceOrItStartsNewAndARefusalIsSaid | app-setup.test.mjs: the recovery code is typed into the key origin's sheet, and the page says where it stands | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: ADeviceWithLostKeysOpensWithItsCodeOrStartsNew |
| export | ScreenPressTests.swift: aChosenFolderStartsTheExportAndARefusalIsSaid | ScreenPressStorageTest.kt: aCopyOfEverythingIsBegunAndARefusalIsSaid | app-main-things.test.mjs: export: the press starts the sdk's export into the folder the person chose, and that it is done, or why it stopped, is said | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: TheStorageIsExportedToAFolder |
| takeout |  |  |  |  |  |
| restore | ScreenPressTests.swift: theWordsOfAnExportRestoreItAndARefusalIsSaid | RestoreTest.kt: whatTheExportHoldsIsSaidFirst | app-storage-restore.test.mjs: the export's date, its devices and what the restore costs come before the words, which need the person's own yes | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: AnExportIsBroughtBack |
| sign-out | SidecarSignOutTests.swift: theAppSignsOutOnceTheDeviceIsOutOfItsNetwork | SignOutTest.kt: aPhoneThatCantLeaveSaysWhy | app-sign-out.browser.test.mjs: a browser that could not be taken out says so, and its person may try again or leave it | sidecar_screen_rows_test.go: TestScreenOfSettingUp | SidecarPressTest.cpp: SigningOutAsksSignsOutAndSaysWhyNot |
| left-behind |  |  |  |  |  |
| approval-key | ? test-main-actor-keychain_test.go: TestTheApprovalKeysAreTheSdksToCall |  |  |  |  |
| mail-on | ScreenPressTests.swift: turningMailOnAndTheFirstAddressAreAskedAndRefusalsSaid | ScreenPressMailTest.kt: mailIsTurnedOnAndARefusalIsSaid | app-main-things.test.mjs: mail-on: Turn on mail goes to the sdk after a question, the first address is the person's, and a refusal of either is said | sidecar_screen_rows_test.go: TestScreenOfMail | SidecarPressTest.cpp: TheFirstAddressIsChosenAndMade |
| mail-off |  |  |  |  |  |
| mail-address | ScreenPressTests.swift: anAddressIsMadeChangedAndRemoved | ScreenPressMailTest.kt: anAddressIsMadeAndARefusalIsSaid | app-main-things.test.mjs: mail-address: an inbox is made, renamed and deleted by the sdk, each refusal is said, and one that is gone closes | sidecar_screen_rows_test.go: TestScreenOfMail | SidecarPressTest.cpp: AnInboxIsChangedAndRemoved |
| mail-category |  | ? BurnerWiringTest.kt: aCodeAPasswordAndARecordAreCopiedMarkedSensitive | ? app-burner-rules.browser.test.mjs: a login comes back from Trash, and one whose address is burned says so | ? sidecar_shell_test.go: TestSidecarSecretWiring |  |
| mail-group |  |  | ? view-controllers.test.mjs: a view request names a controller, an action and exactly its arguments, on the member origin |  |  |
| mail-read | ScreenPressTests.swift: aPressOnAMailRowOpensThatMail | ScreenPressMailTest.kt: aPressOnAMailRowOpensThatMailWhichIsRead | app-burner.browser.test.mjs: a list is asked for in the reader's time zone, and a message opens beside it | sidecar_screen_rows_test.go: TestScreenOfMail | SidecarPressTest.cpp: MailThatCameIsListedAndReadOnItsPage |
| mail-search | ScreenPressTests.swift: whatIsTypedIsSearched | ScreenPressMailTest.kt: whatIsTypedIsSearchedAndAFindOpens | app-main-things.test.mjs: mail-search: what is typed is searched, a found message opens, and what the search waits for or couldn't do is said | sidecar_screen_rows_test.go: TestScreenOfMail | SidecarPressTest.cpp: WhatIsTypedIsSearchedAndTheMatchIsShown |
| mail-send | ScreenPressTests.swift: sendSendsWithAndWithoutSendWhenApproved | ScreenPressMailTest.kt: aMessageIsSentAtOnceOrAsItIsApprovedAndARefusalIsSaid | app-main-things.test.mjs: mail-send: a message and an answer are sent by the press, with and without Send when approved, and what became of it is said | sidecar_screen_rows_test.go: TestScreenOfMail | SidecarPressTest.cpp: AMessageIsSentAndARefusalIsSaid |
| mail-allowed |  |  |  |  |  |
| mail-login |  |  | app-burner-rules.browser.test.mjs: a login is shown, changed, added and ended in the key origin's sheet, which the page only names |  |  |
| mail-deletions |  |  |  |  |  |
| mail-fill | ? SidecarFillHostTests.swift: theRowSaysWhetherBurnerFillsAndWhyNot | ? AutofillWiringTest.kt: aRequestIsCheckedBeforeAnythingIsOfferedAndAgainInTheActivity |  |  |  |
| browser-fill | ? MacBrowsersTests.swift: onlyABrowserStartsTheHost |  |  | ? sidecar_browser_ask_test.go: TestABrowserIsLetInByAPressAlone | ? SidecarBrowsersTest.cpp: SidecarBrowsersTest |
| find-login | ? MacBrowsersTests.swift: theKeysAreControlOptionLUntilThePersonChooses |  |  | ? sidecar_quick_login_test.go: TestSidecarQuickLoginRules | ? SidecarQuickLoginTest.cpp: SidecarQuickLoginTest |
| mail-rotate |  |  | ? app-burner-rules.browser.test.mjs: a login comes back from Trash, and one whose address is burned says so |  |  |
| mail-forwarding | ? MailForwardingTests.swift: itsRowSaysHowItStands | ? ForwardingFixtureTest.kt: theCodeIsTypedHereAndItsErrorStandsOverTheButton |  | ? sidecar_forwarding_test.go: TestSidecarForwardingAsksFirst | ? SidecarMailForwardingTest.cpp: SidecarMailForwardingTest |
| mail-send-on | ? MailFilesTests.swift: aFileIsCopiedWhole | ? MailFilesTest.kt: aPickedFileIsCopiedWholeUnderAnotherName |  | ? sidecar_forwarding_test.go: TestSidecarFilesGoWithEveryMessage | ? SidecarMailForwardingTest.cpp: SidecarMailForwardingTest |
| agent-address | ? BotAgentAddressTests.swift: theActThatRunsIsTheOneAsked | ? BotAgentAddressTest.kt: itIsMadeAfterTheQuestion |  | ? sidecar_forwarding_test.go: TestSidecarAgentAddressAsksFirst | ? SidecarMailForwardingTest.cpp: SidecarMailForwardingTest |
| mail-leave |  | ? BurnerRoutesTest.kt: aSearchIsOfEverythingAndAMessageFromNoAddressUnlessTheyNameAnInbox |  |  |  |
| mail-block | ScreenPressTests.swift: aSenderIsBlockedAndUnblocked | ScreenPressMailTest.kt: aSenderIsBlockedAndUnblockedAndARefusalIsSaid | app-main-things.test.mjs: mail-block: a sender is blocked from their message and unblocked from the list, and a refusal of either is said | sidecar_screen_rows_test.go: TestScreenOfMail | SidecarPressTest.cpp: AListIsUnblockedFromItsRow |
| mail-wizard |  |  |  |  |  |
| mail-spam |  |  | ? app-burner.browser.test.mjs: a list is asked for in the reader |  |  |
| mail-rules |  | ? BurnerScreenshotTest.kt: mailRulesAskAdmin | ? app-burner-rules.browser.test.mjs: a rule is turned off here and never on, and the page says where it runs |  |  |
| mail-spam-model | ? MailSpamTests.swift: whoeverElseGetsTheMailIsAskedAboutFirst | ? SpamFixtureTest.kt: onlyAModelElsewhereIsAskedAbout | ? app-burner-rules.browser.test.mjs: spam reports are agreed to under the whole of what they send, and need a switch of their own |  | ? SidecarMailSpamTest.cpp: SidecarMailSpamTest |
| mail-records |  |  | app-burner.browser.test.mjs: a custom domain |  | ? SidecarSheetTest.cpp: SidecarSheetTest |
| mail-domain |  | ? BurnerScreenshotTest.kt: mailRulesAskAdmin | app-burner.browser.test.mjs: a custom domain |  | ? SidecarSheetTest.cpp: SidecarSheetTest |
| own-domain |  |  |  |  |  |
| page-own-domain |  |  |  |  |  |
| mail-indexer |  |  | ? view-controllers.test.mjs: a view request names a controller, an action and exactly its arguments, on the member origin |  |  |
| mail-indexer-notice |  |  |  |  |  |
| calendar |  | ? BurnerRoutesTest.kt: aSearchIsOfEverythingAndAMessageFromNoAddressUnlessTheyNameAnInbox |  |  |  |
| calendar-agent |  |  |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| calendar-proposed | ? CalendarOfferTests.swift: theSheetHasAllOfTheEventButThePeople | ? CalendarOfferTest.kt: anEventIsShownWholeWithAddAndNo | ? app-bot-thread.browser.test.mjs: an event that an agent proposed goes into the person's calendar only by their own press, as a file |  | ? SidecarCalendarOffersTest.cpp: SidecarCalendarOffersTest |
| bot-run | ScreenPressTests.swift: aMessageIsSentAndTheTurnIsStopped | ScreenPressBotTest.kt: aMessageIsSentTheWorkStoppedAndGoneOnWithLater | app-main-things.test.mjs: bot-run: a message is sent, the turn is stopped and one that was cut off goes on, and what wasn't taken is said | sidecar_screen_rows_test.go: TestScreenOfTheBot | SidecarPressTest.cpp: AMessageIsSentTheTurnStoppedAndGoneOnWith |
| given-folders | ? GivenFolderFilesTests.swift: aFileIsReadMadeReplacedAndDeleted | ? GivenFolderFilesTest.kt: aFileIsReplacedWhole |  |  |  |
| bot-question | ScreenPressTests.swift: anAgentsQuestionIsAnswered | ScreenPressBotTest.kt: anAgentsQuestionIsAnswered | app-main-things.test.mjs: bot-question: an answer is chosen and sent, or the recommended one is, and one that wasn't taken is said | sidecar_screen_rows_test.go: TestScreenOfTheBot | SidecarPressTest.cpp: AnAgentsQuestionIsAnsweredAlsoAfterARestart |
| bot-approve | ScreenPressTests.swift: anAgentIsToldYesOrNoByItsRequest | ScreenPressBotTest.kt: anAgentIsToldYesOrNoAndARefusalIsSaid | app-bot.browser.test.mjs: an approval decides the card that is shown, by a press and then this browser's passkey | sidecar_screen_rows_test.go: TestScreenOfTheBot | SidecarPressTest.cpp: AnAgentsAskIsAnsweredYesOrNo |
| bot-rules-file |  |  |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| bot-crossing |  |  |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| bot-long-text |  |  | ? app-bot-thread.browser.test.mjs: each answer of the sdk |  |  |
| bot-plan |  |  | ? app-bot.browser.test.mjs: a deadline |  |  |
| bot-agents |  |  | ? app-bot.browser.test.mjs: the agents |  |  |
| harness-sessions |  |  |  |  |  |
| bot-left-open | ScreenPressTests.swift: whatIsLeftOpenIsFinishedDroppedAndBroughtBack | ScreenPressBotTest.kt: whatIsLeftOpenIsFinishedDroppedAndBroughtBack | app-bot.browser.test.mjs: a review is confirmed by its version, and a decision that was made goes back to the list | sidecar_screen_rows_test.go: TestScreenOfTheBot | SidecarPressTest.cpp: WhatIsLeftOpenIsFinishedDroppedAndBroughtBack |
| bot-page |  |  |  |  |  |
| bot-search | ScreenPressTests.swift: theWebSearchTermsAreAcceptedAndARefusalIsSaid | ScreenPressBotTest.kt: theWebSearchTermsAreAcceptedAndARefusalIsSaid | app-main-things.test.mjs: bot-search: the first search waits for the person's yes to the notice they read, and what it found is shown | sidecar_screen_rows_test.go: TestScreenOfTheBot | SidecarPressTest.cpp: TheSearchTermsAreAcceptedAndARefusalIsSaid |
| search-engine |  |  |  |  |  |
| bot-secret | ? BotDecisionTextTests.swift: whatIsAskedInPrivate |  | ? words-sheet.browser.test.mjs: a private request is refused by its own button, goes with its request, and has no field where the person can |  |  |
| bot-redact | ? PrivacyListTests.swift: aRowKeepsItsPlaceAmongAllWhileASearchNarrowsTheList |  |  | ? sidecar_privacy_test.go: TestSidecarPrivacyActsOnTheRowItShows | ? SidecarPrivacyTest.cpp: SidecarPrivacyTest |
| record-erase | ? RecordEraseTests.swift: theButtonIsOfThePlanThatIsDrawn | ? RecordEraseFixtureTest.kt: theYesIsForWhatIsDrawnAndGivenOnce | ? app-record-erase.browser.test.mjs: the menu of a session opens its own page, and one press erases it once | ? sidecar_record_erase_test.go: TestSidecarRecordEraseIsOnePressForWhatIsDrawn | ? SidecarRecordEraseTest.cpp: SidecarRecordEraseTest |
| secret-saved |  |  |  |  |  |
| bot-review |  |  | ? app-amplifiers.browser.test.mjs: a reviewer is changed only by Save, on exactly what was shown |  |  |
| bot-memory |  |  | app-amplifiers.browser.test.mjs: memory is switched on again with this browser |  | ? SidecarPrivacyTest.cpp: SidecarPrivacyTest |
| bot-attached | ScreenPressTests.swift: aHarnessPromptIsAllowedOrDenied | ScreenPressBotTest.kt: aHarnessPromptIsAllowedOrDeniedAndARefusalIsSaid | app-main-things.test.mjs: bot-attached: what a harness asks is answered by the prompt that was shown, its run is steered, and a failure is said | sidecar_screen_rows_test.go: TestScreenOfTheBot | SidecarPressTest.cpp: AnAttachedRunAsksAndIsAnswered |
| assistants |  | ? AssistantsTest.kt: eachActHasItsQuestion | ? app-assistants.browser.test.mjs: each cloud computer that runs is turned on and off from here, after a question | ? sidecar_assistants_test.go: TestSidecarAssistantsAskFirst | ? SidecarAssistantsTest.cpp: SidecarAssistantsTest |
| bot-elsewhere |  |  |  |  |  |
| model-pick | ? ModelsTests.swift: aRuleWithoutPlacesIsSaidAlone |  | ? app-amplifiers.browser.test.mjs: a program | ? sidecar_bot_test.go: TestSidecarYesAsksByWhatIsShown | ? SidecarSheetTest.cpp: SidecarSheetTest |
| model-local | ? ModelsTests.swift: aTagSaysWhatItIs |  | ? app-amplifiers.browser.test.mjs: a program |  |  |
| model-none | ? ModelsTests.swift: aTagSaysWhatItIs | ? BurnerScreenshotTest.kt: mailRulesAskAdmin | ? app-amplifiers.browser.test.mjs: a program |  |  |
| model-private | ? ModelsTests.swift: aRuleWithoutPlacesIsSaidAlone |  | ? app-models.browser.test.mjs: the allowed models are saved as a whole, and too many of them aren | ? sidecar_bot_test.go: TestSidecarYesAsksByWhatIsShown | ? SidecarSheetTest.cpp: SidecarSheetTest |
| model-where |  |  |  |  |  |
| model-key |  |  | ? app-keys.browser.test.mjs: a key is removed only by its own button, with the keyboard on Cancel, and its page closes with it |  | SidecarProviderKeysTest.cpp: SidecarProviderKeysTest |
| model-plan |  |  | ? app-plans.browser.test.mjs: Google |  |  |
| model-providers |  |  | ? app-plans.browser.test.mjs: Escape ends a stop |  |  |
| weekly-digest |  |  |  |  |  |
| digest-notice | BotProgramsTests.swift: theWeeksNoticeHasItsCountsAlone | LeftOpenNoticeTest.kt: oneNotificationSaysTheCounts | app-notices.browser.test.mjs: the week's open work is told by two counts until the person opens the list or puts it away | sidecar_programs_test.go: TestSidecarWeeklyNoticeHasItsCountsAlone | SidecarLeftOpenNoticeTest.cpp: SidecarLeftOpenNotice_HasCountsAloneAndIsToldOnceItWasTaken |
| agent-settings |  |  | app-bot.browser.test.mjs: a deadline is picked from the list that has the one in force, and why a browser has no folders is said |  |  |
| agent-instructions |  | BotAgentInstructionsScreenshotTest.kt: saveNamesWhatWasDrawn | ? app-bot.browser.test.mjs: instructions are saved over the text shown, and a draft outlives a visit to another screen |  |  |
| agent-mentor |  |  | ? app-amplifiers.browser.test.mjs: a mentor of another company waits for its disclosure, whole, and Back leaves the one in force |  |  |
| tune | ? TuningTests.swift: aLimitThatIsNoneSaysWhatItHasToBe |  | app-models.browser.test.mjs: a tuning runs on a computer that the person chose, whose name and cost stand over the press that starts it |  | ? SidecarBotTuningTest.cpp: SidecarBotTuningTest |
| compute-balance | ScreenPressTests.swift: theChargesAreReadForTheChosenTime | ScreenPressComputeTest.kt: theBalanceItsChargesAndItsActivityAreReadAndAFailedReadIsAskedAgain | app-compute.test.mjs: what was spent is said by day, by service, by agent and by model | sidecar_screen_rows_test.go: TestScreenOfComputeAndPlans | SidecarPressTest.cpp: TheBalanceAndWhereTheMoneyWentAreShown |
| compute-storage |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList |  |  |  |
| compute-buy | ScreenPressTests.swift: choosingAPlanBuysItAndSaysWhatIsMissing | ScreenPressComputeTest.kt: creditsAreBoughtOrTheAdminAskedAndARefusalIsSaid | app-compute.test.mjs: a press buys what its offer names, once per press | sidecar_screen_rows_test.go: TestScreenOfComputeAndPlans | SidecarPressTest.cpp: AComputePlanIsChosenAndARefusalIsSaid |
| compute-change-plan | ComputeChangeTests.swift: aPlanChangeIsSentByItsPressAndARefusalIsSaid | ScreenPressComputeTest.kt: anotherPlanWaitsForTheNextMonthAndIsTakenBack | app-compute.test.mjs: a change of the plan is sent as it was asked, and its answer is told in one line | sidecar_screen_rows_test.go: TestScreenOfComputeAndPlans | SidecarPressTest.cpp: AnotherPlanFromTheNextMonthIsAskedFor |
| paygo | ComputePaygoTests.swift: aPressTurnsItOnOrOffAndARefusalIsSaid | ScreenPressComputeTest.kt: payAsYouGoIsTurnedOffWhereAStoreSoldTheAppAndARefusalIsSaid | app-compute.test.mjs: setting up pay as you go sends the limits once and opens only Stripe's page | sidecar_screen_rows_test.go: TestScreenOfComputeAndPlans | SidecarPressTest.cpp: PayAsYouGoIsTurnedOnAndOffAndItsLimitSet |
| pay-sign-in |  |  |  |  |  |
| compute-limit | ComputePaygoTests.swift: aTypedSpendingLimitIsSetAndARefusalIsSaidUnderIt | ScreenPressComputeTest.kt: aSpendingLimitIsSetAndAnAgentsAskForMoreIsAnswered | app-main-things.test.mjs: compute-limit: the limit that was typed is set, more is approved or denied with what it raises on the card, and a refusal is said | sidecar_screen_rows_test.go: TestScreenOfComputeAndPlans | SidecarPressTest.cpp: AnAgentsAskIsAnsweredYesOrNo |
| file-share | ? FileEditorTests.swift: aFileIsNamedByItsNameAndStandsInItsFolder |  | ? app-file-editor.browser.test.mjs: a copy says that it is protected no more, and the controller hears whether the browser took it |  |  |
| file-edit | ? FileEditorTests.swift: aFileIsNamedByItsNameAndStandsInItsFolder |  | ? app-file-editor.browser.test.mjs: a copy says that it is protected no more, and the controller hears whether the browser took it |  |  |
| file-documents | ? FileDocumentTests.swift: whatIsTypedIsSentAsTheOneRangeThatChanged | ? GridFixtureTest.kt: aTapChoosesACellAndTheLineWritesInIt | ? app-documents.test.mjs: what is typed is one replacement in its row, and a read that was asked for before it changes nothing | ? sidecar_file_document_test.go: TestSidecarFileDocumentSendsWhatWasTyped | ? SidecarBotDocumentTest.cpp: SidecarBotDocumentTest |
| file-find | ? FileEditorTests.swift: aFileIsNamedByItsNameAndStandsInItsFolder |  | ? app-file-editor.browser.test.mjs: a copy says that it is protected no more, and the controller hears whether the browser took it |  |  |
| git-key | ? GitTests.swift: aFormSaysWhatFailedAndClosesOnWhatWasDone |  |  | ? sidecar_order_test.go: TestSidecarOrderRejects | SidecarBotGitTest.cpp: SidecarBotGitTest |
| git-push | ? GitTests.swift: aFormSaysWhatFailedAndClosesOnWhatWasDone |  |  | ? sidecar_order_test.go: TestSidecarOrderRejects | ? SidecarBotGitTest.cpp: SidecarBotGitTest |
| git-unsaved | ? BotRunTests.swift: nothingIsLeftBehindOnlyWhereTheSdkSaysSo | ? BotRunScreenshotTest.kt: aDeviceThatCannotOpenKeepsWhatWasTyped | ? app-bot.browser.test.mjs: an item is reviewed at the revision shown, and Back closes the review and then the item |  | ? TrayNetworkMenuTest.cpp: TrayNetworkMenuTest |
| git-terminal |  |  |  |  |  |
| program-make | ? NetworkMenuRowsTests.swift: aProgramSaysHowFarItIsAndThatItWaits | ? SidecarSettingsWiringTest.kt: eachOpensItsPage | ? app-amplifiers.browser.test.mjs: a program | ? sidecar_programs_test.go: TestSidecarProgramsRejects |  |
| program-schedule |  |  | app-programs.browser.test.mjs: a schedule opens from the program, starts in this browser |  |  |
| program-share |  |  | app-programs.browser.test.mjs: a link says who sees what before it is made, and is made only once all that leaves was read |  |  |
| program-import |  |  | ? app-connection.test.mjs: a file goes in and one comes out, and none of an ended sign-in |  |  |
| template |  | ? BotSkillsScreenshotTest.kt: templateChecks | ? app-programs.browser.test.mjs: what is said of a check carries the version of the checks on the page, one at a time | ? sidecar_programs_test.go: TestSidecarProgramsNotYet |  |
| skill-open |  | ? BotSkillsScreenshotTest.kt: update | ? app-skills.browser.test.mjs: a skill is imported only on what was shown whole to its end, with each text accepted by itself | ? sidecar_programs_test.go: TestSidecarProgramsNotYet |  |
| skill-get |  | ? BotSkillsScreenshotTest.kt: raiseTheLimit | ? app-skills.browser.test.mjs: a skill is imported only on what was shown whole to its end, with each text accepted by itself |  |  |
| goapp | ? GoAppsTests.swift: aPermissionsLineHasNoFullStopInItsMiddle | ? GoAppProcessWiringTest.kt: theEngineHasAProcessOfItsOwn | app-goapps.browser.test.mjs: one that is made after its sheet closed opens nothing, and its answer isn | ? app_ur_wiring_test.go: TestAppShipsGoAppsAsData | ? SidecarGoAppsWidgetTest.cpp: SidecarGoAppsWidgetTest |
| enclave | ? ComputePlansTests.swift: whatWasAskedOpensOnceAndOnlySoon |  | ? app-compute-link.browser.test.mjs: a plan |  |  |
| enclave-as-home |  |  |  |  |  |
| cloud-own | ? CloudTests.swift: aDeleteThatWantsASignInAsksForItOnItsOwnCardAlone | ? CloudSetupWiringTest.kt: aMachineStillBeingMadeOpensTheSetupItWasMadeFrom |  |  |  |
| service |  |  |  |  | ? ExternalLaunchTest.cpp: ExternalLaunchTest |
| service-asked | ? BotServiceAskTests.swift: aNewConnectionIsNamedByItsService |  |  |  |  |
| auto-approve |  | ? SidecarSettingsScreenshotTest.kt: automaticApprovals | ? app-settings.browser.test.mjs: Automatic can be set to ask here, and not be turned on |  |  |
| network-name | ? test-api-error-outcomes_test.go: TestSignInMethodsSayALoadFailedInsteadOfLoadingForever | ? ViewModelReadsOffMainWiringTest.kt: theOtherControllersAreReadOffTheMainThread |  |  |  |
| name-claim | ? NamePageTests.swift: theButtonSaysWhetherItClaimsOrAsks | ? NamePagesFixtureTest.kt: anOwnerClaimsWithXAndShowsTheHandle | ? app-names.test.mjs: each offer says what a claim would do, and offers no more than that | ? sidecar_name_test.go: TestTheNamePageAsksAndPassesOn | ? SidecarNamesTest.cpp: SidecarNamesTest |
| bridge-see |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| port-label |  |  |  |  |  |
| reach-home | ? CalendarsTests.swift: howTheServerWasReachedIsSaidWhereItDiffersOrShows |  | ? app-calendars.browser.test.mjs: a calendar over a device's own connection says so, and is set up again only in an app |  | ? SidecarCalendarsTest.cpp: SidecarCalendarsTest |
| direct-links |  | ? DirectLinksTest.kt: aTapAsksForTheOtherAndTheRowSaysWhatIsSo |  | ? sidecar_direct_links_test.go: TestSidecarDirectLinksRow |  |
| bridge-open |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| bridge-sign-in | ? BridgeSignInTests.swift: paymentsThatStillEndCanBeSavedWithoutAnEdit |  | ? app-bridge.browser.test.mjs: a public name |  |  |
| bridge-publish |  |  |  |  |  |
| limit-address |  |  |  |  |  |
| share-outside |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd |  |
| share-repo |  |  |  |  |  |
| repo-for-team |  |  |  |  |  |
| repo-folders | ? RepositoryFoldersTests.swift: everyFolderOfARuleIsNamed |  | ? app-repository-folders.browser.test.mjs: a rule is made for somebody and folders, says over Save what it doesn't do, and is saved once | ? sidecar_repository_folders_test.go: TestSidecarFoldersAskFirst | ? SidecarRepositoryFoldersTest.cpp: SidecarRepositoryFoldersTest |
| share-link |  |  |  |  |  |
| storage-see | ScreenPressTests.swift: deletingFromTheStorageTakesTheNameAsTyped | ScreenPressStorageTest.kt: whatIsStoredAndWhereIsShownAndOldVersionsAreDeleted | app-main-things.test.mjs: storage-see: the page says where the storage is and how much it holds, old versions are deleted from it by their name, and why not is said | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: WhatIsStoredIsShownAndItsCapIsSaved |
| storage-unsent |  |  | app-unsent.test.mjs: each file says why it isn't in the storage and whose versions there are, and offers what it can |  |  |
| storage-offline |  |  | app-unsent.test.mjs: a repository is kept offline by its switch, only where this browser can |  |  |
| storage-cap | ScreenPressTests.swift: saveSetsHowMuchThisDeviceKeeps | ScreenPressStorageTest.kt: howMuchThisDeviceKeepsIsSetAndARefusalIsSaid | app-storage-page.browser.test.mjs: a cap on the storage that this browser holds says what follows, and is saved once | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: WhatIsStoredIsShownAndItsCapIsSaved |
| storage-backup |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList |  | ? sidecar_order_test.go: TestSidecarOrderRejects |  |
| storage-move | ScreenPressTests.swift: moveStartsTheMoveThatIsShownAndARefusalIsSaid | ScreenPressStorageTest.kt: theStorageIsMovedAndARefusalIsSaid | app-storage-move.test.mjs: the press that starts a move, up to our servers or home, sends the plan that was shown, and a refusal is said on the page | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: TheStorageIsMovedAwayAndBroughtHome |
| storage-home | ScreenPressTests.swift: theStorageIsBroughtHomeToTheChosenPlace | ScreenPressStorageTest.kt: theStorageIsBroughtHomeToAChosenDeviceAndAStopIsSaid | app-storage-move.test.mjs: the press that starts a move, up to our servers or home, sends the plan that was shown, and a refusal is said on the page | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: TheStorageIsMovedAwayAndBroughtHome |
| storage-pair |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList |  |  |  |
| storage-join | ? StorageBroughtTests.swift: theEndSaysWhereSomethingStayed | ? StoragePagesFixtureTest.kt: theFilesComeInByOneAnswer | ? app-storage-brought.test.mjs: every state of the join has its sentence and its buttons, and a no is as near as a yes | ? sidecar_storage_test.go: TestSidecarFilesComeInByThePersonsYes | ? SidecarStorageJoinTest.cpp: SidecarStorageJoinTest |
| storage-bring-back | ScreenPressTests.swift: bringBackAsksForTheChosenPartsAndSaysWhyNot | StoragePagesFixtureTest.kt: whatComesBackIsChosenRowByRow | app-storage-brought.test.mjs: each state of bringing back has its sentence, and what is found is ticked by the person | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: AnExportIsBroughtIntoTheStorageInUse |
| storage-copies | ScreenPressTests.swift: aCopyIsKeptOnTheChosenComputerAndARefusalIsSaid | ScreenPressStorageTest.kt: aFullCopyIsKeptAndARefusalIsSaid | app-storage-brought.test.mjs: a copy takes over only by the sdk's question, with every name and the version that was shown | sidecar_screen_rows_test.go: TestScreenOfStorage | SidecarPressTest.cpp: ACopyIsKeptAndTakesTheLostDevicesPlace |
| team-make | ? TeamPlanTests.swift: everyNoteIsSaid | ? ShellWiringTest.kt: theLostKeysPagesOpenInTheShell |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd | ? SidecarPlanStorageTest.cpp: SidecarPlanStorageTest |
| team-invite | ? TeamPagesTests.swift: whoeverSeesTheBillingMayBuyThePlan | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList | ? app-team-pages.browser.test.mjs: an address is judged once the person has left the field | ? sidecar_team_test.go: TestSidecarTeamRulesSaveSaysWhatElseItSaves | ? SidecarTeamOwnKeysTest.cpp: SidecarTeamOwnKeysTest |
| team-role | ? TeamAccessPagesTests.swift: aChangeThatAnOwnerHasToSignSaysSo |  | app-team-access.browser.test.mjs: a role is changed to the one that is shown, once, and only with the passkey |  | SidecarTeamSignTest.cpp: SidecarTeamSignTest |
| team-own-role | ? TeamAccessPagesTests.swift: onlyALargeListHasASearch |  | ? app-team-access.browser.test.mjs: a first role of the Team | ? sidecar_team_test.go: TestSidecarTeamRulesSaveSaysWhatElseItSaves | SidecarTeamOwnRoleTest.cpp: SidecarTeamOwnRoleTest |
| team-rules | ? TeamAccessPagesTests.swift: aWaitingRoleForAnUnconfirmedAddressIsNotSigned |  |  | ? sidecar_team_test.go: TestSidecarTeamRulesSaveSaysWhatElseItSaves | ? SidecarTeamOwnRoleTest.cpp: SidecarTeamOwnRoleTest |
| team-ask | ? TeamAccessPagesTests.swift: aDeviceThatAskedWaitsBeforeTheNextReadSaysSo | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList | ? app-team-ask.browser.test.mjs: it asks with the invitation, shows its number, and the page keeps no invitation |  | ? SidecarTeamAskTest.cpp: SidecarTeamAskTest |
| team-ask-agent | ? TeamSessionsTests.swift: whatIsGivenStandsWhileMoreIsAskedFor | ? TeamAgentsFixtureTest.kt: aTaskStaysInTheFieldUntilItWasTaken | ? app-team-sessions.browser.test.mjs: asking begins with looking alone, and to give tasks says the limit and what the session can't do | ? sidecar_shared_session_test.go: TestSharedSessionsArePressedAndAsked | ? SidecarAgentAccessTest.cpp: SidecarAgentAccessTest |
| team-ask-harness | ? TeamSessionsTests.swift: aCopySaysWhatItIsAndWhatItGot | ? TeamAgentsFixtureTest.kt: sessionsStandUnderTheirHarnessAndDevice | ? app-team-sessions.browser.test.mjs: a session of another harness says to both people that a copy of it does the work, also where its program has no name | ? sidecar_shared_session_test.go: TestACopiedSessionSaysSo | ? SidecarAgentAccessTest.cpp: SidecarAgentAccessTest |
| team-remove | ? TeamAccessPagesTests.swift: aChangeThatAnOwnerHasToSignSaysSo | KitYesWaitsTest.kt: aPersonIsRemovedOnceAllThatGoesWasShown | ? app-team-access.browser.test.mjs: a role is changed to the one that is shown, once, and only with the passkey |  | ? SidecarSeenToEndTest.cpp: SidecarSeenToEndTest |
| team-leave | ? TeamPagesTests.swift: whoeverSeesTheBillingMayBuyThePlan | ? DeleteAccountSignOutWiringTest.kt: teamDeletionEndsOnlyTheSignInItWasConfirmedIn | ? app-team-access.browser.test.mjs: another admin |  | ? SidecarTeamOwnKeysTest.cpp: SidecarTeamOwnKeysTest |
| team-code | ? SetUpTests.swift: aPressThatChangedNothingSaysWhy | ? ShellWiringTest.kt: theFirstSetUpOpensInTheShellAndStaysOpenOverItsNewEnrollments |  | ? sidecar_bot_test.go: TestSidecarBotApprovalsWaitForTheEnd | ? SidecarRestoreTest.cpp: SidecarRestoreTest |
| team-sign-in |  |  | ? app-team-pages.browser.test.mjs: a new directory token asks first where it ends the current one |  |  |
| team-group-roles | ? TeamGroupRolesTests.swift: eachActIsAQuestionOfItsOwn | ? TeamGroupRolesFixtureTest.kt: thoseWhoWaitAreChosenByName |  |  | ? SidecarTeamGroupRolesTest.cpp: SidecarTeamGroupRolesTest |
| team-domain |  |  | ? app-team-pages.browser.test.mjs: a domain opens its records, is checked, and goes only after its effect was said |  |  |
| team-own-keys |  |  |  |  |  |
| team-key |  |  | ? app-team-pages.browser.test.mjs: an address is judged once the person has left the field |  |  |
| team-key-lets-in | ? TeamKeyWordsTests.swift: aKeyThatLetsDevicesInSaysSo | ? TeamKeyFormTest.kt: endingAKeyThatLetsDevicesInSaysSo | ? app-team-pages.browser.test.mjs: a key ends only after its effect was said, and only where the role may |  |  |
| team-audit | ? TeamPagesTests.swift: anUnknownEventShowsTheServersWord | ? TeamInviteLinksTest.kt: eachAuditWordHasASentence | ? app-team-pages.browser.test.mjs: webhooks are opened from the log, and a new one |  |  |
| team-delete |  |  | ? app-deleted.browser.test.mjs: without the passkey |  |  |
| support-write |  | ? SupportWiringTest.kt: withoutASidecarTheTabHasTheFormAndOneMessageGoesBetweenThem | app-support.browser.test.mjs: until the notice is acknowledged the field opens it, and the answer names the text that was shown | ? sidecar_storage_move_test.go: TestSidecarStorageMovesForATeam | ? FeedbackSdkRulesWiringTest.cpp: FeedbackSdkRulesWiringTest |
| support-attach |  | ? SupportWiringTest.kt: withoutASidecarTheTabHasTheFormAndOneMessageGoesBetweenThem |  | ? sidecar_storage_move_test.go: TestSidecarStorageMovesForATeam | ? FeedbackSdkRulesWiringTest.cpp: FeedbackSdkRulesWiringTest |
| support-delete |  | ? SupportWiringTest.kt: withoutASidecarTheTabHasTheFormAndOneMessageGoesBetweenThem |  | ? sidecar_storage_move_test.go: TestSidecarStorageMovesForATeam | ? FeedbackSdkRulesWiringTest.cpp: FeedbackSdkRulesWiringTest |
| feedback | ? FeedbackLogUploadTests.swift: theFeedbackScreenUploadsThroughTheRouting | ? SupportWiringTest.kt: withoutASidecarTheTabHasTheFormAndOneMessageGoesBetweenThem | ? app-support.browser.test.mjs: a rating mail |  | ? FeedbackSdkRulesWiringTest.cpp: FeedbackSdkRulesWiringTest |
| settings-open | ? test-sidecar-foundation_test.go: TestSidecarShellNamesAreTheSdks | ? ShellWiringTest.kt: everyScreenALinkOpensIsMapped | ? app-deleted.browser.test.mjs: a browser that never had the sidecar | ? sidecar_shell_test.go: TestSidecarHostWiring |  |
| sessions |  |  |  |  | ? ProductUpdatesFailureTest.cpp: ProductUpdatesFailureTest |
| api-keys |  |  |  |  |  |
| connected-apps |  | ? ShellWiringTest.kt: accountsNewScreensAreInTheAccountGraphBesideItsList | ? app-connected.browser.test.mjs: a link to a site opens it once the sites are read, and a site that is forgotten elsewhere closes |  |  |
| shell | ? test-sidecar-foundation_test.go: TestSidecarShellNamesAreTheSdks | ? ShellWiringTest.kt: everyScreenALinkOpensIsMapped |  | ? sidecar_shell_test.go: TestSidecarHostWiring |  |
| notices |  |  | ? app-notices.browser.test.mjs: a finished program is told until it is read, three at a time, and one with a reason that is not known isn |  |  |
| program-told |  |  |  |  |  |
| menu |  |  |  | ? network_menu_test.go: TestNetworkMenuWiring | ? NetworkMenuWiringTest.cpp: NetworkMenuWiringTest |
| account-terminal |  |  | ? oauth-device-consent.test.mjs: the typed code shows the command beside its code, and Allow goes with the receipt of that card |  |  |
| account-delete | ? test-sidecar-foundation_test.go: TestSidecarEntryPagesNamesAreTheSdks | ? SignInNoticeWiringTest.kt: theSignInHostOfEveryFlavorTakesTheNoticeOnceAndShowsIt | ? app-connection.test.mjs: after a deletion only the page about it opens, once the Worker itself heard of it | ? delete_account_subscriptions_test.go: TestDeleteAccountSheetOpensTheSdksController | ? SidecarDeletedNetworkTest.cpp: SidecarDeletedNetworkTest |
