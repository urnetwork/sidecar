//go:build !ios_extension

// The page's lines of the programs' kinds (QD-1675), read out of the body as approval_lines_device.go does: what a
// share holds and who sees it (28), when, where and with what a schedule runs and how far it may reach (29), and how
// open work is finished (32). Each value of a body has its line; ids and hashes are for support.
//
// A value nothing changes. Safe for concurrent use. On every leg but the ios_extension legs, as the render is.

package sidecar

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// What a share counts, in the page's order: what came from outside stands under the messages it is part of. A category
// this build does not know stands under ApprovalLineHoldsOther with its name.
var approvalShareCounts = []struct{ category, id string }{
	{category: "agents", id: ApprovalLineHoldsAgents},
	{category: "edges", id: ApprovalLineHoldsLinks},
	{category: "inputs", id: ApprovalLineHoldsInputs},
	{category: "sessions", id: ApprovalLineHoldsSessions},
	{category: "messages", id: ApprovalLineHoldsMessages},
	{category: "untrusted", id: ApprovalLineTakesOutside},
	{category: "outside mail", id: ApprovalLineTakesMails},
	{category: "calendar events", id: ApprovalLineTakesEvents},
	{category: "fetched pages", id: ApprovalLineTakesPages},
	{category: "connected services", id: ApprovalLineTakesResults},
	{category: "web searches", id: ApprovalLineHoldsSearches},
	{category: "file reads", id: ApprovalLineHoldsFileReads},
	{category: "files", id: ApprovalLineHoldsFiles},
	{category: "binary files", id: ApprovalLineHoldsUnread},
	{category: "private runs", id: ApprovalLineLeftOutPrivate},
	{category: "omitted", id: ApprovalLineLeftOut},
}

// The words of §6.3's labels: who can read what a model is given.
var approvalLabelWords = map[string]string{
	"none": ApprovalWordNotInTee, "AP": ApprovalWordTeePlatform, "A1": ApprovalWordInTee, "A2": ApprovalWordInTeeHolder, "local": ApprovalWordOnDevice,
}

// The weekdays as a week is read, from Monday.
var approvalWeekdayWords = [...]struct {
	day  time.Weekday
	word string
}{
	{day: time.Monday, word: ApprovalWordMonday}, {day: time.Tuesday, word: ApprovalWordTuesday}, {day: time.Wednesday, word: ApprovalWordWednesday},
	{day: time.Thursday, word: ApprovalWordThursday}, {day: time.Friday, word: ApprovalWordFriday}, {day: time.Saturday, word: ApprovalWordSaturday},
	{day: time.Sunday, word: ApprovalWordSunday},
}

// A named choice as one of a line's values.
func approvalLineWord(word string, text string) *ApprovalNoteValue {
	return &ApprovalNoteValue{Id: word, Kind: ApprovalValueWord, Text: text}
}

// Adds a line of a number the label names the unit of, a zero too.
func (self *approvalBodyLines) number(id string, name string, number int64) {
	self.add(id, name, &ApprovalNoteValue{Id: id, Kind: ApprovalValueCount, Number: number})
}

// Adds a line of an amount of nano-USD. One past what a page's number holds stays text.
func (self *approvalBodyLines) usd(id string, name string, amount uint64) {
	if math.MaxInt64 < amount {
		self.text(id, name, approvalComputeUsd(amount))
		return
	}
	self.add(id, name, approvalLineUsd(id, amount))
}

// Adds a line of a list, which says so where the list is empty.
func (self *approvalBodyLines) list(id string, name string, texts []string) {
	if len(texts) == 0 {
		self.word(id, name, ApprovalWordNone, "none")
		return
	}
	self.text(id, name, texts...)
}

// Adds the numbers of entries, from 1, to the lines each adds; none where there is one entry.
func (self *approvalBodyLines) entries(count int, each func(i int)) {
	for i := range count {
		if 1 < count {
			self.entry = i + 1
		}
		each(i)
	}
	self.entry = 0
}

// Puts said in the place of the stored lines of a body this device read back: its English lines, its bytes and its
// target, and its title where that is the one the body makes. Another title stays, since only it says what it says. The
// disclosures' lines go last.
func (self *approvalComputeRenderer) programLines(said []*ApprovalLine, title string) {
	names := []string{"device_action.target", "device_action.lines", "device_action.body"}
	if self.action.GetDeviceAction().GetTitle() == title {
		names = append(names, "device_action.title")
	}
	for _, line := range self.render.Lines {
		if line.Id == ApprovalLineDisclosure {
			said, names = append(said, line), append(names, line.Name)
		}
	}
	self.deviceLines(said, names...)
}

// Kind 28's lines: the program, how much of it is shared, what that holds, and who sees what at which link.
func (self *ProgramShareApproval) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineProgram, "share.name", self.Name)
	if self.Piece == ProgramSharePieceGoal {
		said.word(ApprovalLineShares, "share.piece", ApprovalWordProgramPart, "the part for a goal")
		said.text(ApprovalLineGoal, "share.goal", self.Goal)
	} else {
		said.word(ApprovalLineShares, "share.piece", ApprovalWordProgramWhole, "the whole program")
	}
	history, text := ApprovalWordNo, "no"
	if self.History {
		history, text = ApprovalWordYes, "yes"
	}
	said.word(ApprovalLineHistory, "share.history", history, text)
	description := []string{}
	if self.Description != "" {
		description = append(description, self.Description)
	}
	said.list(ApprovalFieldDescription, "share.description", description)
	known := map[string]bool{}
	for _, form := range approvalShareCounts {
		known[form.category] = true
		for _, count := range self.Counts {
			if count.Category == form.category {
				said.number(form.id, "share.counts."+count.Category, int64(count.Count))
			}
		}
	}
	others := []string{}
	for _, count := range self.Counts {
		if !known[count.Category] {
			others = append(others, fmt.Sprintf("%s %d", count.Category, count.Count))
		}
	}
	said.text(ApprovalLineHoldsOther, "share.counts", others...)
	said.number(ApprovalLineSecretsRemoved, "share.removed", int64(self.Removed))
	if self.Audience == ProgramShareAudienceTeam {
		said.word(ApprovalLineAudience, "share.audience", ApprovalWordNetworkMembers, "the network's members, signed in")
	} else {
		said.word(ApprovalLineAudience, "share.audience", ApprovalWordAnyAccount, "anyone with a URnetwork account")
	}
	said.word(ApprovalLineLinkShows, "share.preview", ApprovalWordSharePreview,
		"the name, the description, the number of agents, when it was shared and the network's name")
	said.text(ApprovalFieldUrl, "share.link", self.Link)
	said.support("share.program", self.ProgramId.String())
	said.support("share.manifest_sha256", self.ManifestSha256.String())
	said.support("share.agentx_sha256", self.AgentxSha256.String())
	return said.lines
}

// Kind 29's lines: the program and what it installs, what this approval adds to the one before, when and where it runs,
// each agent with its model and reviewer, what they may use and reach, and the budgets.
func (self *ProgramStandingApproval) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	schedule, scope := &self.Schedule, &self.Scope
	said.text(ApprovalLineProgram, "schedule.name", schedule.Name)
	said.template(self)
	was := said.widens(self)
	said.setting(was, "trigger", func() {
		values, _ := approvalTriggerValues(ApprovalLineRunsAt, schedule.Trigger, schedule.Zone)
		id := ApprovalLineRunsAt
		if values[0].Kind == ApprovalValueCount {
			id = ApprovalLineRunsEvery
			values[0].Id = id
		}
		said.add(id, "schedule.trigger", values...)
	})
	said.setting(was, "zone", func() { said.text(ApprovalLineTimeZone, "schedule.zone", schedule.Zone) })
	said.setting(was, "runner_name", func() { said.text(ApprovalLineRunsOn, "schedule.runner_name", schedule.RunnerName) })
	_, window := approvalTriggerValues("", schedule.Trigger, schedule.Zone)
	said.setting(was, "due", func() {
		if window != 0 {
			said.number(ApprovalLineDueAfter, "schedule.due", int64(window/time.Minute))
		} else if was["due"] != nil {
			said.word(ApprovalLineDueAfter, "schedule.due", ApprovalWordNone, "none")
		}
	})
	said.setting(was, "timing", func() {
		if schedule.CheapestBy {
			said.word(ApprovalLineTiming, "schedule.timing", ApprovalWordCheapestBy, "cheapest by the deadline")
		} else if was["timing"] != nil {
			said.word(ApprovalLineTiming, "schedule.timing", ApprovalWordOnTime, "on time")
		}
	})
	said.setting(was, "catch_up", func() { said.number(ApprovalLineCatchUp, "schedule.catch_up", int64(schedule.CatchUpMinutes)) })
	said.setting(was, "pause_limit", func() {
		said.number(ApprovalLinePauseLimit, "schedule.pause_limit", int64(schedule.PauseLimitMinutes))
	})
	said.entries(len(self.Agents), func(i int) {
		agent, name := self.Agents[i], "agents["+strconv.Itoa(i)+"]"
		said.text(ApprovalLineAgent, name+".name", agent.Name)
		said.model(ApprovalLineModel, name+".model", agent.Model, agent.Label)
		said.disclosure(name, agent.DisclosureId, agent.DisclosureVersion)
		said.reviewer(name+".reviewer", &agent.Reviewer)
	})
	said.list(ApprovalLineTools, "tools", self.Tools)
	said.list(ApprovalLineMayMail, "scope.mail_recipients", scope.MailRecipients)
	said.list(ApprovalLineMayMailDomains, "scope.mail_domains", scope.MailDomains)
	calendars, connections := []string{}, []string{}
	for _, calendar := range scope.Calendars {
		calendars = append(calendars, calendar.Label)
	}
	for _, connection := range scope.Connections {
		connections = append(connections, approvalConnectionText(connection.Label, connection.Methods...))
	}
	said.list(ApprovalLineMayWriteCalendars, "scope.calendars", calendars)
	said.list(ApprovalLineMayCall, "scope.connections", connections)
	said.list(ApprovalLineMayFetch, "scope.fetch_hosts", scope.FetchHosts)
	if len(scope.GitRepositories) != 0 {
		line := said.text(ApprovalLineMayUseGit, "scope.git_repositories", scope.GitRepositories...)
		line.Values = append(line.Values, approvalLineWord(ApprovalWordPushAsks, "each push still asks you"))
	}
	said.setting(was, "run_budget", func() { said.usd(ApprovalLineRunBudget, "run_budget", self.RunBudget.Amount) })
	said.setting(was, "month_budget", func() { said.usd(ApprovalLineMonthBudget, "month_budget", self.MonthBudget.Amount) })
	said.entries(len(scope.FinishThreads), func(i int) {
		grant, name := &scope.FinishThreads[i], "scope.finish_threads["+strconv.Itoa(i)+"]"
		said.text(ApprovalLineMayFinish, name+".branch", grant.Branch)
		said.text(ApprovalLineRepository, name+".repository", grant.Repository)
		said.practice(name+".practice", grant.Practice, ApprovalWordPullUpdated)
		said.text(ApprovalLineTargetBranch, name+".target", grant.Target)
		said.text(ApprovalLineDestination, name+".destination", grant.Destination)
		said.text(ApprovalLineRemote, name+".remote", grant.Remote)
	})
	said.support("schedule.program", schedule.ProgramId.String())
	said.support("schedule.program_version", schedule.ProgramEntryId.String())
	said.support("schedule.manifest_sha256", schedule.ManifestSha256.String())
	said.support("schedule.id", schedule.ScheduleId.String())
	said.support("schedule.runner", schedule.RunnerSidecarId.String())
	for i, calendar := range scope.Calendars {
		name := "scope.calendars[" + strconv.Itoa(i) + "]"
		said.support(name+".link", calendar.Link.String())
		said.support(name+".target", calendar.Target.String())
	}
	if self.Template != nil {
		said.support("template.sha256", self.Template.Sha256.String())
		said.support("template.preview_sha256", self.Template.PreviewSha256.String())
	}
	for _, name := range []string{"manifest_sha256", "runner"} {
		if value := was[name]; value != nil {
			said.support("was."+name, value[0].Text)
		}
	}
	return said.lines
}

// Adds the line of a setting that an approval can widen, and under it what it was until now where was holds that.
func (self *approvalBodyLines) setting(was map[string][]*ApprovalNoteValue, name string, line func()) {
	line()
	if values := was[name]; values != nil {
		self.add(ApprovalLineWas, "was."+name, values...)
	}
}

// A connection and the methods its calls may use.
func approvalConnectionText(label string, methods ...string) string {
	return fmt.Sprintf("%s (%s)", label, strings.Join(methods, " "))
}

// Whether all that this approval changes is how an installed suite drafts: against the one before it widens nothing but
// the program itself. A schedule whose drafts were changed once is approved again for another time, too, or to be turned
// on, and its card must not say then that the schedule stays.
func (self *ProgramStandingApproval) changesDraftsAlone() bool {
	return self.Template != nil && self.Template.DraftChange && len(self.Widens) == 1 && self.earlier(self.Widens[0])["manifest_sha256"] != nil
}

// Adds the lines of what approval's template puts into a repository, of a change to how it drafts, or of one that is
// installed and stays as it is.
func (self *approvalBodyLines) template(approval *ProgramStandingApproval) {
	template, draftsAlone := approval.Template, approval.changesDraftsAlone()
	if template == nil {
		return
	}
	self.text(ApprovalLineTemplate, "template.id", strings.TrimSpace(template.Id+" "+template.Version))
	switch {
	case draftsAlone:
		self.word(ApprovalLineEffect, "template.effect", ApprovalWordDraftSettings, "only how it drafts: no installation, branch, pull request or immediate run")
	case template.DraftChange:
		// it is installed, and this approval is of its schedule
	case template.Update:
		self.word(ApprovalLineEffect, "template.effect", ApprovalWordTemplateUpdate, "updates the template in the repository")
	default:
		self.word(ApprovalLineEffect, "template.effect", ApprovalWordTemplateInstall, "installs the template in the repository")
	}
	self.text(ApprovalLineRepository, "template.repository", template.Repository)
	if !draftsAlone {
		self.word(ApprovalLinePractice, "template.practice", ApprovalWordOwnPulls, "its own pull requests only, never the default branch")
		self.text(ApprovalLineBranchPrefix, "template.prefix", template.Prefix)
	}
	if !template.DraftChange {
		self.word(ApprovalLineFirstRun, "template.first_run", ApprovalWordInEnclave, "in the enclave")
	}
	self.text(ApprovalLineTemplateFiles, "template.files", template.Files...)
	if drafts := template.Drafts; drafts != nil {
		self.model(ApprovalLineDraftsModel, "template.drafts.model", drafts.Model, drafts.Label)
		self.usd(ApprovalLineDraftsCost, "template.drafts.cost", drafts.ExtraNanoUsd)
		self.disclosure("template.drafts", drafts.DisclosureId, drafts.DisclosureVersion)
	} else if template.DraftChange {
		self.word(ApprovalLineDraftsModel, "template.drafts.model", ApprovalWordOff, "off")
	}
}

// When trigger starts a run, as the values of the line id: the hours between two runs alone, or the days and the time.
// Beside it how long after its start a run is due, 0 for no such time. The body's check read the trigger already; one
// that does not read stays as it is.
func approvalTriggerValues(id string, trigger string, zone string) ([]*ApprovalNoteValue, time.Duration) {
	settings := DefaultProgramActionSettings()
	parsed, err := parseProgramTriggerForm(trigger, zone, settings.TriggerEveryMinHours, settings.TriggerEveryMaxHours)
	if err != nil {
		return []*ApprovalNoteValue{approvalContent(id, trigger)}, 0
	}
	if parsed.interval != 0 {
		return []*ApprovalNoteValue{{Id: id, Kind: ApprovalValueCount, Number: int64(parsed.interval / time.Hour)}}, parsed.window
	}
	values := []*ApprovalNoteValue{}
	switch {
	case parsed.date != nil:
		values = append(values, approvalLineWord(ApprovalWordOnce, "once"), approvalContent(id, parsed.date.Format(time.DateOnly)))
	case !slices.Contains(parsed.days[:], false):
		values = append(values, approvalLineWord(ApprovalWordEveryDay, "every day"))
	default:
		for _, weekday := range approvalWeekdayWords {
			if parsed.days[weekday.day] {
				values = append(values, approvalLineWord(weekday.word, weekday.day.String()))
			}
		}
	}
	return append(values, approvalContent(id, fmt.Sprintf("%02d:%02d", parsed.hour, parsed.minute))), parsed.window
}

// Adds the line of a model and who can read what it is given.
func (self *approvalBodyLines) model(id string, name string, model string, label string) *ApprovalLine {
	line := self.text(id, name, model)
	if word := approvalLabelWords[label]; word != "" {
		line.Values = append(line.Values, approvalLineWord(word, "label "+label))
	} else {
		line.Values = append(line.Values, approvalContent(id, label))
	}
	return line
}

// Adds which disclosure an entry names, whose own text has a line of the render's.
func (self *approvalBodyLines) disclosure(name string, id string, version uint32) {
	if id != "" {
		self.support(name+".disclosure", fmt.Sprintf("%s %d", strings.Join(ApprovalUntrustedLines(id), " "), version))
	}
}

// Adds the lines of who checks an agent's work before it is delivered, and what that may cost. None for an approval
// from before a program had one.
func (self *approvalBodyLines) reviewer(name string, reviewer *ProgramStandingReviewer) {
	switch reviewer.Choice {
	case "":
		return
	case "none":
		self.word(ApprovalLineReviewer, name, ApprovalWordOff, "off")
		return
	}
	line := self.model(ApprovalLineReviewer, name, reviewer.Model, reviewer.Label)
	if reviewer.Choice == "auto" {
		line.Values = append(line.Values, approvalLineWord(ApprovalWordChosenForYou, "chosen automatically"))
		if reviewer.SameFamily {
			line.Values = append(line.Values, approvalLineWord(ApprovalWordSameFamily, "same family as the worker: no other is allowed here"))
		}
	}
	self.usd(ApprovalLineReviewCostMost, name+".cost", reviewer.WorstCaseNanoUsd)
	self.usd(ApprovalLineReviewHold, name+".hold", 2*reviewer.WorstCaseNanoUsd)
	self.disclosure(name, reviewer.DisclosureId, reviewer.DisclosureVersion)
}

// Adds the line of how a branch's work is finished; pull is the word where that is a pull request.
func (self *approvalBodyLines) practice(name string, practice string, pull string) {
	if practice == ThreadFinishPull {
		self.word(ApprovalLinePractice, name, pull, "pull request")
	} else {
		self.word(ApprovalLinePractice, name, ApprovalWordMergePush, "merge and push")
	}
}

// Adds the lines of what this approval holds that the one it replaces did not (ProgramStandingWidens): what may now be
// used or reached, by its name. It returns what each changed setting was until now, by the setting's name, which stands
// under the setting. The body's lines are the requester's words: one is read only where it says exactly what this body
// holds, and any other stands as it is.
func (self *approvalBodyLines) widens(approval *ProgramStandingApproval) map[string][]*ApprovalNoteValue {
	schedule, scope := &approval.Schedule, &approval.Scope
	access, agents := map[string]string{}, map[string]string{}
	for _, tool := range approval.Tools {
		access["tool "+tool] = tool
	}
	for _, address := range scope.MailRecipients {
		access["mail to "+address] = address
	}
	for _, domain := range scope.MailDomains {
		access["mail to any address at "+domain] = domain
	}
	for _, calendar := range scope.Calendars {
		access[fmt.Sprintf("calendar %s (link %s, calendar %s)", calendar.Label, calendar.Link, calendar.Target)] = calendar.Label
	}
	for _, connection := range scope.Connections {
		for _, method := range connection.Methods {
			access[fmt.Sprintf("connection %s with %s", connection.Label, method)] = approvalConnectionText(connection.Label, method)
		}
	}
	for _, grant := range scope.FinishThreads {
		access[grant.line()] = grant.Repository + " " + grant.Branch
	}
	for _, host := range scope.FetchHosts {
		access["fetch from "+host] = host
	}
	for _, name := range scope.GitRepositories {
		access["git repository "+name] = name
	}
	for _, agent := range approval.Agents {
		agents[agent.widening()] = agent.Name
	}
	reached, changed, others, was := []string{}, []string{}, []string{}, map[string][]*ApprovalNoteValue{}
	for _, line := range approval.Widens {
		if text := access[line]; text != "" {
			reached = append(reached, text)
		} else if text := agents[line]; text != "" {
			changed = append(changed, text)
		} else if read := approval.earlier(line); read != nil {
			maps.Copy(was, read)
		} else if line == fmt.Sprintf("schedule %s of program %s, which no earlier approval covers", schedule.ScheduleId, schedule.ProgramId) {
			self.word(ApprovalLineApprovedBefore, "widens.first", ApprovalWordNo, "no")
		} else {
			others = append(others, line)
		}
	}
	if was["manifest_sha256"] != nil {
		self.word(ApprovalLineProgramChanged, "widens.program", ApprovalWordYes, "yes")
	}
	self.text(ApprovalLineNewAccess, "widens.access", reached...)
	self.text(ApprovalLineNewAgents, "widens.agents", changed...)
	self.text(ApprovalLineWidens, "widens", others...)
	return was
}

// Reads a widening line that says what settings were until now, by their names; nil for one whose new value is not the
// body's or whose old one does not read.
func (self *ProgramStandingApproval) earlier(line string) map[string][]*ApprovalNoteValue {
	schedule := &self.Schedule
	switch line {
	case "run On time instead of Cheapest by":
		if !schedule.CheapestBy {
			return map[string][]*ApprovalNoteValue{"timing": {approvalLineWord(ApprovalWordCheapestBy, "cheapest by the deadline")}}
		}
	case "run Cheapest by the deadline instead of On time":
		if schedule.CheapestBy {
			return map[string][]*ApprovalNoteValue{"timing": {approvalLineWord(ApprovalWordOnTime, "on time")}}
		}
	}
	minutes := func(name string) func(was string) map[string][]*ApprovalNoteValue {
		return func(was string) map[string][]*ApprovalNoteValue {
			number, err := strconv.ParseUint(was, 10, 32)
			if err != nil || strconv.FormatUint(number, 10) != was {
				return nil
			}
			return map[string][]*ApprovalNoteValue{name: {{Id: ApprovalLineWas, Kind: ApprovalValueCount, Number: int64(number)}}}
		}
	}
	usd := func(name string) func(was string) map[string][]*ApprovalNoteValue {
		return func(was string) map[string][]*ApprovalNoteValue {
			// approvalComputeUsd wrote it
			whole, fraction, _ := strings.Cut(strings.TrimPrefix(was, "$"), ".")
			if 9 < len(fraction) {
				return nil
			}
			amount, err := strconv.ParseUint(whole+fraction+strings.Repeat("0", 9-len(fraction)), 10, 63)
			if err != nil || approvalComputeUsd(amount) != was {
				return nil
			}
			return map[string][]*ApprovalNoteValue{name: {approvalLineUsd(ApprovalLineWas, amount)}}
		}
	}
	for _, form := range []struct {
		// The line up to what was.
		before string
		read   func(was string) map[string][]*ApprovalNoteValue
	}{
		{before: fmt.Sprintf("the program's manifest SHA-256 %s, from ", schedule.ManifestSha256), read: func(was string) map[string][]*ApprovalNoteValue {
			if !threadFinishHex(was, recordHashByteCount) {
				return nil
			}
			return map[string][]*ApprovalNoteValue{"manifest_sha256": {{Kind: ApprovalValueCode, Text: was}}}
		}},
		{before: fmt.Sprintf("runs %s in time zone %s, from ", schedule.Trigger, schedule.Zone), read: self.earlierTrigger},
		{before: fmt.Sprintf("runner %s (%s), from ", schedule.RunnerName, schedule.RunnerSidecarId), read: func(was string) map[string][]*ApprovalNoteValue {
			cut := strings.LastIndex(was, " (")
			id, ok := strings.CutSuffix(was[cut+1:], ")")
			if cut <= 0 || !ok {
				return nil
			}
			runner, err := ParseId(id[1:])
			if err != nil {
				return nil
			}
			return map[string][]*ApprovalNoteValue{"runner_name": {approvalContent(ApprovalLineWas, strings.Join(ApprovalUntrustedLines(was[:cut]), " "))},
				"runner": {{Kind: ApprovalValueCode, Text: runner.String()}}}
		}},
		{before: fmt.Sprintf("catch-up window %d minutes, from ", schedule.CatchUpMinutes), read: minutes("catch_up")},
		{before: fmt.Sprintf("pause limit %d minutes, from ", schedule.PauseLimitMinutes), read: minutes("pause_limit")},
		{before: fmt.Sprintf("budget %s a run, from ", approvalComputeUsd(self.RunBudget.Amount)), read: usd("run_budget")},
		{before: fmt.Sprintf("budget %s a month, from ", approvalComputeUsd(self.MonthBudget.Amount)), read: usd("month_budget")},
	} {
		if was, ok := strings.CutPrefix(line, form.before); ok {
			return form.read(was)
		}
	}
	return nil
}

// Reads "<trigger> in <zone>" into what of the two the body changes, and into when a run was due.
func (self *ProgramStandingApproval) earlierTrigger(was string) map[string][]*ApprovalNoteValue {
	// a zone holds no space
	cut := strings.LastIndex(was, " in ")
	if cut == -1 {
		return nil
	}
	settings := DefaultProgramActionSettings()
	trigger, zone := was[:cut], was[cut+len(" in "):]
	if _, err := parseProgramTriggerForm(trigger, zone, settings.TriggerEveryMinHours, settings.TriggerEveryMaxHours); err != nil {
		return nil
	}
	values, window := approvalTriggerValues(ApprovalLineWas, trigger, zone)
	now, due := approvalTriggerValues(ApprovalLineWas, self.Schedule.Trigger, self.Schedule.Zone)
	read := map[string][]*ApprovalNoteValue{}
	if !slices.EqualFunc(values, now, func(a *ApprovalNoteValue, b *ApprovalNoteValue) bool { return *a == *b }) {
		if values[0].Kind == ApprovalValueCount && now[0].Kind != ApprovalValueCount {
			// no label above it says that these are hours
			values = []*ApprovalNoteValue{approvalContent(ApprovalLineWas, fmt.Sprintf("%d h", values[0].Number))}
		}
		read["trigger"] = values
	}
	if window != due {
		read["due"] = []*ApprovalNoteValue{{Id: ApprovalLineWas, Kind: ApprovalValueCount, Number: int64(window / time.Minute)}}
		if window == 0 {
			read["due"] = []*ApprovalNoteValue{approvalLineWord(ApprovalWordNone, "none")}
		}
	}
	if zone != self.Schedule.Zone {
		read["zone"] = []*ApprovalNoteValue{approvalContent(ApprovalLineWas, zone)}
	}
	return read
}

// Kind 32's lines, each piece of work apart: which branch goes where and how, what is committed and what comes first,
// the checks, and every command the approval lets the agent run.
func (self *ThreadFinishPlan) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	if self.Always {
		said.word(ApprovalLineAppliesTo, "always", ApprovalWordAllWork, "all work in this repository, until revoked")
	}
	branches := map[string]string{}
	said.entries(len(self.Items), func(i int) {
		item, name := &self.Items[i], "items["+strconv.Itoa(i)+"]"
		branches[item.Thread] = item.Branch
		said.text(ApprovalLineRepository, name+".repository", item.Repository)
		said.text(ApprovalLineBranch, name+".branch", item.Branch)
		said.practice(name+".practice", item.Practice, ApprovalWordPullOpened)
		said.text(ApprovalLineTargetBranch, name+".target", item.Target)
		said.text(ApprovalLineDestination, name+".destination", item.Destination)
		said.text(ApprovalLineRemote, name+".remote", item.Remote)
		said.text(ApprovalLineRunsOn, name+".where", item.Where)
		said.text(ApprovalLineSession, name+".session", item.Session)
		said.text(ApprovalLineAfterMerge, name+".after", branches[item.After])
		said.list(ApprovalLineCommitFiles, name+".commit", item.Commit)
		first := []*ApprovalNoteValue{}
		if item.Update {
			first = append(first, approvalLineWord(ApprovalWordUpdateFirst, "bring the branch up to date"))
		}
		if item.Conflict {
			first = append(first, approvalLineWord(ApprovalWordConflict, "resolve a merge conflict"))
		}
		if len(first) == 0 {
			first = append(first, approvalLineWord(ApprovalWordNothingFirst, "nothing: up to date and without a conflict"))
		}
		said.add(ApprovalLineDoesFirst, name+".first", first...)
		said.text(ApprovalLineChecks, name+".checks", item.Checks...)
		commands := []string{}
		for _, command := range item.Commands() {
			argv, _ := json.Marshal(command)
			commands = append(commands, string(argv))
		}
		said.text(ApprovalLineCommands, name+".commands", commands...)
		said.support(name+".tip", item.Tip)
		said.support(name+".base", item.Base)
		if item.Content != "" {
			said.support(name+".content", item.Content)
		}
		said.support(name+".run", item.Run)
		said.support(name+".thread", item.Thread)
		said.support(name+".version", item.Version)
	})
	return said.lines
}
