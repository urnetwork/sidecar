// Why a program's schedule waits for the person, or why its last run didn't end well, in the words of the apps
// (localizations' programs_schedule_ keys), with the command that goes on (owner decision 1256; DESIGN-COMPUTE §29.10).

package cli

import (
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

const urProgramScheduleTime = "2006-01-02 15:04Z"

// What a paused schedule waits for, and what to do first.
var urProgramWaitsOnWords = map[string]string{
	sidecar.ProgramScheduleReasonApproval: "your approval no longer covers this program, for example because the program has changed",
	sidecar.ProgramScheduleReasonModel:    "this program's AI model can't be used. Check your access, your key or your plan, or choose another model",
	sidecar.ProgramScheduleReasonBudget:   "this schedule's budget is used up. Give it a higher one with --run-nano-usd or --month-nano-usd",
	sidecar.ProgramScheduleReasonBalance:  "there is no compute balance left. ur compute buy adds to it",
	sidecar.ProgramScheduleReasonProgram:  "this program can't start as it is. Check its tools and what it asks for",
}

// What became of a run whose schedule goes on, after "The run due <time> ".
var (
	urProgramFailedWords = map[string]string{
		sidecar.ProgramScheduleReasonProvider:   "failed: the AI model couldn't be reached.",
		sidecar.ProgramScheduleReasonPlanLimit:  "failed: your AI plan had reached its limit.",
		sidecar.ProgramScheduleReasonSpendLimit: "failed: it would have gone over your spending limit.",
		sidecar.ProgramScheduleReasonUnanswered: "was stopped: it waited too long for your answer.",
	}
	urProgramSkippedWords = map[string]string{
		sidecar.ProgramScheduleSkippedBusy:  "was skipped, because an earlier run was still going.",
		sidecar.ProgramScheduleSkippedLate:  "was skipped: its device was off or offline, or ur wasn't running on it.",
		sidecar.ProgramScheduleSkippedLimit: "was skipped, because this program had reached its limit of scheduled runs for the day.",
	}
)

// The line below a program's own, "" where its schedule has nothing to say.
func urProgramScheduleNote(row *sidecar.ProgramListRow) string {
	schedule := row.Schedule
	if schedule == nil || row.State == sidecar.ProgramStateOffUnchecked || urProgramScheduleOffText(schedule) != "" {
		return ""
	}
	if schedule.Paused {
		words := "Paused. "
		if why := urProgramWaitsOnWords[schedule.WaitsOn]; why != "" {
			words = "Paused: " + why + ". "
		}
		return words + "To go on, set the schedule again: " + urProgramScheduleAgain(row.Id, schedule)
	}
	became := urProgramSkippedWords[schedule.LastOutcome]
	if schedule.LastReason != "" {
		// a reason that this ur doesn't know ended the run before it was done too
		if became = urProgramFailedWords[schedule.LastReason]; became == "" {
			became = "ended before it was done."
		}
	}
	if became == "" || schedule.LastTime.IsZero() {
		return ""
	}
	return "The run due " + schedule.LastTime.UTC().Format(urProgramScheduleTime) + " " + became
}

// The line that tells of this device's change of a schedule that another device's overtook, "" for none.
func urProgramScheduleOvertaken(schedule *sidecar.ProgramListSchedule) string {
	if schedule == nil || schedule.Overtaken == nil {
		return ""
	}
	became := "doesn't count, because another device changed the schedule at the same time."
	if schedule.Overtaken.Device != "" {
		became = "was overtaken by one from " + sidecar.HarnessSanitizeLine(schedule.Overtaken.Device) + "."
	}
	return "Your change of this schedule of " + schedule.Overtaken.Time.UTC().Format(urProgramScheduleTime) + " " + became +
		" To have yours, set it again."
}

// The command that sets the schedule again as it is, which shows it and asks. The person's own devices wrote its parts.
func urProgramScheduleAgain(program sidecar.Id, schedule *sidecar.ProgramListSchedule) string {
	quoted := func(text string) string { return urDoctorQuote(sidecar.HarnessSanitizeLine(text)) }
	command := fmt.Sprintf("ur program schedule %s %s", program, quoted(schedule.Trigger))
	if schedule.Zone != "" {
		command += " --zone=" + quoted(schedule.Zone)
	}
	if schedule.Runner != "" && schedule.Runner != (sidecar.Id{}).String() {
		command += " --runner=" + quoted(schedule.Runner)
	}
	return command
}

// When a schedule runs next.
func urProgramNextRun(next time.Time) string {
	return "next " + next.UTC().Format(urProgramScheduleTime)
}
