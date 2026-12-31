// One thing inside a run that goes on (DESIGN-COMPUTE §7.10; DESIGN-UI T25), from a terminal and from a run's own view:
//
//	ur harness jobs <agent> [--json] [--network=<net>]
//	    the jobs that have not ended: each one's id, tool, state and time
//	ur harness jobs <agent> stop <job> [--network=<net>]
//	    stops that job alone. The run goes on, and its agent is told that you stopped it
//	ur harness queued <agent> [--json] [--network=<net>]
//	    the messages that the model has not been given, in order
//	ur harness queued <agent> back <message> [--network=<net>]
//	    takes one of yours back and prints its text
//
// In a view, /jobs, /stop <job>, /queued and /back [message] do the same, and /back takes the newest of yours. A message
// that comes back is in the line to edit, where the view has one. These are the person's own acts: the daemon refuses them to a program that
// an agent runs.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

func init() {
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "jobs",
		usage: "  ur harness jobs <agent> [--json] [--network=<net>]\n  ur harness jobs <agent> stop <job> [--network=<net>]",
		run:   runUrHarnessJobs,
	})
	registerUrHarnessSubcommand(&urHarnessSubcommand{
		name:  "queued",
		usage: "  ur harness queued <agent> [--json] [--network=<net>]\n  ur harness queued <agent> back <message> [--network=<net>]",
		run:   runUrHarnessQueued,
	})
}

// A call of the daemon, confirmed as the person's.
type urHarnessRunActCall func(ctx context.Context, method string, params any, result any) error

func (self *urCli) harnessRunActCall(ctx context.Context, method string, params any, result any) error {
	return self.callDaemon(ctx, method, params, true, result)
}

// One line for each job, or that there is none.
func urHarnessJobLines(jobs []*sidecar.HarnessJobRow) []string {
	if len(jobs) == 0 {
		return []string{"no job is running"}
	}
	lines := []string{}
	for _, job := range jobs {
		line := fmt.Sprintf("%s  %s  %s", job.Job, job.Tool, job.Status)
		if 0 < job.ElapsedMillis {
			line += "  " + (time.Duration(job.ElapsedMillis) * time.Millisecond).Round(time.Second).String()
		}
		lines = append(lines, sidecar.HarnessSanitizeLine(line))
	}
	return lines
}

// Most of a waiting message that its line shows, in characters.
const urHarnessQueuedTextMaxCount = 120

// One line for each message that waits, numbered as /back takes them.
func urHarnessQueuedLines(queued []*sidecar.HarnessQueuedMessage) []string {
	if len(queued) == 0 {
		return []string{"no message is waiting"}
	}
	lines := []string{}
	for index, message := range queued {
		text := strings.Join(strings.Fields(message.Text), " ")
		if urHarnessQueuedTextMaxCount < utf8.RuneCountInString(text) {
			text = string([]rune(text)[:urHarnessQueuedTextMaxCount]) + "…"
		}
		how := "for its next step"
		if message.How == sidecar.HarnessQueuedFollowUp {
			how = "for when it is done"
		}
		by := "yours"
		if !message.Mine {
			// another's, or one of yours with a picture, which no line can hold
			by = "stays"
		}
		lines = append(lines, sidecar.HarnessSanitizeLine(fmt.Sprintf("%d  %s  %s  %s: %s", index+1, message.Id, by, how, text)))
	}
	return lines
}

// The message that word names: its number in the list, its id, or the newest of the person's for "".
func urHarnessQueuedOf(queued []*sidecar.HarnessQueuedMessage, word string) (*sidecar.HarnessQueuedMessage, error) {
	if word == "" {
		for index := len(queued) - 1; 0 <= index; index-- {
			if queued[index].Mine {
				return queued[index], nil
			}
		}
		return nil, errors.New("no message of yours is waiting")
	}
	number, err := strconv.Atoi(word)
	for index, message := range queued {
		if sidecar.ToolIdSame(message.Id, word) || err == nil && number == index+1 {
			if !message.Mine {
				return nil, errors.New("only words that you wrote yourself can be taken back")
			}
			return message, nil
		}
	}
	return nil, errors.New("no such message is waiting")
}

func readUrHarnessWork(ctx context.Context, call urHarnessRunActCall, network string, agent string) (*sidecar.HarnessRunWork, error) {
	work := &sidecar.HarnessRunWork{}
	if err := call(ctx, sidecar.HarnessDaemonMethodJobs, &sidecar.HarnessRunActParams{Network: network, Agent: agent}, work); err != nil {
		return nil, err
	}
	return work, nil
}

// Stops one job, and says what became of it.
func stopUrHarnessJob(ctx context.Context, call urHarnessRunActCall, network string, agent string, job string) (string, error) {
	reply := &sidecar.HarnessRunActReply{}
	if err := call(ctx, sidecar.HarnessDaemonMethodJobStop, &sidecar.HarnessRunActParams{Network: network, Agent: agent, Id: job}, reply); err != nil {
		return "", err
	}
	switch reply.State {
	case sidecar.HarnessRunActStopping:
		return "stopping this job. The run goes on", nil
	case sidecar.HarnessRunActEnded:
		return "this job had ended", nil
	}
	return "", errors.New("the daemon did not say what became of the job: ur harness jobs shows it")
}

// Takes the message that word names back: its text, and false where the model was given it before.
func takeBackUrHarnessMessage(ctx context.Context, call urHarnessRunActCall, network string, agent string, word string) (string, bool, error) {
	work, err := readUrHarnessWork(ctx, call, network, agent)
	if err != nil {
		return "", false, err
	}
	message, err := urHarnessQueuedOf(work.Queued, word)
	if err != nil {
		return "", false, err
	}
	reply := &sidecar.HarnessRunActReply{}
	if err := call(ctx, sidecar.HarnessDaemonMethodTakeBack, &sidecar.HarnessRunActParams{Network: network, Agent: agent, Id: message.Id}, reply); err != nil {
		return "", false, err
	}
	switch reply.State {
	case sidecar.HarnessRunActReturned:
		return reply.Text, true, nil
	case sidecar.HarnessRunActTaken:
		return "", false, nil
	}
	return "", false, errors.New("the daemon did not say what became of the message: ur harness queued shows it")
}

const urHarnessTakenWords = "the model has this message already, so it can't be taken back"

func runUrHarnessJobs(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, agent := urOptionString(options, "--network"), urOptionString(options, "<agent>")
	if urOptionBool(options, "stop") {
		words, err := stopUrHarnessJob(ctx, cli.harnessRunActCall, network, agent, urOptionString(options, "<job>"))
		if err == nil {
			cli.printf("%s\n", words)
		}
		return err
	}
	work, err := readUrHarnessWork(ctx, cli.harnessRunActCall, network, agent)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, work.Jobs)
	}
	for _, line := range urHarnessJobLines(work.Jobs) {
		cli.printf("%s\n", line)
	}
	return nil
}

func runUrHarnessQueued(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, agent := urOptionString(options, "--network"), urOptionString(options, "<agent>")
	if urOptionBool(options, "back") {
		text, returned, err := takeBackUrHarnessMessage(ctx, cli.harnessRunActCall, network, agent, urOptionString(options, "<message>"))
		if err == nil && !returned {
			err = errors.New(urHarnessTakenWords)
		}
		if err == nil {
			cli.printf("%s\n", sidecar.HarnessSanitize(text))
		}
		return err
	}
	work, err := readUrHarnessWork(ctx, cli.harnessRunActCall, network, agent)
	if err != nil {
		return err
	}
	if urOptionBool(options, "--json") {
		return printUrMailJson(cli, work.Queued)
	}
	for _, line := range urHarnessQueuedLines(work.Queued) {
		cli.printf("%s\n", line)
	}
	return nil
}

// The view's commands of these acts: whether line is one, and the text of a message that came back, "" for none.
func (self *urHarnessView) runAct(ctx context.Context, agentId string, line string) (handled bool, text string, err error) {
	command, word, _ := strings.Cut(strings.TrimSpace(line), " ")
	word = strings.TrimSpace(word)
	switch command {
	case "/jobs", "/stop", "/queued", "/back":
	default:
		return false, "", nil
	}
	if !self.person {
		return true, "", errors.New(command + " is yours alone, from a terminal")
	}
	switch command {
	case "/stop":
		if word == "" {
			return true, "", errors.New("use /stop <job>: /jobs lists them, and /abort ends the turn")
		}
		words, err := stopUrHarnessJob(ctx, self.call, self.network, agentId, word)
		if err == nil {
			self.notice(words)
		}
		return true, "", err
	case "/back":
		text, returned, err := takeBackUrHarnessMessage(ctx, self.call, self.network, agentId, word)
		if err == nil && !returned {
			self.notice(urHarnessTakenWords)
		}
		return true, text, err
	}
	work, err := readUrHarnessWork(ctx, self.call, self.network, agentId)
	if err != nil {
		return true, "", err
	}
	lines := urHarnessJobLines(work.Jobs)
	if command == "/queued" {
		lines = urHarnessQueuedLines(work.Queued)
	}
	for _, line := range lines {
		self.notice(line)
	}
	return true, "", nil
}
