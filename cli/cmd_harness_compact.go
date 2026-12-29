package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// /compact: asks for one compaction and, where it takes longer than a call, for its end from the same session, since the
// daemon keeps its result for the session that asked. It is asked after beside the lines for as long as the summary's
// model works, so the person types on meanwhile: /abort stops it, another /compact asks for no other summary, and a
// prompt goes to the agent, which answers it after the summary. A view that leaves lets the daemon finish it.
func (self *urHarnessView) compact(ctx context.Context, agentId string, instructions string) error {
	if self.compacted != nil {
		self.notice("Still working on the summary. /abort stops it.")
		return nil
	}
	params := &sidecar.HarnessCompactParams{Network: self.network, Agent: agentId, Instructions: instructions}
	var client *sidecar.DaemonClient
	ask := func() (bool, error) {
		callCtx, cancel := context.WithTimeout(ctx, self.cli.settings.CallTimeout)
		defer cancel()
		if client == nil {
			connected, err := self.cli.connectDaemon(callCtx, self.cli.hello(sidecar.DaemonModeControl), nil)
			if err != nil {
				return false, err
			}
			client = connected
		}
		reply := &sidecar.HarnessCompactReply{}
		if err := client.Call(callCtx, sidecar.HarnessDaemonMethodCompact, params, self.person, reply); err != nil {
			return false, err
		}
		params.Compaction, params.Instructions, params.WaitMs = &reply.Compaction, "", self.cli.settings.HarnessEventsWait.Milliseconds()
		return reply.Done, nil
	}
	end := func() {
		if client != nil {
			client.Close()
		}
	}
	// begun before the next line is read, so a prompt typed after it goes after it
	done, err := ask()
	if done || err != nil {
		end()
		return err
	}
	compacted := make(chan error, 1)
	self.compacted = compacted
	self.notice("Working on the summary. /abort stops it.")
	go func() {
		defer end()
		for !done && err == nil {
			done, err = ask()
		}
		compacted <- err
	}()
	return nil
}

// The end of /compact's summary: the person is told what kept it from the conversation.
func (self *urHarnessView) endCompact(err error) {
	self.compacted = nil
	if err != nil {
		self.notice(err.Error())
	}
}

// A stop that ended a person's summary starts nothing, so no run settles for a prompt that was typed while it worked: it
// waits for the next one, and the end of input doesn't wait for its answer.
func (self *urHarnessView) stoppedCompact(event *sidecar.HarnessEvent) {
	reason, aborted := "", false
	event.Decode("reason", &reason)
	event.Decode("aborted", &aborted)
	if !aborted || reason != sidecar.HarnessCompactionManual {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.promptedAfter < event.Seq {
			self.prompted = false
		}
	}()
	select {
	case self.settled <- struct{}{}:
	default:
	}
}
