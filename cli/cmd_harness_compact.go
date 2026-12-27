package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// /compact: asks for one compaction and, where it takes longer than a call, for its end from the same session, since the
// daemon keeps its result for the session that asked. The person types on meanwhile, and is told why one failed.
func (self *urHarnessView) compact(ctx context.Context, agentId string, instructions string) error {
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
	go func() {
		defer end()
		for !done && err == nil {
			done, err = ask()
		}
		// a view the person left tells nothing; the daemon goes on without it
		if err != nil && ctx.Err() == nil {
			self.notice(err.Error())
		}
	}()
	return nil
}
