// The network's mail indexer on a cloud computer, as every member is told of it (DESIGN-COMPUTE §11.10; owner decisions
// 1491 and 1499): ur mail indexer, and the same lines in ur mail status and, shorter, in ur status. The notice says who
// can read the mail there. No line calls that computer genuine, checked or secure.

package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	urMailIndexerNoticeMethod = "mail.indexer_notice"
	// How long ur mail indexer waits for that computer to answer this device: 15 s.
	urMailIndexerAskTimeout = 15 * time.Second
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urMailIndexerNoticeMethods)
}

type urMailIndexerNoticeParams struct {
	Network string `json:"network,omitempty"`
	// Ask that computer first whether it is the one that was let in. The notice stands whatever it answers.
	Ask bool `json:"ask,omitempty"`
}

type urMailIndexerNoticeReply struct {
	// nil for a network that has none
	Notice *sidecar.EnclaveIndexerNotice `json:"notice,omitempty"`
}

type urMailIndexerNoticeTarget interface {
	mailIndexerNotice(ctx context.Context, call *sidecar.DaemonCall, params *urMailIndexerNoticeParams) (*sidecar.EnclaveIndexerNotice, error)
}

func (self *urDaemonNetwork) mailIndexerNotice(ctx context.Context, call *sidecar.DaemonCall, params *urMailIndexerNoticeParams) (*sidecar.EnclaveIndexerNotice, error) {
	running, err := self.enclaveNetwork(call, params.Network)
	if err != nil {
		return nil, err
	}
	if params.Ask {
		askCtx, cancel := context.WithTimeout(ctx, urMailIndexerAskTimeout)
		// no answer is what the notice says then
		_ = running.AskEnclaveIndexer(askCtx)
		cancel()
	}
	return running.EnclaveIndexerNotice(ctx)
}

func urMailIndexerNoticeMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	host, ok := target.(urMailIndexerNoticeTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{{
		Name: urMailIndexerNoticeMethod,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urMailIndexerNoticeParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			notice, err := host.mailIndexerNotice(ctx, call, params)
			if err != nil {
				return nil, err
			}
			return &urMailIndexerNoticeReply{Notice: notice}, nil
		},
	}}
}

// The notice as a person reads it at now.
func urMailIndexerNoticeLines(clock urMailClock, notice *sidecar.EnclaveIndexerNotice, now time.Time) []string {
	lines := []string{"a cloud computer receives this network's mail", notice.MailAccess}
	who := "it was set up"
	switch {
	case notice.Mine:
		who = "you set it up"
	case notice.SignerName != "":
		who = sidecar.HarnessSanitizeLine(notice.SignerName) + " set it up"
	}
	if notice.SignerDevice != "" {
		who += " on " + sidecar.HarnessSanitizeLine(notice.SignerDevice)
	}
	lines = append(lines, who+", "+clock.message(uint64(notice.Designated.UnixMilli())))
	switch {
	case notice.Receiving:
		lines = append(lines, "it receives everybody's new mail now")
	case now.Before(notice.ReadAt):
		lines = append(lines, "it receives everybody's new mail from "+clock.message(uint64(notice.ReadAt.UnixMilli())))
	}
	if notice.Answered.IsZero() {
		lines = append(lines, "it hasn't answered this device yet")
	} else {
		lines = append(lines, "it last answered this device "+clock.message(uint64(notice.Answered.UnixMilli())))
	}
	switch notice.SavedMail {
	case sidecar.EnclaveSavedMailShared:
		lines = append(lines, "you let it search your saved mail: ur mail indexer revoke ends that")
	case sidecar.EnclaveSavedMailNotShared:
		lines = append(lines, "it can search your saved mail only if you let it: ur mail indexer grant")
	}
	if notice.Restarted {
		device := sidecar.HarnessSanitizeLine(notice.StarterDevice)
		if device == "" {
			device = "device " + notice.StarterId.String()
		}
		lines = append(lines, fmt.Sprintf("%s started it on a new computer. If you don't know this device, remove it and stop the indexer", device))
	}
	return lines
}

// ur mail indexer: the whole notice, after asking that computer.
func runUrMailIndexerNotice(ctx context.Context, cli *urCli, network string) error {
	reply := &urMailIndexerNoticeReply{}
	if err := cli.callDaemon(ctx, urMailIndexerNoticeMethod, &urMailIndexerNoticeParams{Network: network, Ask: true}, false, reply); err != nil {
		return err
	}
	if reply.Notice == nil {
		cli.printf("no cloud computer receives this network's mail\n")
		return nil
	}
	for _, line := range urMailIndexerNoticeLines(cli.mailClock(ctx, network), reply.Notice, time.Now()) {
		cli.printf("%s\n", line)
	}
	return nil
}

// What ur mail status and ur status add of it: nothing where there is none, or where an older daemon can't say. A status
// waits for no other computer, so nobody is asked.
func urMailIndexerNoticeSection(ctx context.Context, cli *urCli, network string) []string {
	reply := &urMailIndexerNoticeReply{}
	if err := cli.callDaemon(ctx, urMailIndexerNoticeMethod, &urMailIndexerNoticeParams{Network: network}, false, reply); err != nil || reply.Notice == nil {
		return nil
	}
	return urMailIndexerNoticeLines(cli.mailClock(ctx, network), reply.Notice, time.Now())
}
