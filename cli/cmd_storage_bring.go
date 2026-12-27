// What this device kept of its own on its way into its network's storage, as ur storage join says it (cmd_storage_join.go).

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// How long ur waits after a join for what comes along to be listed. It comes along after that too.
const urStorageBringWait = time.Minute

type urStorageBring struct {
	cli     *urCli
	network string
	teller  urStorageTeller
	// the questions about readers that were answered, by the mark of the people they named: the page lists each until the daemon took
	// the answer
	answered map[sidecar.Id]string
}

func newUrStorageBring(cli *urCli, network string) *urStorageBring {
	return &urStorageBring{cli: cli, network: network, teller: urStorageTeller{cli: cli}, answered: map[sidecar.Id]string{}}
}

func (self *urStorageBring) page(ctx context.Context) (*sidecar.StorageJoinPage, error) {
	return readUrStoragePage[sidecar.StorageJoinPage](ctx, self.cli, sidecar.DaemonMethodStorageJoinPage, self.network)
}

// One act that the person said yes to on the terminal.
func (self *urStorageBring) act(ctx context.Context, act sidecar.StorageJoinAct) error {
	reply := &sidecar.DaemonStoragePageReply{}
	return urStoragePageDone(reply, self.cli.callDaemon(ctx, sidecar.DaemonMethodStorageJoinAct,
		&sidecar.DaemonStorageJoinActParams{Network: self.network, StorageJoinAct: act}, true, reply))
}

// Before a join: a question that was answered with no is asked anew only when the person says so. False where they don't.
func (self *urStorageBring) begin(ctx context.Context) (bool, error) {
	page, err := self.page(ctx)
	if err != nil || page.Stage != sidecar.StorageJoinPageDeclined {
		return err == nil, err
	}
	confirmed, err := confirmOnTty(self.cli, "You kept this device's own storage before, and your other devices don't show its files. Compare again and bring them in?")
	if err != nil {
		return false, err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return false, nil
	}
	return true, self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActAskAgain})
}

// The person's answer to the number of candidate's store. The page's act is the yes to the join and to all that comes along; a store
// that the page doesn't ask about, one of several, takes storage.join's.
func (self *urStorageBring) answer(ctx context.Context, page *sidecar.StorageJoinPage, candidate *urStorageJoinCandidate, yes bool) error {
	asks := page.Stage == sidecar.StorageJoinPageCompare && page.Number == candidate.SafetyNumber &&
		(page.HolderId == nil && candidate.Hosted || page.HolderId != nil && *page.HolderId == candidate.Holder)
	if asks {
		return self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActAnswer, Answer: &sidecar.StorageJoinAnswer{
			HolderId: page.HolderId, Number: page.Number, Yes: yes,
		}})
	}
	params := &urStorageJoinParams{Network: self.network, Holder: &candidate.Holder, Number: candidate.SafetyNumber}
	if !yes {
		params.Number, params.Decline = "", true
	}
	return self.cli.callDaemon(ctx, urMethodStorageJoin, params, true, &urStorageJoinReply{})
}

// Once the device uses the store: what it kept comes along, to its end. comes says that there is something, which can take a moment
// to be listed.
func (self *urStorageBring) follow(ctx context.Context, comes bool) error {
	until := time.Now().Add(urStorageBringWait)
	for {
		page, err := self.page(ctx)
		if err != nil {
			return err
		}
		switch page.Stage {
		case sidecar.StorageJoinPageAsk:
			if goesOn, err := self.ask(ctx, page); !goesOn || err != nil {
				return err
			}
		case sidecar.StorageJoinPageBringing:
			open := slices.DeleteFunc(slices.Clone(page.Readers), func(reader *sidecar.StorageBroughtReader) bool {
				return self.answered[reader.RepoId] == reader.Mark
			})
			if err := self.askReaders(ctx, open); err != nil {
				return err
			}
			comes = false
			self.teller.progress("bringing your files in", page.Progress, page.HolderName)
		case sidecar.StorageJoinPageDone:
			return self.done(ctx, page)
		default:
			if !comes {
				// nothing of its own waits
				return nil
			}
			if !time.Now().Before(until) {
				self.cli.printf("your files come along by themselves: ur storage join says how far they are\n")
				return nil
			}
			self.teller.tell("bringing your files in")
		}
		if err := urStorageSleep(ctx, max(self.cli.settings.StorageExportPollInterval, 10*time.Millisecond)); err != nil {
			return err
		}
	}
}

// Both devices knew each other, so nothing was compared, and the person says whether this device's files come in.
func (self *urStorageBring) ask(ctx context.Context, page *sidecar.StorageJoinPage) (bool, error) {
	where := "with URnetwork"
	if page.HolderKind != sidecar.StorageHolderHosted {
		where = "on " + urLastingDevice(page.HolderName, page.HolderId)
	}
	self.cli.printf("This device has files of its own. Your network's storage is %s.\n", where)
	if comes := urStorageBroughtText(page.Parts, page.ByteCount); comes != "" {
		self.cli.printf("Comes along: %s\n", comes)
	}
	for _, name := range page.Names {
		self.cli.printf("%s will be called %s.\n", urStorageBroughtName(name.Kind, name.Name), urSearchSafe(name.As))
	}
	confirmed, err := confirmOnTty(self.cli, "Bring them in, so that all your devices show them? Nothing is overwritten")
	if err != nil {
		return false, err
	}
	if err := self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActAnswer, Answer: &sidecar.StorageJoinAnswer{
		HolderId: page.HolderId, Number: page.Number, Yes: confirmed,
	}}); err != nil {
		return false, err
	}
	if !confirmed {
		self.cli.printf("This device keeps its own storage. Your other devices don't show its files.\n")
	}
	return confirmed, nil
}

// Who could read something there who can't here: each is the person's to say, and without a yes it stays on this device.
func (self *urStorageBring) askReaders(ctx context.Context, readers []*sidecar.StorageBroughtReader) error {
	for _, reader := range readers {
		people := []string{}
		for _, name := range reader.People {
			people = append(people, urSearchSafe(name))
		}
		who := strings.Join(people, ", ")
		if more := reader.PeopleCount - int64(len(people)); 0 < more {
			who = fmt.Sprintf("%s and %d more people", who, more)
		}
		allowed, err := askOnTty(self.cli, fmt.Sprintf("%s could read %s in your network's storage. They can't now. Let them read it? With no, it stays on this device",
			who, urStorageBroughtName(reader.Kind, reader.Name)))
		if errors.Is(err, errUrNoTty) {
			return fmt.Errorf("somebody could read %s in your network's storage who can't now. It waits for your answer: %w", urStorageBroughtName(reader.Kind, reader.Name), err)
		}
		if err != nil {
			return err
		}
		repoId := reader.RepoId
		if err := self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActReaders, RepoId: &repoId, Allow: allowed, ReadersMark: reader.Mark}); err != nil {
			return err
		}
		self.answered[repoId] = reader.Mark
	}
	return nil
}

// The end: the names that changed and what stays, which can be brought again.
func (self *urStorageBring) done(ctx context.Context, page *sidecar.StorageJoinPage) error {
	for _, name := range page.Names {
		self.cli.printf("%s is now called %s.\n", urStorageBroughtName(name.Kind, name.Name), urSearchSafe(name.As))
	}
	if !page.SomeStays {
		self.cli.printf("Everything is in your network's storage.\n")
		return self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActSeen})
	}
	again := false
	self.cli.printf("Stays on this device:\n")
	for _, stays := range page.Stays {
		self.cli.printf("  %s. %s\n", urStorageBroughtName(stays.Kind, stays.Name), urStorageStaysText(stays.Reason))
		again = again || stays.RepoId != nil
	}
	self.cli.printf("The rest is in your network's storage.\n")
	if err := self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActSeen}); err != nil || !again {
		return err
	}
	confirmed, err := confirmOnTty(self.cli, "Try to bring those too? You are asked again who may read them")
	if errors.Is(err, errUrNoTty) {
		return nil
	}
	if err != nil || !confirmed {
		return err
	}
	if err := self.act(ctx, sidecar.StorageJoinAct{Act: sidecar.StorageJoinActBring}); err != nil {
		return err
	}
	clear(self.answered)
	return self.follow(ctx, false)
}
