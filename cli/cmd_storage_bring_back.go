// ur storage import <dir> (sidecar's storage_bring_back.go): an export or a takeout comes back into the network's storage, whole or
// in parts. Nothing there is overwritten: what is missing or differs is brought, and two things of one name both stay.
//
//	check    the folder, a .zip or a .tar is read whole and compared with what is here; this changes nothing
//	words    an export of another storage opens with the 12 words of its time
//	choose   what isn't here is listed with a number each, and the person types which
//	bring    the daemon brings it, also after ur ended: the same command shows how far it is
//
// ur storage import --copy takes the full copy on this device in place of files, where that has what the storage doesn't.
// ur storage import --give-up lets go of what was picked, or of the storage that an earlier import brought beside this one.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

var errUrStorageBringBackBusy = errors.New("this device's storage is moving, or isn't open: bring files back after that")

type urStorageBringBack struct {
	cli     *urCli
	network string
	teller  urStorageTeller
}

func (self *urStorageBringBack) page(ctx context.Context) (*sidecar.StorageBringBackPage, error) {
	return readUrStoragePage[sidecar.StorageBringBackPage](ctx, self.cli, sidecar.DaemonMethodStorageBringBackPage, self.network)
}

// One act that the person said yes to on the terminal. Opening with the words lasts as long as another device takes to answer.
func (self *urStorageBringBack) act(ctx context.Context, act sidecar.StorageBringBackAct) error {
	reply := &sidecar.DaemonStoragePageReply{}
	return urStoragePageDone(reply, self.cli.awaitDaemon(ctx, sidecar.DaemonMethodStorageBringBackAct,
		&sidecar.DaemonStorageBringBackActParams{Network: self.network, StorageBringBackAct: act}, true, reply))
}

// See the file header.
func runUrStorageImport(ctx context.Context, cli *urCli, network string, dir string) error {
	absolute, err := urStorageAbsoluteDir(dir)
	if err != nil {
		return err
	}
	return runUrStorageImportOf(ctx, cli, network, "the files in "+absolute, "these files are never changed or deleted",
		sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActCheck, Dir: absolute})
}

// ur storage import --copy: see the file header.
func runUrStorageImportCopy(ctx context.Context, cli *urCli, network string) error {
	page, err := (&urStorageBringBack{cli: cli, network: network}).page(ctx)
	if err != nil {
		return err
	}
	if !page.CanPickCopy {
		return errors.New("this device has no full copy with changes that your network's storage doesn't have")
	}
	return runUrStorageImportOf(ctx, cli, network, "the full copy on this device", "the copy stays as it is",
		sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActCheckCopy})
}

func runUrStorageImportOf(ctx context.Context, cli *urCli, network string, what string, stays string, act sidecar.StorageBringBackAct) error {
	back := &urStorageBringBack{cli: cli, network: network, teller: urStorageTeller{cli: cli}}
	page, err := back.page(ctx)
	if err != nil {
		return err
	}
	switch page.Stage {
	case sidecar.StorageBringBackBusy:
		return errUrStorageBringBackBusy
	case sidecar.StorageBringBackBringing:
		cli.printf("files are coming back already\n")
		return back.follow(ctx)
	}
	question := fmt.Sprintf("Compare %s with your network's storage? Nothing changes until you choose what comes back, and %s.", what, stays)
	if page.Stage != sidecar.StorageBringBackPick && page.Stage != sidecar.StorageBringBackDone {
		question = "This lets go of the files that were picked before. " + question
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	if err := back.act(ctx, act); err != nil {
		return err
	}
	return back.goOn(ctx)
}

// From what was picked to its end, each step as the page has it.
func (self *urStorageBringBack) goOn(ctx context.Context) error {
	for {
		page, err := self.page(ctx)
		if err != nil {
			return err
		}
		switch page.Stage {
		case sidecar.StorageBringBackChecking:
			self.teller.progress("reading the files", page.Progress, page.HolderName)
		case sidecar.StorageBringBackComparing:
			if page.Error != sidecar.StorageBringBackErrorNone {
				return urStorageBringBackError(page.Error)
			}
			self.teller.progress("comparing them with your storage", page.Progress, page.HolderName)
		case sidecar.StorageBringBackWords, sidecar.StorageBringBackLetIn:
			if done, err := self.open(ctx, page); done || err != nil {
				return err
			}
		case sidecar.StorageBringBackChoose:
			if done, err := self.choose(ctx, page); done || err != nil {
				return err
			}
		case sidecar.StorageBringBackBringing, sidecar.StorageBringBackDone:
			return self.follow(ctx)
		case sidecar.StorageBringBackBusy:
			return errUrStorageBringBackBusy
		default:
			// nothing is picked any more, and the page says why
			return urStorageBringBackError(page.Error)
		}
		if err := urStorageSleep(ctx, self.cli.settings.StorageExportPollInterval); err != nil {
			return err
		}
	}
}

// Asks for the 12 words of the export, or says from when they open it: true where there is nothing to do now.
func (self *urStorageBringBack) open(ctx context.Context, page *sidecar.StorageBringBackPage) (bool, error) {
	if page.Stage == sidecar.StorageBringBackLetIn && time.Now().Before(time.UnixMilli(page.AdmitsAtMs)) {
		self.cli.printf("The words are right. You can open it from %s: run ur storage import --go-on then.\n", urStorageRestoreTime(page.AdmitsAtMs))
		return true, nil
	}
	if page.Error != sidecar.StorageBringBackErrorNone {
		self.cli.printf("%s\n", urStorageBringBackError(page.Error))
	}
	self.cli.printf("Enter the 12 recovery words you had when it was made.\n")
	words, err := readRecoveryCodeFromTty(self.cli)
	if err != nil {
		return false, err
	}
	defer clear(words)
	return false, self.act(ctx, sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActOpen, Words: strings.Fields(string(words))})
}

// Lists what the files hold and has the person say what comes back: true where nothing does.
func (self *urStorageBringBack) choose(ctx context.Context, page *sidecar.StorageBringBackPage) (bool, error) {
	made := "Made on " + urStorageRestoreTime(page.MadeAtMs)
	if device := urSearchSafe(page.DeviceName); device != "" {
		made += " on " + device
	}
	self.cli.printf("%s.\n", made)
	if 0 < page.UnknownCount {
		self.cli.printf("%d things were made by a newer version and stay out. Update ur to bring them back.\n", page.UnknownCount)
	}
	for _, line := range urStorageLeftOutLines("The storage's disk didn't give %s when the export was made, so it doesn't have them:", page.LeftOutCount, page.LeftOut) {
		self.cli.printf("%s\n", line)
	}
	open := []*sidecar.StorageBringBackPart{}
	for _, part := range page.Parts {
		number := "   -"
		if part.CanChoose {
			open = append(open, part)
			number = fmt.Sprintf("%4d", len(open))
		}
		self.cli.printf("%s  %s\n", number, urStorageBringBackLine(part))
	}
	if len(open) == 0 {
		self.cli.printf("All of it that can come back is in your storage already.\n")
		return true, self.act(ctx, sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActGiveUp})
	}
	line, err := readUrStorageLine(self.cli, "Which come back? Type their numbers, or all, or Enter to stop:")
	if err != nil {
		return false, err
	}
	chosen, err := urStorageBringBackChosen(open, line)
	if err != nil {
		return false, err
	}
	if len(chosen) == 0 {
		self.cli.printf("nothing changed. The files stay picked: ur storage import --go-on goes on, and --give-up lets go of them\n")
		return true, nil
	}
	left := []string{}
	for _, part := range open {
		if !slices.Contains(chosen, part.Key) {
			left = append(left, part.Key)
		}
	}
	if 0 < len(left) {
		if err := self.act(ctx, sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActChoose, Keys: left}); err != nil {
			return false, err
		}
	}
	if err := self.act(ctx, sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActChoose, Keys: chosen, On: true}); err != nil {
		return false, err
	}
	if page, err = self.page(ctx); err != nil {
		return false, err
	}
	if 0 <= page.FreeByteCount && page.FreeByteCount < page.NeedByteCount {
		return false, fmt.Errorf("that needs %s where your storage is, and %s are free: choose less, or make room",
			urStorageSizeText(page.NeedByteCount), urStorageSizeText(page.FreeByteCount))
	}
	return false, self.act(ctx, sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActBring})
}

// The keys that line names: numbers as listed, or all, which leaves out what was deleted for good since then. None for "".
func urStorageBringBackChosen(open []*sidecar.StorageBringBackPart, line string) ([]string, error) {
	keys := []string{}
	if strings.EqualFold(line, "all") {
		for _, part := range open {
			if part.State != sidecar.StorageBringBackErased {
				keys = append(keys, part.Key)
			}
		}
		if len(keys) == 0 {
			return nil, errors.New("all of these were deleted for good since then: name the ones you want by their numbers")
		}
		return keys, nil
	}
	for _, word := range strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
		number, err := strconv.Atoi(word)
		if err != nil || number < 1 || len(open) < number {
			return nil, fmt.Errorf("%q is none of the numbers: nothing changed", word)
		}
		if key := open[number-1].Key; !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// "notes  3 files differ, 1.2 MiB, comes in as notes (export)".
func urStorageBringBackLine(part *sidecar.StorageBringBackPart) string {
	line := urStorageBroughtName(part.Kind, part.Name) + "  "
	switch part.State {
	case sidecar.StorageBringBackMissing:
		line += "not in your storage"
	case sidecar.StorageBringBackDiffers:
		line += fmt.Sprintf("%d files differ", part.Count)
	case sidecar.StorageBringBackSame:
		line += "already in your storage"
	case sidecar.StorageBringBackErased:
		line += "deleted for good since then"
	default:
		line += "you can't open it"
	}
	if part.CanChoose && 0 < part.ByteCount {
		line += ", " + urStorageSizeText(part.ByteCount)
	}
	switch part.Stayed {
	case sidecar.StorageStaysNewReaders, sidecar.StorageStaysGit, sidecar.StorageStaysGitFile:
		return line + ". " + urStorageStaysText(part.Stayed)
	}
	if as := urSearchSafe(part.As); as != "" {
		line += ", comes in as " + as
	}
	return line
}

// Says how far it is until it ends, then what stayed out.
func (self *urStorageBringBack) follow(ctx context.Context) error {
	for {
		page, err := self.page(ctx)
		if err != nil {
			return err
		}
		switch page.Stage {
		case sidecar.StorageBringBackBringing:
			if page.Error != sidecar.StorageBringBackErrorNone {
				return urStorageBringBackError(page.Error)
			}
			self.teller.progress("bringing files back", page.Progress, page.HolderName)
		case sidecar.StorageBringBackDone:
			stayed := 0
			for _, part := range page.Parts {
				if part.Stayed != "" {
					self.cli.printf("%s stays out. %s\n", urStorageBroughtName(part.Kind, part.Name), urStorageStaysText(part.Stayed))
					stayed += 1
				}
			}
			if stayed == 0 {
				self.cli.printf("the files are back\n")
			} else {
				self.cli.printf("the rest is back\n")
			}
			return self.act(ctx, sidecar.StorageBringBackAct{Act: sidecar.StorageBringBackActSeen})
		default:
			return urStorageBringBackError(page.Error)
		}
		if err := urStorageSleep(ctx, self.cli.settings.StorageExportPollInterval); err != nil {
			return err
		}
	}
}

// ur storage import --go-on: what was picked goes on where it stands.
func runUrStorageImportGoOn(ctx context.Context, cli *urCli, network string) error {
	back := &urStorageBringBack{cli: cli, network: network, teller: urStorageTeller{cli: cli}}
	page, err := back.page(ctx)
	if err != nil {
		return err
	}
	if page.Stage == sidecar.StorageBringBackPick {
		return errors.New("no files are picked: ur storage import <dir> picks an export or a takeout")
	}
	return back.goOn(ctx)
}

// Whether files are picked, which --give-up then lets go of. The storage that an earlier import brought beside this one is
// storage.import's own (runUrStorageGiveUp).
func urStorageBringBackPicked(ctx context.Context, cli *urCli, network string) (bool, error) {
	page, err := readUrStoragePage[sidecar.StorageBringBackPage](ctx, cli, sidecar.DaemonMethodStorageBringBackPage, network)
	if err != nil {
		return false, err
	}
	return page.Stage != sidecar.StorageBringBackPick && page.Stage != sidecar.StorageBringBackBusy, nil
}

// Why a step did nothing (StorageBringBackPage.Error).
func urStorageBringBackError(problem string) error {
	switch problem {
	case sidecar.StorageBringBackErrorNone:
		return errors.New("the files were let go of: nothing changed")
	case sidecar.StorageBringBackErrorFiles:
		return errors.New("this isn't an export or a takeout, or files are missing")
	case sidecar.StorageBringBackErrorFolder:
		return errors.New("the files can't be read: check the folder and run this again")
	case sidecar.StorageBringBackErrorNetwork:
		return errors.New("this is another network's export")
	case sidecar.StorageBringBackErrorWords:
		return errors.New("these words don't open it")
	case sidecar.StorageBringBackErrorRoom:
		return errors.New("this device doesn't have enough room")
	case sidecar.StorageBringBackErrorRoomThere:
		return errors.New("your storage doesn't have enough room")
	case sidecar.StorageBringBackErrorRules:
		return errors.New("your network's rules don't allow it")
	}
	return errors.New("that didn't work: run it again")
}
