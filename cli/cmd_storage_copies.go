// ur storage copies (sidecar's storage_copies_wire.go, storage_take_over.go): the further devices that keep everything the network
// stores, for a network that keeps its own storage.
//
//	ur storage copies                       who keeps a copy, until when each has copied, and who could keep one
//	ur storage copies add [<device>]        a device keeps a full copy from now on, this one where none is named. `ur indexer add
//	                                        --copy` is the same for this device
//	ur storage copies remove [<device>]     it keeps none any more, and its copy is deleted there. One that has changes your
//	                                        network's storage doesn't have stays, until this is asked for on that device once more
//	ur storage copies use [<device>]        once the device that has the storage is lost: a copy takes its place. What the copy
//	                                        doesn't have is said by name before the question: it stays with the lost device
//
// A copy is never said to have everything: a line says until when it copied, and no more.

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// How long `use` waits for a copy's device to say what the copy doesn't have.
const urStorageCopyMissingWait = time.Minute

type urStorageCopies struct {
	cli     *urCli
	network string
	teller  urStorageTeller
}

func newUrStorageCopies(cli *urCli, network string) *urStorageCopies {
	return &urStorageCopies{cli: cli, network: network, teller: urStorageTeller{cli: cli}}
}

// See the file header.
func runUrStorageCopies(ctx context.Context, cli *urCli, network string, options docopt.Opts) error {
	copies, device := newUrStorageCopies(cli, network), urOptionString(options, "<device>")
	switch {
	case urOptionBool(options, "add"):
		return copies.add(ctx, device)
	case urOptionBool(options, "remove"):
		return copies.remove(ctx, device)
	case urOptionBool(options, "use"):
		return copies.use(ctx, device)
	}
	return copies.list(ctx)
}

func (self *urStorageCopies) page(ctx context.Context) (*sidecar.StorageCopies, error) {
	return readUrStoragePage[sidecar.StorageCopies](ctx, self.cli, sidecar.DaemonMethodStorageCopiesPage, self.network)
}

// One act that the person said yes to on the terminal; the network's rules can ask for their presence key on top.
func (self *urStorageCopies) act(ctx context.Context, act sidecar.StorageCopiesAct) error {
	reply := &sidecar.DaemonStoragePageReply{}
	return urStoragePageDone(reply, self.cli.callDaemonPresence(ctx, sidecar.DaemonMethodStorageCopiesAct,
		&sidecar.DaemonStorageCopiesActParams{Network: self.network, StorageCopiesAct: act}, reply))
}

// A device's name, else its id.
func urStorageCopyName(copy *sidecar.StorageCopy) string {
	if copy.ThisDevice {
		return "this device"
	}
	return urLastingDevice(copy.Name, &copy.SidecarId)
}

func urStorageCopiesHolder(page *sidecar.StorageCopies) string {
	if page.HolderThis {
		return "this device"
	}
	if name := urLastingDevice(page.HolderName, page.HolderId); name != "" {
		return name
	}
	return "the device that keeps it"
}

// The row that device names by its name or the start of its id, or this device's for "".
func urStorageCopyOf(rows []*sidecar.StorageCopy, device string) (*sidecar.StorageCopy, error) {
	found := []*sidecar.StorageCopy{}
	for _, row := range rows {
		if device == "" && row.ThisDevice ||
			device != "" && (strings.EqualFold(row.Name, device) || strings.HasPrefix(row.SidecarId.String(), strings.ToLower(device))) {
			found = append(found, row)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case 1 < len(found):
		return nil, fmt.Errorf("%q names more than one device: use its id, as ur storage copies lists it", device)
	case device == "":
		return nil, errors.New("this device can't be meant here: name one, as ur storage copies lists it")
	}
	return nil, fmt.Errorf("no such device: %q. ur storage copies lists them", device)
}

// ur storage copies.
func (self *urStorageCopies) list(ctx context.Context) error {
	page, err := self.page(ctx)
	if err != nil {
		return err
	}
	if !page.Offered {
		self.cli.printf("This network doesn't keep its own storage, so there is nothing to copy.\n")
		return nil
	}
	self.cli.printf("Your network's storage is on %s.\n", urStorageCopiesHolder(page))
	for _, line := range urStorageCopiesTakeOverLines(page) {
		self.cli.printf("%s\n", line)
	}
	if page.TakeOver == sidecar.StorageTakeOverNone {
		switch {
		case page.HolderLocked:
			for _, line := range urStorageCopiesLockedLines(page) {
				self.cli.printf("%s\n", line)
			}
		case page.HolderRemoved:
			self.cli.printf("It is no longer in your network. A full copy can take its place: ur storage copies use <device>\n")
		case page.AwaySinceMs != 0:
			self.cli.printf("It hasn't been online since %s. If it is lost, a full copy can take its place: ur storage copies use <device>\n", urStorageRestoreTime(page.AwaySinceMs))
		}
	}
	kept, others := []*sidecar.StorageCopy{}, []*sidecar.StorageCopy{}
	for _, row := range page.Copies {
		if row.State == sidecar.StorageCopyLeft {
			self.cli.printf("%s  %s  %s\n", row.SidecarId, urStorageCopyName(row), urStorageCopyStateText(row))
			continue
		}
		if row.State != sidecar.StorageCopyNone {
			kept = append(kept, row)
		} else if row.CanAdd {
			others = append(others, row)
		}
	}
	if len(kept) == 0 {
		self.cli.printf("Your files are on one device only.\n")
	} else {
		self.cli.printf("Full copies:\n")
	}
	for _, row := range kept {
		self.cli.printf("  %s  %s  %s\n", row.SidecarId, urStorageCopyName(row), urStorageCopyStateText(row))
		for _, line := range urStorageCopyUnreadLines(page, row) {
			self.cli.printf("    %s\n", line)
		}
	}
	if 0 < len(others) {
		self.cli.printf("These could keep one: ur storage copies add <device>\n")
		for _, row := range others {
			self.cli.printf("  %s  %s\n", row.SidecarId, urStorageCopyName(row))
		}
	}
	return nil
}

// Where a copy stands.
func urStorageCopyStateText(row *sidecar.StorageCopy) string {
	text := ""
	switch row.State {
	case sidecar.StorageCopyAsked:
		text = "starts when it is online"
	case sidecar.StorageCopyCopying:
		text = fmt.Sprintf("copying, %s of %s", urStorageSizeText(row.DoneByteCount), urStorageSizeText(row.ByteCount))
	case sidecar.StorageCopyCurrent, sidecar.StorageCopyPartial:
		text = "copied until " + urStorageRestoreTime(row.CurrentAtMs)
	case sidecar.StorageCopyBehind:
		text = "catching up. Copied until " + urStorageRestoreTime(row.CurrentAtMs)
	case sidecar.StorageCopyFull:
		text = "no room left on it"
	case sidecar.StorageCopyDamaged:
		text = "part of it is damaged and is copied again"
	case sidecar.StorageCopyAhead:
		text = "holds changes that the storage in use doesn't have, so it stays as it is"
	case sidecar.StorageCopyLeaving:
		text = "being deleted"
	case sidecar.StorageCopyLeft:
		text = "has your storage from before it moved"
	}
	if 0 < row.UnreadCount {
		text += fmt.Sprintf(". %s copied, since it can't read them", urStorageReposText(row.UnreadCount, "isn't", "aren't"))
	}
	return text
}

// What the copy of row may lack, since the disk that has the storage didn't give it when the copy was made; none for nothing.
func urStorageCopyUnreadLines(page *sidecar.StorageCopies, row *sidecar.StorageCopy) []string {
	said := "the disk of " + strings.ReplaceAll(urStorageCopiesHolder(page), "%", "%%") + " doesn't give %s any more, so this copy may not have them:"
	return urStorageLeftOutLines(said, row.HolderUnreadCount, row.HolderUnread)
}

// That the storage's enclave may only be locked, and what helps.
func urStorageCopiesLockedLines(page *sidecar.StorageCopies) []string {
	return []string{
		urStorageCopiesHolder(page) + " may only be locked, with everything on it. Unlock it: ur storage unlock",
		"If it's gone for good, delete it on the device that made it, and use the copy there: ur storage copies use <device>",
	}
}

// "1 repository isn't", "3 repositories aren't".
func urStorageReposText(count int64, one string, other string) string {
	if count == 1 {
		return "1 repository " + one
	}
	return fmt.Sprintf("%d repositories %s", count, other)
}

// How taking the holder's place goes, none where nothing does.
func urStorageCopiesTakeOverLines(page *sidecar.StorageCopies) []string {
	name := ""
	for _, row := range page.Copies {
		if page.TakeOverId != nil && row.SidecarId == *page.TakeOverId {
			name = urStorageCopyName(row)
		}
	}
	if name == "" {
		name = urStorageCopiesHolder(page)
	}
	switch page.TakeOver {
	case sidecar.StorageTakeOverRunning:
		return []string{name + " is taking over your storage."}
	case sidecar.StorageTakeOverWaits:
		old := urStorageCopiesOld(page)
		return []string{name + " took it over.", old + " still has access to your network. Remove it so that it can't bring old files back: ur storage copies use"}
	}
	return nil
}

func urStorageCopiesOld(page *sidecar.StorageCopies) string {
	if old := urSearchSafe(page.TakeOverOldName); old != "" {
		return old
	}
	return "the lost device"
}

// ur storage copies add, and ur indexer add --copy for this device.
func (self *urStorageCopies) add(ctx context.Context, device string) error {
	row, err := self.row(ctx, device)
	if err != nil {
		return err
	}
	if !row.CanAdd {
		if row.State != sidecar.StorageCopyNone {
			self.cli.printf("%s keeps a full copy already: %s\n", urStorageCopyName(row), urStorageCopyStateText(row))
			return nil
		}
		return errors.New("only an Owner's own device sets who keeps a full copy, on a computer that can hold one")
	}
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Keep a full copy of your network's storage on %s? It takes as much room there as the storage does.", urStorageCopyName(row)))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	if err := self.act(ctx, sidecar.StorageCopiesAct{Act: sidecar.StorageCopiesActAdd, SidecarId: &row.SidecarId}); err != nil {
		return err
	}
	if row.ThisDevice {
		// it goes on after the next login: the daemon's unit, installed if absent (CORE-M2-09)
		if _, err := installDaemonUnitIfAbsent(ctx, self.cli); err != nil {
			return fmt.Errorf("this device keeps a copy, and the daemon's unit did not install: %w", err)
		}
	}
	self.cli.printf("%s keeps a full copy from now on. ur storage copies says how far it is\n", urStorageCopyName(row))
	return nil
}

// ur storage copies remove, and ur indexer rm --copy for this device.
func (self *urStorageCopies) remove(ctx context.Context, device string) error {
	row, err := self.row(ctx, device)
	if err != nil {
		return err
	}
	if !row.CanRemove {
		if row.CanDelete {
			return self.delete(ctx, row)
		}
		if row.State == sidecar.StorageCopyNone {
			self.cli.printf("%s keeps no full copy\n", urStorageCopyName(row))
			return nil
		}
		return errors.New("that copy can't be removed from here now: ur storage copies says how it stands")
	}
	question, done := "Remove the copy on %s? Your files stay in your network's storage.", "the copy on %s is deleted there\n"
	if row.State == sidecar.StorageCopyAhead {
		// nothing deletes a copy that has more than the storage in use (storage_copy_ahead.go)
		question = "End the full copy on %s? It has changes that your network's storage doesn't have, so it isn't deleted."
		done = "%s copies no more, and what it has stays there. ur storage copies remove on that device deletes it too\n"
	}
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf(question, urStorageCopyName(row)))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	if err := self.act(ctx, sidecar.StorageCopiesAct{Act: sidecar.StorageCopiesActRemove, SidecarId: &row.SidecarId}); err != nil {
		return err
	}
	self.cli.printf(done, urStorageCopyName(row))
	return nil
}

// Deletes this device's copy, which nobody names any more and which has what the network's storage doesn't.
func (self *urStorageCopies) delete(ctx context.Context, row *sidecar.StorageCopy) error {
	from := ""
	if row.CurrentAtMs != 0 {
		from = fmt.Sprintf(" from %s", urStorageRestoreTime(row.CurrentAtMs))
	}
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Delete the copy%s on this device? It has changes that your network's storage doesn't have. "+
		"They may be nowhere else, and nobody can bring them back.", from))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	if err := self.act(ctx, sidecar.StorageCopiesAct{Act: sidecar.StorageCopiesActDelete, SidecarId: &row.SidecarId}); err != nil {
		return err
	}
	self.cli.printf("the copy on this device is deleted\n")
	return nil
}

func (self *urStorageCopies) row(ctx context.Context, device string) (*sidecar.StorageCopy, error) {
	page, err := self.page(ctx)
	if err != nil {
		return nil, err
	}
	if !page.Offered {
		return nil, errors.New("this network doesn't keep its own storage, so there is nothing to copy")
	}
	return urStorageCopyOf(page.Copies, device)
}

// ur storage copies use: what the copy doesn't have, then the person's yes to exactly that, then how the taking over goes. Where it
// ended and the lost device still stands, its removal.
func (self *urStorageCopies) use(ctx context.Context, device string) error {
	page, err := self.page(ctx)
	if err != nil {
		return err
	}
	switch page.TakeOver {
	case sidecar.StorageTakeOverWaits:
		return self.removeLost(ctx, page)
	case sidecar.StorageTakeOverRunning:
		return self.follow(ctx)
	}
	usable := slices.DeleteFunc(slices.Clone(page.Copies), func(row *sidecar.StorageCopy) bool { return !row.CanTakeOver })
	if len(usable) == 0 {
		if page.HolderLocked {
			return errors.New(strings.Join(urStorageCopiesLockedLines(page), "\n"))
		}
		if !page.HolderRemoved && page.AwaySinceMs == 0 {
			return fmt.Errorf("%s keeps your network's storage and answers, so no copy takes its place", urStorageCopiesHolder(page))
		}
		return errors.New("no full copy can take its place now: ur storage copies lists them, and an Owner's own device does this")
	}
	var row *sidecar.StorageCopy
	if device == "" && len(usable) == 1 {
		row = usable[0]
	} else if row, err = urStorageCopyOf(usable, device); err != nil {
		return err
	}
	if page, row, err = self.awaitMissing(ctx, page, row); err != nil {
		return err
	}
	old := urStorageCopiesHolder(page)
	self.cli.printf("%s keeps your network's storage from now on, and %s loses its access to your network.\n", urStorageCopyName(row), old)
	self.signsOut(page)
	if 0 < row.CurrentAtMs {
		self.cli.printf("The copy is from %s. What was saved only on %s after that isn't in it and stays on that device.\n", urStorageRestoreTime(row.CurrentAtMs), old)
	} else {
		self.cli.printf("This copy was never finished. What it doesn't have stays on %s.\n", old)
	}
	for _, line := range urStorageCopyUnreadLines(page, row) {
		self.cli.printf("%s\n", line)
	}
	if 0 < row.MissingCount {
		if row.MissingCount == 1 {
			self.cli.printf("1 repository isn't whole in this copy. What is missing stays on %s:\n", old)
		} else {
			self.cli.printf("%d repositories aren't whole in this copy. What is missing stays on %s:\n", row.MissingCount, old)
		}
		for _, name := range row.MissingNames {
			self.cli.printf("  %s\n", urSearchSafe(name))
		}
		if more := row.MissingCount - int64(len(row.MissingNames)); 0 < more {
			self.cli.printf("  %d more without a name here\n", more)
		}
	}
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Use the copy on %s?", urStorageCopyName(row)))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("nothing changed\n")
		return nil
	}
	// the mark names what was shown: with anything else missing by now, nothing is taken over
	return self.cli.withUrStorageOtherHolder(ctx, self.network, func() error {
		if err := self.act(ctx, sidecar.StorageCopiesAct{Act: sidecar.StorageCopiesActTakeOver, SidecarId: &row.SidecarId, MissingMark: row.MissingMark}); err != nil {
			return err
		}
		return self.follow(ctx)
	})
}

// Says what the lost device's removal does to its app, where it does something.
func (self *urStorageCopies) signsOut(page *sidecar.StorageCopies) {
	if words := urSignOutWords(page.OldSignOut); words != "" {
		self.cli.printf("%s\n", words)
	}
}

// The page and row once it is known what the copy doesn't have.
func (self *urStorageCopies) awaitMissing(ctx context.Context, page *sidecar.StorageCopies, row *sidecar.StorageCopy) (*sidecar.StorageCopies, *sidecar.StorageCopy, error) {
	until := time.Now().Add(urStorageCopyMissingWait)
	for !row.MissingKnown || row.MissingMark == "" {
		self.teller.tell("checking what this copy doesn't have")
		if !time.Now().Before(until) {
			return nil, nil, fmt.Errorf("what that copy doesn't have isn't known: open Sidecar on %s and run this again", urStorageCopyName(row))
		}
		if err := urStorageSleep(ctx, max(self.cli.settings.StorageExportPollInterval, 10*time.Millisecond)); err != nil {
			return nil, nil, err
		}
		var err error
		if page, err = self.page(ctx); err != nil {
			return nil, nil, err
		}
		index := slices.IndexFunc(page.Copies, func(other *sidecar.StorageCopy) bool { return other.SidecarId == row.SidecarId && other.CanTakeOver })
		if index < 0 {
			return nil, nil, errors.New("that copy can't take its place any more: ur storage copies says how it stands")
		}
		row = page.Copies[index]
	}
	return page, row, nil
}

// Says how the taking over goes until it ends. It goes on after ur ended too.
func (self *urStorageCopies) follow(ctx context.Context) error {
	for {
		page, err := self.page(ctx)
		if err != nil {
			return err
		}
		switch page.TakeOver {
		case sidecar.StorageTakeOverRunning:
			self.teller.progress(strings.TrimSuffix(urStorageCopiesTakeOverLines(page)[0], "."), page.Progress, page.HolderName)
		case sidecar.StorageTakeOverWaits:
			return self.removeLost(ctx, page)
		case sidecar.StorageTakeOverDone:
			self.cli.printf("Your network's storage is on %s now.\n", urStorageCopiesHolder(page))
			return nil
		default:
			if page.OtherHolderId != nil {
				// our servers answered later
				return errUrStorageOtherHolder
			}
			return errors.New("the copy didn't take its place, and nothing changed: ur storage copies says how it stands")
		}
		if err := urStorageSleep(ctx, self.cli.settings.StorageExportPollInterval); err != nil {
			return err
		}
	}
}

// The copy has the storage, and the lost device goes once the person confirms it.
func (self *urStorageCopies) removeLost(ctx context.Context, page *sidecar.StorageCopies) error {
	if page.TakeOverId == nil {
		return errors.New("nothing waits to be removed")
	}
	old := urStorageCopiesOld(page)
	self.cli.printf("Your network's storage is on %s now. %s still has access to your network.\n", urStorageCopiesHolder(page), old)
	self.signsOut(page)
	confirmed, err := confirmOnTty(self.cli, fmt.Sprintf("Remove %s from your network, so that it can't bring old files back?", old))
	if err != nil {
		return err
	}
	if !confirmed {
		self.cli.printf("%s stays: ur storage copies use asks again\n", old)
		return nil
	}
	if err := self.act(ctx, sidecar.StorageCopiesAct{Act: sidecar.StorageCopiesActTakeOver, SidecarId: page.TakeOverId}); err != nil {
		return err
	}
	self.cli.printf("%s is removed\n", old)
	return nil
}
