// What `ur storage join`, `ur storage import` and `ur storage copies` say alike: what comes into the network's storage, how far it
// is, what it waits for and what stays (sidecar's storage_brought.go). Every sum, order and choice is the daemon's.

package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar"
)

// One page of the daemon's, by method.
func readUrStoragePage[T any](ctx context.Context, cli *urCli, method string, network string) (*T, error) {
	page := new(T)
	if err := cli.callDaemon(ctx, method, &sidecar.DaemonStoragePageParams{Network: network}, false, page); err != nil {
		return nil, err
	}
	return page, nil
}

// A page act's answer: its refusal, or nil where it was done.
func urStoragePageDone(reply *sidecar.DaemonStoragePageReply, err error) error {
	if err != nil {
		return err
	}
	if reply.Refusal != nil {
		return urStorageOtherHolderRefusal(reply.Refusal, urStorageRefusalError(reply.Refusal))
	}
	return nil
}

// The kinds with no name of their own, and their repositories' name for any other.
var urStorageBroughtWords = map[string]string{
	sidecar.StorageBroughtMail: "mail", sidecar.StorageBroughtAddresses: "mail addresses", sidecar.StorageBroughtVault: "logins, secrets and sessions",
	sidecar.StorageBroughtAgents: "agents", sidecar.StorageBroughtSettings: "device names",
}

// A thing by its name, else by what it is. A name is another device's text.
func urStorageBroughtName(kind string, name string) string {
	if name = urSearchSafe(name); name != "" {
		return name
	}
	if word := urStorageBroughtWords[kind]; word != "" {
		return word
	}
	return "a repository"
}

// "3 repositories, mail, logins, secrets and sessions, 1.2 GiB in all".
func urStorageBroughtText(parts []*sidecar.StorageBroughtPart, byteCount int64) string {
	words := []string{}
	for _, part := range parts {
		switch word := urStorageBroughtWords[part.Kind]; {
		case word != "":
			words = append(words, word)
		case part.Count == 1:
			words = append(words, "1 repository")
		default:
			words = append(words, fmt.Sprintf("%d repositories", part.Count))
		}
	}
	if len(words) == 0 {
		return ""
	}
	return fmt.Sprintf("%s, %s in all", strings.Join(words, ", "), urStorageSizeText(byteCount))
}

// Why a thing stays where it is, as a sentence.
func urStorageStaysText(reason string) string {
	switch reason {
	case sidecar.StorageStaysOtherMember:
		return "It's another person's. Their device brings it."
	case sidecar.StorageStaysNotAdmin:
		return "Only its admin can bring it."
	case sidecar.StorageStaysReaders:
		return "You left it here because of who could read it."
	case sidecar.StorageStaysNewReaders:
		return "It stays out so that nobody new can read it."
	case sidecar.StorageStaysRules:
		return "Your network's rules don't allow it."
	case sidecar.StorageStaysAccess:
		return "It says who may do what. Add it in your network's rules if you want it there."
	case sidecar.StorageStaysLeftOut:
		return "You left it out."
	case sidecar.StorageStaysUnfinished:
		return "Another device never finished it here."
	case sidecar.StorageStaysGit:
		return "This version can't bring its git history over yet. It stays where it is."
	case sidecar.StorageStaysGitFile:
		return "This version can't bring git history back yet. The git file stays in the export. You can open it with git clone."
	}
	return "It can't be combined with the one that's there."
}

// What the bringing waits for, "" for nothing. holder names the device that has the storage.
func urStorageBringWaitsText(waits string, holder string) string {
	switch waits {
	case sidecar.StorageBringWaitsNone:
		return ""
	case sidecar.StorageBringWaitsHolder:
		if holder = urSearchSafe(holder); holder == "" {
			return "it goes on when the storage can be reached"
		}
		return "it goes on when " + holder + " is online"
	case sidecar.StorageBringWaitsRoom:
		return "the storage is full: it goes on when there's room"
	case sidecar.StorageBringWaitsRoomHere:
		return "this device is full: it goes on when there's room"
	case sidecar.StorageBringWaitsApp:
		return "it goes on while the app is open"
	case sidecar.StorageBringWaitsUnmetered:
		return "it goes on over a connection that isn't metered"
	case sidecar.StorageBringWaitsReaders:
		return "it waits for your answer"
	}
	return "that didn't work: it's tried again"
}

// Prints a line about something under way once, until it changes.
type urStorageTeller struct {
	cli  *urCli
	said string
}

func (self *urStorageTeller) tell(line string) {
	if line != "" && line != self.said {
		self.cli.printf("%s\n", line)
		self.said = line
	}
}

// How far it is, and what it waits for.
func (self *urStorageTeller) progress(what string, progress sidecar.StorageBringProgress, holder string) {
	line := what
	if 0 < progress.ByteCount {
		line += fmt.Sprintf(": %s of %s", urStorageSizeText(progress.DoneByteCount), urStorageSizeText(progress.ByteCount))
	}
	if waits := urStorageBringWaitsText(progress.Waits, holder); waits != "" {
		line += "; " + waits
	}
	self.tell(line)
}

// A line that the person types, "" for none.
func readUrStorageLine(cli *urCli, question string) (string, error) {
	tty, err := cli.openTty()
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUrNoTty, err)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "%s ", question)
	line, err := tty.readLine()
	return strings.TrimSpace(line), err
}
