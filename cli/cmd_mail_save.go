// ur mail save (§15.7): writes the files a message carries where the person says.
//
//	ur mail save <message> [<file>]... [--into=<folder>] [--network=<net>]
//	    every file, or those named by their name or by their number in the message, into the current folder or
//	    --into's. Prints the path of each
//
// The files come from outside. A name is the core's safe one, never a path. A file is never written over another: a name
// that is taken gets a number. Only the person may read a saved file, and nothing opens or runs it. Windows and macOS keep
// a mark on it that it came from the internet, as on one that an app saves, and warn before it opens. The daemon gives a
// file's bytes to a person alone, never under a harness (mail.read_file).

package cli

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const (
	// How long ur waits before it asks again for a file that is still being read.
	urMailSaveWaitTimeout = time.Second
	// The most names tried for one file: name, name (2) and so on.
	urMailSaveNameMaxCount = 100
)

var (
	errUrMailSaveNone      = errors.New("the message has no files")
	errUrMailSaveNameTaken = errors.New("too many files of that name are in the folder")
	errUrMailSaveCut       = errors.New("the file changed or ended early, so nothing of it is kept")
)

func runUrMailSave(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network, id := urOptionString(options, "--network"), urMailMessageId(options)
	into := urOptionString(options, "--into")
	if into == "" {
		into = "."
	}
	folder, err := os.OpenRoot(into)
	if err != nil {
		return err
	}
	defer folder.Close()
	reply := &urMailReadSentReply{}
	if err := cli.callDaemon(ctx, urMethodMailReadSent, &urMailMessageParams{Network: network, Id: id}, false, reply); err != nil {
		return err
	}
	if reply.Message == nil || len(reply.Message.Files) == 0 {
		return errUrMailSaveNone
	}
	names := urOptionStrings(options, "<file>")
	files, err := chooseUrMailFiles(reply.Message.Files, names)
	if err != nil {
		return err
	}
	for _, file := range files {
		saved, name, err := saveUrMailFile(ctx, cli, folder, &urMailReadFileParams{Network: network, Id: id, File: file.Number})
		if err != nil {
			return fmt.Errorf("%s: %w", sidecar.HarnessSanitizeLine(file.Name), err)
		}
		cli.printf("%s\n", sidecar.HarnessSanitizeLine(filepath.Join(into, name)))
		if err := cli.markFileFromInternet(filepath.Join(into, name)); err != nil {
			fmt.Fprintf(cli.stderr, "%s is saved, but this disk can't mark it as a file from the internet, so your system won't warn you when you open it.\n",
				sidecar.HarnessSanitizeLine(name))
		}
		switch {
		case saved.Runs:
			fmt.Fprintf(cli.stderr, "%s can run code when it is opened. Open it only if you expected it from this sender.\n", sidecar.HarnessSanitizeLine(name))
		case saved.Disagrees:
			fmt.Fprintf(cli.stderr, "%s is another kind of file than its name says: %s\n", sidecar.HarnessSanitizeLine(name), sidecar.HarnessSanitizeLine(saved.Content))
		}
	}
	if left := reply.Message.FileCount - len(reply.Message.Files); 0 < left && len(names) == 0 {
		fmt.Fprintf(cli.stderr, "%d more files are in the message: name one by its number, from %d on\n", left, len(reply.Message.Files)+1)
	}
	return nil
}

// The files that names say, each once and in the order asked; all of them for no name.
func chooseUrMailFiles(files []*sidecar.MailSentFile, names []string) ([]*sidecar.MailSentFile, error) {
	if len(names) == 0 {
		return files, nil
	}
	chosen, taken := []*sidecar.MailSentFile{}, map[int]bool{}
	for _, name := range names {
		found := []*sidecar.MailSentFile{}
		for _, file := range files {
			if file.Name == name {
				found = append(found, file)
			}
		}
		if number, err := strconv.Atoi(name); err == nil && 0 < number && len(found) == 0 {
			// one past those listed is still asked for: the daemon knows whether it is there
			found = append(found, &sidecar.MailSentFile{Number: number, Name: name})
		}
		switch {
		case len(found) == 0:
			listed := []string{}
			for _, file := range files {
				listed = append(listed, fmt.Sprintf("%d %s", file.Number, file.Name))
			}
			return nil, fmt.Errorf("the message has no file %q. It has: %s", sidecar.HarnessSanitizeLine(name), sidecar.HarnessSanitizeLine(strings.Join(listed, ", ")))
		case 1 < len(found):
			numbers := []string{}
			for _, file := range found {
				numbers = append(numbers, strconv.Itoa(file.Number))
			}
			return nil, fmt.Errorf("several files are named %q. Name one by its number: %s", sidecar.HarnessSanitizeLine(name), strings.Join(numbers, ", "))
		}
		if !taken[found[0].Number] {
			taken[found[0].Number] = true
			chosen = append(chosen, found[0])
		}
	}
	return chosen, nil
}

// Writes the file params name into folder, and answers what it is and the name it got. A file that did not come whole
// is taken away again.
func saveUrMailFile(ctx context.Context, cli *urCli, folder *os.Root, params *urMailReadFileParams) (*sidecar.MailSentFile, string, error) {
	part, err := readUrMailFilePart(ctx, cli, params)
	if err != nil {
		return nil, "", err
	}
	description := part.File
	out, name, err := createUrMailFile(folder, description.Name)
	if err != nil {
		return nil, "", err
	}
	err = func() error {
		for {
			if _, err := out.Write(part.Data); err != nil {
				return err
			}
			params.Offset += int64(len(part.Data))
			if params.Offset == description.ByteCount {
				return nil
			}
			if len(part.Data) == 0 || description.ByteCount < params.Offset {
				return errUrMailSaveCut
			}
			if part, err = readUrMailFilePart(ctx, cli, params); err != nil {
				return err
			}
			if part.File.ByteCount != description.ByteCount || part.Offset != params.Offset {
				return errUrMailSaveCut
			}
		}
	}()
	err = errors.Join(err, out.Close())
	if err != nil {
		return nil, "", errors.Join(err, folder.Remove(name))
	}
	return description, name, nil
}

// One part of a file, asked for until the daemon has read that far.
func readUrMailFilePart(ctx context.Context, cli *urCli, params *urMailReadFileParams) (*urMailReadFileReply, error) {
	for {
		part := &urMailReadFileReply{}
		if err := cli.callDaemon(ctx, urMethodMailReadFile, params, false, part); err != nil {
			return nil, err
		}
		if !part.Waiting {
			if part.File == nil {
				return nil, errUrMailSaveCut
			}
			return part, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(urMailSaveWaitTimeout):
		}
	}
}

// A new file in folder for name, which the sender chose: with a number before its ending where the name is taken.
func createUrMailFile(folder *os.Root, name string) (*os.File, string, error) {
	// the core cleans it, and a daemon of another build may not
	name = sidecar.HarnessSanitizeLine(name)
	if name == "" || strings.HasPrefix(name, ".") || strings.ContainsAny(name, `/\:`) || !filepath.IsLocal(name) {
		return nil, "", fmt.Errorf("no file can have the name %q", name)
	}
	ending := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ending)
	for i := 1; i <= urMailSaveNameMaxCount; i += 1 {
		if 1 < i {
			name = fmt.Sprintf("%s (%d)%s", stem, i, ending)
		}
		out, err := folder.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			return out, name, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", errUrMailSaveNameTaken
}
