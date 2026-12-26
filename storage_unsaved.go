//go:build !sidecar_http && !ios_extension

// What a person does about the changes the store didn't take (evs_queue_kept.go; owner decision 1458), as an app's
// Storage page and `ur storage unsaved` do it: the list, a copy saved as a file, another try, and discarding one. Each
// act is the person's: an origin that isn't confirmed is refused, so no agent, hook or tool decides what becomes of what
// a person wrote.
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

// The client whose queue holds the changes, ErrSidecarNoIdentity before enrollment or while the store is locked.
func (self *Sidecar) unsavedClient() (*EvsClient, error) {
	client := self.EvsClient()
	if client == nil {
		return nil, ErrSidecarNoIdentity
	}
	return client, nil
}

// The changes the store didn't take, the first made first; none before enrollment.
func (self *Sidecar) UnsavedChanges() ([]*EvsQueueKept, error) {
	client, err := self.unsavedClient()
	if errors.Is(err, ErrSidecarNoIdentity) && self.enrolledNetworkId() == nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return client.QueueKept()
}

// Writes the content of the kept change queueId to out, for a page that hands it to the browser. The change stays listed.
func (self *Sidecar) SaveUnsavedChange(ctx context.Context, queueId Id, out io.Writer, origin SidecarActOrigin) (int64, error) {
	if origin != SidecarActConfirmed {
		return 0, ErrSidecarActRefused
	}
	client, err := self.unsavedClient()
	if err != nil {
		return 0, err
	}
	return client.QueueKeptContent(ctx, queueId, out)
}

// Saves the content of the kept change queueId as a new file in directory, beside whatever stands there, and answers its
// path. The change stays listed.
func (self *Sidecar) SaveUnsavedChangeIn(ctx context.Context, queueId Id, directory string, origin SidecarActOrigin) (string, error) {
	if origin != SidecarActConfirmed {
		return "", ErrSidecarActRefused
	}
	rows, err := self.UnsavedChanges()
	if err != nil {
		return "", err
	}
	index := slices.IndexFunc(rows, func(row *EvsQueueKept) bool { return row.QueueId == queueId })
	if index < 0 {
		return "", ErrEvsQueueKeptAbsent
	}
	if !rows[index].CanSave {
		return "", ErrEvsQueueKeptSave
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return "", err
	}
	defer root.Close()
	file, name, err := unsavedChangeFile(root, rows[index].FileName())
	if err != nil {
		return "", err
	}
	_, err = self.SaveUnsavedChange(ctx, queueId, file, origin)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return "", errors.Join(err, root.Remove(name))
	}
	return filepath.Join(directory, name), nil
}

// Tries the kept change queueId again. It never writes over a newer version: see evs_queue_kept.go's again row.
func (self *Sidecar) RetryUnsavedChange(ctx context.Context, queueId Id, origin SidecarActOrigin) (*EvsQueueKeptRetried, error) {
	if origin != SidecarActConfirmed {
		return nil, ErrSidecarActRefused
	}
	client, err := self.unsavedClient()
	if err != nil {
		return nil, err
	}
	deviceName := ""
	if identity := client.args.Identity(); identity != nil {
		deviceName = self.deviceNames()[identity.SidecarId]
	}
	return client.QueueKeptRetry(ctx, queueId, deviceName)
}

// Discards the kept change queueId, its content with it, for good.
func (self *Sidecar) DiscardUnsavedChange(queueId Id, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActRefused
	}
	client, err := self.unsavedClient()
	if err != nil {
		return err
	}
	return client.QueueKeptDiscard(queueId)
}

// The name of a copy saved as a file, which every system takes: the file's own, and for a message one that says so.
func (self *EvsQueueKept) FileName() string {
	if self.Kind != EvsQueueKeptFile {
		return "message.eml"
	}
	name := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, path.Base(self.Path))
	if name = strings.TrimRight(evsQueueShortened(name, evsQueueBesideNameMaxByteCount-len(" (9999)")), ". "); name == "" {
		return "file"
	}
	return name
}

// Creates a file named name in root, or beside a file of that name one with a number, "Notes (2).md".
func unsavedChangeFile(root *os.Root, name string) (*os.File, string, error) {
	extension := path.Ext(name)
	stem := strings.TrimSuffix(name, extension)
	if stem == "" {
		stem, extension = name, ""
	}
	for number := 1; ; number += 1 {
		if 1 < number {
			name = fmt.Sprintf("%s (%d)%s", stem, number, extension)
		}
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if !errors.Is(err, os.ErrExist) || 9999 <= number {
			return file, name, err
		}
	}
}
