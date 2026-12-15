//go:build linux && !android && !ios_extension && !sidecar_http

// Regression coverage for the private Linux EVS object publisher.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A test's numbered TempDir child uses 0777 before umask. The publisher
// requires its real volume to be private regardless of the runner's umask.
func newLocalEvsObjectTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal("make the local object fixture private")
	}
	return root
}

// A fresh descriptor to the test's actual, private filesystem directory.
func openLocalEvsObjectTestDirectory(t *testing.T, root string) *localEvsObjectDirectory {
	t.Helper()
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal("open the test's object directory")
	}
	volume, err := openLocalEvsObjectDirectory(parent)
	if err := errors.Join(err, parent.Close()); err != nil {
		if volume != nil {
			_ = volume.close()
		}
		t.Fatalf("acquire the local object lease: %v", err)
	}
	t.Cleanup(func() {
		if err := volume.close(); err != nil {
			t.Errorf("release the local object lease: %v", err)
		}
	})
	return volume
}

// Open the real published inode and retain it for a comparison.
func openLocalEvsObjectTestFile(t *testing.T, volume *localEvsObjectDirectory, name string) *os.File {
	t.Helper()
	file, err := volume.open(t.Context(), name)
	if err != nil {
		t.Fatalf("open the actual local object: %v", err)
	}
	t.Cleanup(func() { _ = file.Close() })
	return file
}

// Reads the immutable inode directly, independent of its current path.
func checkLocalEvsObjectTestFile(t *testing.T, file *os.File, want string) {
	t.Helper()
	stat, err := file.Stat()
	if err != nil || stat.Size() != int64(len(want)) {
		t.Fatalf("the object lost its exact size: %v", err)
	}
	data := make([]byte, len(want))
	if _, err := file.ReadAt(data, 0); err != nil || string(data) != want {
		t.Fatalf("the object lost its acknowledged bytes: %v", err)
	}
}

// A valid body with the same checksum path as a sealed EVS object.
func putLocalEvsObjectTestBody(ctx context.Context, volume *localEvsObjectDirectory, name string, predecessor *os.File, body string) error {
	digest := sha256.Sum256([]byte(body))
	return volume.put(ctx, name, predecessor, strings.NewReader(body), int64(len(body)), digest[:])
}

// Contention, stale conditional replacement and independent disk reopen all
// exercise the native publisher, with no holder, quota or network stand-in.
func TestLocalEvsObjectPublicationKeepsTheWinningInode(t *testing.T) {
	root := newLocalEvsObjectTestRoot(t)
	volume := openLocalEvsObjectTestDirectory(t, root)
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	second, err := openLocalEvsObjectDirectory(parent)
	_ = parent.Close()
	if second != nil || !errors.Is(err, ErrBlobHeld) {
		if second != nil {
			_ = second.close()
		}
		t.Fatal("an independent publisher acquired the same directory")
	}
	const name, initial = "head.e", "acknowledged first head"
	ctx := t.Context()
	if err := putLocalEvsObjectTestBody(ctx, volume, name, nil, initial); err != nil {
		t.Fatal(err)
	}
	old := openLocalEvsObjectTestFile(t, volume, name)
	if err := putLocalEvsObjectTestBody(ctx, volume, name, nil, "wrong create"); !errors.Is(err, ErrBlobPrecondition) {
		t.Fatalf("a duplicate create was not refused: %v", err)
	}
	start := make(chan struct{})
	type outcome struct {
		body string
		err  error
	}
	outcomes := make(chan outcome, 2)
	for _, body := range []string{"first replacement", "second replacement"} {
		go func() {
			<-start
			outcomes <- outcome{body: body, err: putLocalEvsObjectTestBody(ctx, volume, name, old, body)}
		}()
	}
	close(start)
	winner := ""
	for range 2 {
		select {
		case outcome := <-outcomes:
			if outcome.err == nil && winner == "" {
				winner = outcome.body
			} else if !errors.Is(outcome.err, ErrBlobPrecondition) {
				t.Fatalf("the same predecessor produced another outcome: %v", outcome.err)
			}
		case <-ctx.Done():
			t.Fatal("the two conditional writes did not settle")
		}
	}
	if winner == "" {
		t.Fatal("neither conditional write won")
	}
	checkLocalEvsObjectTestFile(t, old, initial)
	if err := volume.close(); err != nil {
		t.Fatal(err)
	}
	reopened := openLocalEvsObjectTestDirectory(t, root)
	checkLocalEvsObjectTestFile(t, openLocalEvsObjectTestFile(t, reopened, name), winner)
	if err := putLocalEvsObjectTestBody(ctx, reopened, name, old, "stale after reopen"); !errors.Is(err, ErrBlobPrecondition) {
		t.Fatalf("reopen accepted the replaced predecessor: %v", err)
	}
}

// Inject disk exhaustion at the file sync after real staging. Both a new
// name and an overwrite must fail before link or rename. Reopen the entire
// handle to read the original disk bytes, then remove only the fault control.
func TestLocalEvsObjectPublicationPreSyncEnospcDoesNotChangeDisk(t *testing.T) {
	root := newLocalEvsObjectTestRoot(t)
	volume := openLocalEvsObjectTestDirectory(t, root)
	ctx := t.Context()
	const name, newName = "head.e", "new.e"
	const initial, incoming = "acknowledged head bytes", "attempted payload bytes"
	if err := putLocalEvsObjectTestBody(ctx, volume, name, nil, initial); err != nil {
		t.Fatal(err)
	}
	old := openLocalEvsObjectTestFile(t, volume, name)
	digest := sha256.Sum256([]byte(incoming))
	faults := 0
	calls := localEvsObjectNativeSyscalls()
	calls.syncFile = func(file *os.File) error {
		stat, err := file.Stat()
		if err != nil || stat.Size() != int64(len(incoming)) {
			t.Fatal("the native writer did not stage the complete attempted bytes before syncing")
		}
		faults++
		return unix.ENOSPC
	}
	for _, request := range []struct {
		name        string
		predecessor *os.File
	}{{name: newName}, {name: name, predecessor: old}} {
		if err := volume.putWithSyscalls(ctx, request.name, request.predecessor, strings.NewReader(incoming),
			int64(len(incoming)), digest[:], calls); !errors.Is(err, unix.ENOSPC) {
			t.Fatalf("the disk fault was not returned on the real file path: %v", err)
		}
	}
	if faults != 2 {
		t.Fatal("both publication attempts must reach the disk fault")
	}
	checkLocalEvsObjectTestFile(t, openLocalEvsObjectTestFile(t, volume, name), initial)
	if err := volume.close(); err != nil {
		t.Fatal(err)
	}
	reopened := openLocalEvsObjectTestDirectory(t, root)
	current := openLocalEvsObjectTestFile(t, reopened, name)
	stat, err := current.Stat()
	before, beforeErr := old.Stat()
	if err != nil || beforeErr != nil || !os.SameFile(stat, before) {
		t.Fatal("the pressure path changed the published inode")
	}
	checkLocalEvsObjectTestFile(t, current, initial)
	if file, err := reopened.open(ctx, newName); file != nil || !errors.Is(err, ErrBlobNotFound) {
		if file != nil {
			_ = file.Close()
		}
		t.Fatalf("the rejected create left a reachable object: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 || entries[0].Name() != localEvsObjectLockName || entries[1].Name() != name {
		t.Fatalf("staged names escaped the fault path: %v", err)
	}
	if err := putLocalEvsObjectTestBody(ctx, reopened, name, current, incoming); err != nil {
		t.Fatal(err)
	}
	checkLocalEvsObjectTestFile(t, current, initial)
	checkLocalEvsObjectTestFile(t, openLocalEvsObjectTestFile(t, reopened, name), incoming)
}

// Non-objects, body mismatch and cancellation cannot reach publication.
func TestLocalEvsObjectPublicationRefusesInvalidBodiesAndNames(t *testing.T) {
	root := newLocalEvsObjectTestRoot(t)
	volume := openLocalEvsObjectTestDirectory(t, root)
	ctx := t.Context()
	const name = "next.e"
	unmatched := sha256.Sum256([]byte("wrong"))
	for _, test := range []struct {
		body     string
		size     int64
		checksum []byte
		want     error
	}{
		{body: "short", size: 6, want: ErrBlobPutOptions},
		{body: "long", size: 3, want: ErrBlobPutOptions},
		{body: "checksum", size: 8, checksum: unmatched[:], want: ErrBlobChecksum},
	} {
		calls := localEvsObjectNativeSyscalls()
		calls.syncFile = func(*os.File) error {
			t.Fatal("a rejected body reached file sync")
			return nil
		}
		if err := volume.putWithSyscalls(ctx, name, nil, strings.NewReader(test.body), test.size, test.checksum, calls); !errors.Is(err, test.want) {
			t.Fatalf("invalid body was not refused: %v", err)
		}
	}
	for _, sourceFault := range []error{unix.ENOSPC, errors.Join(io.EOF, unix.ENOSPC)} {
		source := &localEvsObjectTestFaultReader{body: "exact", fault: sourceFault}
		if err := volume.put(ctx, name, nil, source, 5, nil); !errors.Is(err, errLocalEvsObjectSource) || errors.Is(err, unix.ENOSPC) {
			t.Fatalf("the terminal source fault was lost or identified as holder-disk pressure: %v", err)
		}
	}
	if err := putLocalEvsObjectTestBody(ctx, volume, "../outside", nil, "outside"); !errors.Is(err, ErrBlobPutOptions) {
		t.Fatal("the publisher accepted a path instead of a final key component")
	}
	if err := os.Symlink(filepath.Join(t.TempDir(), "outside"), filepath.Join(root, "alias.e")); err != nil {
		t.Fatal(err)
	}
	if file, err := volume.open(ctx, "alias.e"); file != nil || !errors.Is(err, unix.ELOOP) {
		if file != nil {
			_ = file.Close()
		}
		t.Fatal("a filesystem alias was treated as an object")
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	calls := localEvsObjectNativeSyscalls()
	calls.syncFile = func(file *os.File) error {
		err := file.Sync()
		cancel()
		return err
	}
	if err := volume.putWithSyscalls(canceled, name, nil, strings.NewReader("small"), 5, nil, calls); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation at sync did not prevent publication: %v", err)
	}
	if err := putLocalEvsObjectTestBody(ctx, volume, name, nil, "small"); err != nil {
		t.Fatal(err)
	}
	file := openLocalEvsObjectTestFile(t, volume, name)
	data, err := io.ReadAll(file)
	if err != nil || string(data) != "small" {
		t.Fatal("the published control did not retain its complete bytes")
	}
}

// Returns complete bytes together with a terminal fault on the final read.
type localEvsObjectTestFaultReader struct {
	body  string
	fault error
}

// A subsequent read cannot recover the discarded terminal fault.
func (self *localEvsObjectTestFaultReader) Read(buffer []byte) (int, error) {
	n := copy(buffer, self.body)
	self.body = self.body[n:]
	if self.body == "" {
		if n != 0 {
			return n, self.fault
		}
		return 0, io.EOF
	}
	return n, nil
}

// Exercise the storage namespace before reporting a modeled result. A link or
// rename can be visible even if its caller lost the answer. A postpublication
// directory-fsync ENOSPC must be unknown too, not a safe capacity refusal.
func checkLocalEvsObjectUncertainMutation(t *testing.T, test localEvsObjectMutationTest) {
	t.Helper()
	root := newLocalEvsObjectTestRoot(t)
	volume := openLocalEvsObjectTestDirectory(t, root)
	ctx := t.Context()
	const name, initial, next = "head.e", "acknowledged data", "unacknowledged candidate"
	var old *os.File
	if test.replace {
		if err := putLocalEvsObjectTestBody(ctx, volume, name, nil, initial); err != nil {
			t.Fatal(err)
		}
		old = openLocalEvsObjectTestFile(t, volume, name)
	}
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	checkEffect := func() {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil || string(data) != next {
			t.Fatal("the fault did not follow the real namespace effect")
		}
		cancel()
	}
	calls := localEvsObjectNativeSyscalls()
	if test.dirSync {
		calls.syncDirectory = func(*os.File) error {
			checkEffect()
			return unix.ENOSPC
		}
	} else {
		calls.syncDirectory = func(*os.File) error {
			t.Fatal("directory sync followed an unconfirmed namespace result")
			return nil
		}
		calls.link = func(fromFd int, from string, toFd int, to string, flags int) error {
			if err := unix.Linkat(fromFd, from, toFd, to, flags); err != nil {
				t.Fatalf("the real conditional link did not take effect: %v", err)
			}
			checkEffect()
			return unix.EIO
		}
		calls.rename = func(fromFd int, from string, toFd int, to string) error {
			if err := unix.Renameat(fromFd, from, toFd, to); err != nil {
				t.Fatalf("the real conditional rename did not take effect: %v", err)
			}
			checkEffect()
			return unix.EIO
		}
	}
	err := volume.putWithSyscalls(canceled, name, old, strings.NewReader(next), int64(len(next)), nil, calls)
	var unknown *BlobUnknownError
	if !errors.Is(canceled.Err(), context.Canceled) || !errors.As(err, &unknown) || !errors.Is(err, errLocalEvsObjectSettling) ||
		errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EIO) || errors.Is(err, context.Canceled) {
		t.Fatalf("an unresolved mutation looked acknowledged or safely refused: %v", err)
	}
	if old != nil {
		checkLocalEvsObjectTestFile(t, old, initial)
	}
	if file, err := volume.open(ctx, name); file != nil || !errors.Is(err, errLocalEvsObjectSettling) {
		if file != nil {
			_ = file.Close()
		}
		t.Fatal("an unresolved publication was offered as readable")
	}
	if err := putLocalEvsObjectTestBody(ctx, volume, "later.e", nil, "later"); !errors.Is(err, errLocalEvsObjectSettling) {
		t.Fatal("the unresolved publisher admitted another write")
	}
}

// Chooses the preceding namespace change and which confirmation syscall is faulted.
type localEvsObjectMutationTest struct {
	replace bool
	dirSync bool
}

// A real create link followed by an uncertain answer holds publication.
func TestLocalEvsObjectPublicationHoldsAfterUncertainCreateLink(t *testing.T) {
	checkLocalEvsObjectUncertainMutation(t, localEvsObjectMutationTest{replace: false, dirSync: false})
}

// A real replacement rename followed by an uncertain answer holds publication.
func TestLocalEvsObjectPublicationHoldsAfterUncertainReplaceRename(t *testing.T) {
	checkLocalEvsObjectUncertainMutation(t, localEvsObjectMutationTest{replace: true, dirSync: false})
}

// Directory sync failure after create is unknown, not a disk-cap refusal.
func TestLocalEvsObjectPublicationHoldsAfterUncertainCreateDirectorySync(t *testing.T) {
	checkLocalEvsObjectUncertainMutation(t, localEvsObjectMutationTest{replace: false, dirSync: true})
}

// Directory sync failure after replace is unknown, not a disk-cap refusal.
func TestLocalEvsObjectPublicationHoldsAfterUncertainReplaceDirectorySync(t *testing.T) {
	checkLocalEvsObjectUncertainMutation(t, localEvsObjectMutationTest{replace: true, dirSync: true})
}

// A definite create collision does not poison the publisher. Cancellation
// after a successful mutation does not discard the completed directory sync.
func TestLocalEvsObjectPublicationSettlesDefiniteOutcomes(t *testing.T) {
	root := newLocalEvsObjectTestRoot(t)
	volume := openLocalEvsObjectTestDirectory(t, root)
	ctx := t.Context()
	const name, competing = "head.e", "incompatible prior create"
	calls := localEvsObjectNativeSyscalls()
	calls.link = func(fromFd int, from string, toFd int, to string, flags int) error {
		if err := os.WriteFile(filepath.Join(root, name), []byte(competing), 0o600); err != nil {
			t.Fatal("could not model a definite name collision during link")
		}
		if err := unix.Linkat(fromFd, from, toFd, to, flags); errors.Is(err, unix.EEXIST) {
			return err
		}
		t.Fatal("the actual conditional link did not report an existing file")
		return nil
	}
	if err := volume.putWithSyscalls(ctx, name, nil, strings.NewReader("next"), 4, nil, calls); !errors.Is(err, ErrBlobPrecondition) {
		t.Fatalf("a definite link collision was not a precondition response: %v", err)
	}
	checkLocalEvsObjectTestFile(t, openLocalEvsObjectTestFile(t, volume, name), competing)

	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	calls = localEvsObjectNativeSyscalls()
	calls.link = func(fromFd int, from string, toFd int, to string, flags int) error {
		err := unix.Linkat(fromFd, from, toFd, to, flags)
		cancel()
		return err
	}
	synced := false
	calls.syncDirectory = func(directory *os.File) error {
		synced = true
		return directory.Sync()
	}
	if err := volume.putWithSyscalls(canceled, "committed.e", nil, strings.NewReader("complete"), 8, nil, calls); err != nil ||
		!synced || !errors.Is(canceled.Err(), context.Canceled) {
		t.Fatalf("a successful link was abandoned after its cancellation cutoff: %v", err)
	}
	if err := volume.close(); err != nil {
		t.Fatal(err)
	}
	reopened := openLocalEvsObjectTestDirectory(t, root)
	checkLocalEvsObjectTestFile(t, openLocalEvsObjectTestFile(t, reopened, "committed.e"), "complete")
}

// A regular inode changed by an outside actor into a shared-writable or
// aliased file is not an immutable reader or a valid replacement predecessor.
func checkLocalEvsObjectMutableExistingObject(t *testing.T, name string) {
	t.Helper()
	root := newLocalEvsObjectTestRoot(t)
	volume := openLocalEvsObjectTestDirectory(t, root)
	ctx := t.Context()
	const object, initial = "head.e", "prior object"
	if err := putLocalEvsObjectTestBody(ctx, volume, object, nil, initial); err != nil {
		t.Fatal(err)
	}
	old := openLocalEvsObjectTestFile(t, volume, object)
	objectPath := filepath.Join(root, object)
	if name == "shared-write" {
		if err := os.Chmod(objectPath, 0o620); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Link(objectPath, filepath.Join(root, "alias.e")); err != nil {
		t.Fatal(err)
	}
	if file, err := volume.open(ctx, object); file != nil || !errors.Is(err, errLocalEvsObjectUnavailable) {
		if file != nil {
			_ = file.Close()
		}
		t.Fatal("an object contrary to the publisher's invariants was offered to a reader")
	}
	if err := putLocalEvsObjectTestBody(ctx, volume, object, old, "unexpected"); !errors.Is(err, errLocalEvsObjectUnavailable) {
		t.Fatal("a mutable inode was accepted as a replacement predecessor")
	}
	checkLocalEvsObjectTestFile(t, old, initial)
}

// A group-writable object cannot be read or replaced.
func TestLocalEvsObjectPublicationRejectsSharedWritableObject(t *testing.T) {
	checkLocalEvsObjectMutableExistingObject(t, "shared-write")
}

// A hard-link alias cannot be read or replaced.
func TestLocalEvsObjectPublicationRejectsHardLinkedObject(t *testing.T) {
	checkLocalEvsObjectMutableExistingObject(t, "hard-link")
}
