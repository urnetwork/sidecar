//go:build !ios_extension && !sidecar_http

package sidecar

// The ref an address that names none opens, and which of a store's answers leave a save waiting (file_open_target.go).

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// OPEN-1, OPEN-6. An address that names no ref opens and saves the file of the repo's main ref, as one that names it does.
func TestFileEvsTargetWithoutARefIsMain(t *testing.T) {
	writer := newEvsTestWriter(t)
	if _, err := writer.write(t, "notes/123.md", []byte("one\n")); err != nil {
		t.Fatal(err)
	}
	for index, target := range []*fileEvsTarget{{}, {ref: string(EvsMainRefName)}} {
		names, err := writer.repo.FileNames(t.Context(), target.refName(), false)
		if err != nil || !slices.ContainsFunc(names.Files, func(file *FileName) bool { return file.Path == "notes/123.md" && file.FileId != (Id{}) }) {
			t.Fatalf("the names of the ref %q are %+v, %v", target.ref, names, err)
		}
		var held bytes.Buffer
		info, err := writer.repo.ReadHead(t.Context(), &EvsReadArgs{RefName: target.refName(), Path: "notes/123.md", Fresh: true}, &held)
		if err != nil || info.RefId != names.RefId || info.HeadVersion != names.HeadVersion || info.Version != uint64(index+1) {
			t.Fatalf("the file at the ref %q is %+v, %v", target.ref, info, err)
		}
		version := info.Version
		result, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{RefName: target.refName(), Writes: []*EvsPathWrite{
			{Path: "notes/123.md", Content: bytes.NewReader(append(held.Bytes(), "more\n"...)), IfBaseVersion: &version},
		}})
		if err != nil || len(result.PathVersions) != 1 || result.PathVersions[0] != version+1 {
			t.Fatalf("a save at the ref %q answers %+v, %v", target.ref, result, err)
		}
	}
}

// A save lands on the version the person was shown and on no other device's of its number, as a store brought back may
// hold one: that is the file changed again, with nothing written, and the person is shown the other version.
func TestFileEvsTargetSaveIsHeldToItsVersionsPush(t *testing.T) {
	path := "notes/123.md"
	writer, taken, other := newEvsTestNumberTaken(t, path)
	target := &fileEvsTarget{repoId: writer.world.repoId}
	sum := sha256.Sum256([]byte("the version read"))
	link := &protocol.FileLink{Kind: 7, Who: 1, Where: 1, Path: path, FileId: evsTestId("the file").Bytes(), RepoId: target.repoId.Bytes(), Version: taken.PathVersion, Sha256: sum[:]}
	save := func(pushId Id) error {
		base := &fileEditorVersion{path: "ur://acme/app/" + path, link: link, token: fileVersionToken(link), pushId: pushId}
		write, err := target.write(base, path, []byte("the person's"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}, saves: true})
		return err
	}
	if err := fileEvsEditError(save(taken.PushId)); err != ErrFileVersionChanged {
		t.Fatalf("a save over another device's version: %v", err)
	}
	writer.requireOthers(t, path, other)
	if err := save(other.PushId); err != nil {
		t.Fatalf("a save over the version shown: %v", err)
	}
}

// OPEN-6. A store nothing reaches keeps the save as a waiting draft, whether a person's own device or the hosted store
// holds the file. What the store itself refused is told, never tried again.
func TestFileSaveWaitsOnlyForAStoreThatIsAway(t *testing.T) {
	unplugged := storeTransportFailure{error: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}
	refused := &EvsError{Status: http.StatusForbidden}
	for _, c := range []struct {
		err  error
		want error
	}{
		{err: fmt.Errorf("evs read: %w", unplugged), want: ErrFileHostAway},
		{err: &EvsHolderOfflineError{Holder: "desk", Err: errors.New("no answer")}, want: ErrFileHostAway},
		{err: &EvsError{Status: http.StatusServiceUnavailable}, want: ErrFileHostAway},
		{err: &EvsError{Status: http.StatusBadGateway}, want: ErrFileHostAway},
		{err: ErrEvsPathMoved, want: ErrFileVersionChanged},
		{err: &EvsPathConflictError{}, want: ErrFileVersionChanged},
		{err: refused, want: refused},
	} {
		if got := fileEvsEditError(c.err); got != c.want {
			t.Errorf("%v became %v, want %v", c.err, got, c.want)
		}
	}
}
