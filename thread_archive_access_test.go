//go:build !ios_extension && !sidecar_http && !js

// Even a generic member-vault reader with a receipt gate cannot use an archive object.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestThreadArchiveOwnerGuard(t *testing.T) {
	const file = threadArchiveRoot + "/archive/92b2bff892204ca7bba06398bfa0b28b"
	const other = "harness/threads-other"
	for _, vault := range []bool{true, false} {
		world := newEvsTestWorld(t)
		if vault {
			world.config.repo.Kind = protocol.RepoKind_REPO_KIND_VAULT
		}
		world.push(&evsTestChange{path: "harness", children: []string{"threads", "threads-other"}}, &evsTestChange{path: threadArchiveRoot, children: []string{"archive"}}, &evsTestChange{path: threadArchiveRoot + "/archive", children: []string{"92b2bff892204ca7bba06398bfa0b28b"}}, &evsTestChange{path: file, content: []byte("synthetic archive")}, &evsTestChange{path: other, content: []byte("public")})
		reader := world.reader(t, evsTestId("reader"))
		reader.client.SetPreDecrypt(func(context.Context, Id, Id, [][]byte) error { return nil })
		repo := reader.client.Repo(world.repoId)
		ctx := t.Context()
		listing, err := repo.List(ctx, &EvsReadArgs{Path: "harness"})
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, entry := range listing.Entries {
			names = append(names, string(entry.Name))
		}
		if slices.Contains(names, "threads") == vault || !slices.Contains(names, "threads-other") {
			t.Fatalf("vault=%t names=%v", vault, names)
		}
		data, _, err := evsTestRead(t, reader, world, file)
		if !vault {
			if err != nil || string(data) != "synthetic archive" {
				t.Fatalf("ordinary repo %q %v", data, err)
			}
			continue
		}
		if !errors.Is(err, ErrEvsPathAbsent) || len(data) != 0 {
			t.Fatalf("generic file %q %v", data, err)
		}
		args := &EvsReadArgs{Path: file}
		_, err = repo.List(ctx, &EvsReadArgs{Path: threadArchiveRoot})
		if !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("private list %v", err)
		}
		_, err = repo.History(ctx, args)
		if !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("private history %v", err)
		}
		_, err = repo.SlotKeysOf(ctx, nil, []string{file})
		if !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("private slots %v", err)
		}
		_, err = repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{Path: file, Remove: true}}})
		if !errors.Is(err, ErrEvsPathAbsent) {
			t.Fatalf("private write %v", err)
		}
		var buf bytes.Buffer
		for _, access := range []threadArchiveAccess{{repo: NewId(), path: file}, {repo: world.repoId, path: file + "2"}} {
			_, err = repo.ReadHead(context.WithValue(ctx, threadArchiveAccess{}, access), args, &buf)
			if !errors.Is(err, ErrEvsPathAbsent) || buf.Len() != 0 {
				t.Fatalf("scope crossed %v", err)
			}
		}
		approved := threadArchiveAccess{repo: world.repoId, path: file}
		_, err = repo.ReadHead(context.WithValue(ctx, threadArchiveAccess{}, approved), args, &buf)
		if err != nil || buf.String() != "synthetic archive" {
			t.Fatalf("approved read %q %v", buf.Bytes(), err)
		}
	}
}
