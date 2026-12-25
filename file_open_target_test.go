//go:build !ios_extension && !sidecar_http

package sidecar

// The ref an address that names none opens (file_open_target.go).

import (
	"bytes"
	"slices"
	"testing"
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
