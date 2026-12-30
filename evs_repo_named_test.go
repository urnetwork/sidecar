//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

func TestARepositoryIsMeantByItsNameOrId(t *testing.T) {
	notes, one, two := NewId(), NewId(), NewId()
	asked := 0
	names := func() (map[Id]string, error) {
		asked += 1
		return map[Id]string{notes: "notes", one: "plum", two: "plum"}, nil
	}
	for _, text := range []string{notes.String(), "id:" + notes.String(), "ur://plum-home/" + notes.String(), "ur://plum-home/id:" + notes.String()} {
		if repoId, err := repoIdNamed(text, names); err != nil || repoId != notes || asked != 0 {
			t.Errorf("%s: %s, %v, %d names asked for", text, repoId, err, asked)
		}
	}
	if repoId, err := repoIdNamed("notes", names); err != nil || repoId != notes {
		t.Errorf("notes: %s, %v", repoId, err)
	}
	for text, want := range map[string]error{"plum": ErrRepoNameShared, "zebra": ErrRepoNameUnknown, "": ErrRepoNameUnknown, "ur://plum-home/notes": ErrRepoNameUnknown, Id{}.String(): ErrRepoNameUnknown} {
		if repoId, err := repoIdNamed(text, names); !errors.Is(err, want) || repoId != (Id{}) {
			t.Errorf("%q: %s, %v", text, repoId, err)
		}
	}
}
