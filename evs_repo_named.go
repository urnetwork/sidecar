//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"strings"
)

var (
	// What a caller gave is neither an id nor the name of one repository.
	ErrRepoNameUnknown = errors.New("no repository has this name or id: evs_repos lists them")
	ErrRepoNameShared  = errors.New("two repositories have this name: use the id of one, which evs_repos lists")
)

// The repository that text means: its id, with id: or a ur:// address before it or not, else its name as this person knows
// it. names is only asked for a name. A name opens nothing: every caller's own checks go by the id.
func repoIdNamed(text string, names func() (map[Id]string, error)) (Id, error) {
	given := text
	if address, ok := strings.CutPrefix(text, "ur://"); ok {
		_, text, _ = strings.Cut(address, "/")
	}
	if repoId, err := ParseId(strings.TrimPrefix(text, "id:")); err == nil && repoId != (Id{}) {
		return repoId, nil
	}
	if given == "" || given != text {
		return Id{}, ErrRepoNameUnknown
	}
	idNames, err := names()
	if err != nil {
		return Id{}, err
	}
	found := Id{}
	for repoId, name := range idNames {
		if name != text {
			continue
		}
		if found != (Id{}) {
			return Id{}, ErrRepoNameShared
		}
		found = repoId
	}
	if found == (Id{}) {
		return Id{}, ErrRepoNameUnknown
	}
	return found, nil
}

// See repoIdNamed.
func (self *Sidecar) RepoIdNamed(ctx context.Context, text string) (Id, error) {
	return repoIdNamed(text, func() (map[Id]string, error) { return self.PersonRepoNames(ctx) })
}
