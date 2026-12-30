//go:build !ios_extension && !sidecar_http

// What every tool says of a place in the network that a call names and that isn't there (DESIGN-COMPUTE §31.5): the names
// that it could have been, only ever ones that the caller can read.
package sidecar

import (
	"cmp"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
)

// The repositories with a person's files that the caller can read, in the order of what the tools call them, those that have
// a name first. Nothing else is told of: not that another one stands, nor its name.
func (self *EvsPlaces) readableIds() []Id {
	repoIds, names := []Id{}, map[Id]string{}
	for repoId, kind := range self.kinds() {
		if slices.Contains(scriptOpenKinds, kind) {
			repoIds = append(repoIds, repoId)
			names[repoId] = self.Repo(repoId)
		}
	}
	slices.SortFunc(repoIds, func(a Id, b Id) int {
		return cmp.Or(cmp.Compare(strings.Count(names[a], repoIdPrefix), strings.Count(names[b], repoIdPrefix)), strings.Compare(names[a], names[b]))
	})
	return repoIds
}

// The names of the repositories whose files the caller may open.
func (self *EvsPlaces) readable() []string {
	repos := []string{}
	for _, repoId := range self.readableIds() {
		repos = append(repos, self.Repo(repoId))
	}
	return repos
}

// The folders of /evs of the same repositories.
func (self *EvsPlaces) readableFolders() []string {
	folders := []string{}
	for _, repoId := range self.readableIds() {
		folders = append(folders, self.Path(repoId, ""))
	}
	return folders
}

// What a search of names over the network that found nothing adds to its answer: how its words are read, and where it
// looked where the call named no place.
func (self *EvsPlaces) NothingFound(query string, path string) []string {
	lines := findWordsNotice(query)
	if folders := self.readableFolders(); path == "" && 0 < len(folders) {
		lines = append(lines, "Looked at the names of files in "+harnessPlainNames(folders)+". evs_rg looks inside files.")
	}
	return lines
}

// err naming what there is, where repo and path name no repository, or not one alone. Any other error stays as it is.
func (self *EvsPlaces) Explained(err error, repo string, path string) error {
	switch {
	case errors.Is(err, ErrEvsPlaceRepo):
		if repos := self.readable(); 0 < len(repos) {
			return refusalSaying(ErrEvsPlaceRepo, "which repository? Give the path as /evs/<repository>/<path>: there "+evsAre(repos))
		}
	case errors.Is(err, ErrRepoNameUnknown):
		return self.unknownRepo(evsRepoGiven(repo, path))
	case errors.Is(err, ErrRepoNameShared):
		given, ids := evsRepoGiven(repo, path), []string{}
		called, calledErr := self.called()
		if calledErr != nil {
			return err
		}
		digits, _ := repoIdStart(strings.TrimPrefix(given, repoIdPrefix))
		for repoId := range self.kinds() {
			if called[repoId] == given || digits != "" && strings.HasPrefix(strings.ReplaceAll(repoId.String(), "-", ""), digits) {
				ids = append(ids, repoIdPrefix+repoId.String())
			}
		}
		slices.Sort(ids)
		if 1 < len(ids) {
			return refusalSaying(ErrRepoNameShared, "this could be more than one repository: use the id of one, "+harnessPlainNames(ids))
		}
	}
	return err
}

// The most of a name that a refusal repeats.
const evsRepoGivenCharCount = 80

// given names no repository. It says what it looked for, since a call may be read otherwise than it was meant.
func (self *EvsPlaces) unknownRepo(given string) error {
	text, repos := ErrRepoNameUnknown.Error(), self.readable()
	if given != "" {
		text = "no repository has the name or id " + strconv.Quote(threadTextCut(given, evsRepoGivenCharCount))
	}
	if nearest := harnessNearestNames(given, repos); 0 < len(nearest) {
		text += ": the nearest " + evsAre(nearest)
	} else if 0 < len(repos) {
		text += ": there " + evsAre(repos)
	}
	return refusalSaying(ErrRepoNameUnknown, text)
}

// names as a sentence ends with them: `is "club"`, `are "club" and "family"`.
func evsAre(names []string) string {
	verb := "are "
	if len(names) == 1 {
		verb = "is "
	}
	return verb + harnessListedNames(names)
}

// The part of a call's repo and path that names a repository: a name, an id, or the first of what is under /evs or in an
// address.
func evsRepoGiven(repo string, path string) string {
	given := cmp.Or(repo, path)
	if address, ok := strings.CutPrefix(given, gitRemoteScheme); ok {
		_, given, _ = strings.Cut(address, "/")
	} else if isEvsPlaceText(given) {
		given = strings.TrimPrefix(given, evsPlaceRoot)
	}
	given, _, _ = strings.Cut(strings.Trim(given, "/"), "/")
	if at := strings.LastIndexByte(given, '@'); 0 < at {
		given = given[:at]
	}
	return given
}

// What stands near a place that nothing stands at: the nearest in the folder that it would be in, else what that folder
// holds. "" where that can't be told. list gives the names in a folder that the caller may see.
func (self *EvsPlaces) Near(place EvsPlace, list func(folder EvsPlace) ([]string, error)) string {
	folder, missing := place, ""
	names := []string{}
	for {
		if folder.Path == "" {
			return ""
		}
		missing = path.Base(folder.Path)
		folder.Path = strings.TrimPrefix(path.Dir(folder.Path), ".")
		held, err := list(folder)
		if err == nil {
			names = held
			break
		}
		if !errors.Is(err, ErrEvsPathAbsent) {
			return ""
		}
	}
	at := self.File(folder)
	shown := harnessPlainNames([]string{at})
	if nearest := harnessNearestNames(missing, names); 0 < len(nearest) {
		places := []string{}
		for _, name := range nearest {
			places = append(places, at+"/"+name)
		}
		return ": the nearest " + evsAre(places)
	}
	if len(names) == 0 {
		return ": " + shown + " is empty"
	}
	return ": " + shown + " holds " + harnessListedNames(names)
}
