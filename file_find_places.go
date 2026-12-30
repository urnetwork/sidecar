//go:build !ios_extension && !sidecar_http

// A find's place in the network, and what its results call the repos, by the one reader and writer of both
// (evs_repo_named.go; CO-253).

package sidecar

import "strings"

// Reads the path of a find that names a place of the network, however it is written, as the repo's own address, and has the
// results name each repo as the tools do. The path is the network's anyway where isNetwork, as for a tool that has no files
// but those, so a repo's name alone does.
func FileFindInPlaces(places *EvsPlaces, args *FileFindArgs, repos []*FileFindRepo, isNetwork bool) error {
	for _, repo := range repos {
		repo.shown = places.Path(repo.RepoId, "")
	}
	return args.findPlace(places, isNetwork)
}

// See FileFindInPlaces.
func (self *FileFindArgs) findPlace(places *EvsPlaces, isNetwork bool) error {
	if self.Path == "" && self.Repo == "" {
		return nil
	}
	var place *EvsPlace
	var err error
	switch {
	case self.Repo != "":
		place, err = places.Place(self.Repo, self.Path)
	case isEvsPlaceText(self.Path):
		place, err = places.Place("", self.Path)
	case isNetwork:
		place, err = places.Place(self.Path, "")
	default:
		return nil
	}
	if err != nil {
		return err
	}
	self.network, self.Repo = true, ""
	if place.RepoId == (Id{}) {
		// /evs, which is every repo
		self.Path = ""
		return nil
	}
	self.Path = (&GitRemoteUrl{Network: places.networkId.String(), RepoId: place.RepoId}).String()
	if place.Ref != "" {
		self.Path += "@" + place.Ref
	}
	if place.Path != "" {
		self.Path += "/" + place.Path
	}
	return nil
}

// Whether the find is in the network's files alone.
func (self *FileFindArgs) onNetwork() bool {
	return self.network || self.Repo != "" || strings.HasPrefix(self.Path, gitRemoteScheme)
}
