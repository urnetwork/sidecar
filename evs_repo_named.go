//go:build !ios_extension && !sidecar_http

// The one reader and the one writer of a repository and of a file in the network (DESIGN-COMPUTE §31.5's table; CO-253):
// every tool of the Harness, every tool over MCP and the command line take what they take and write what they write by
// them, so what one answers, each other takes as it is. tool_forms.go has them for ids and times.
//
// Written: a repository as its name, or id:<id> where it has none, shares it, or the name can't stand in a path; a file as
// /evs/<name>/<path>, the path that ur bash has, @<ref> after the name for a branch.
//
// Taken as well: an id with or without its dashes, /evs/<name> and evs/<name>, ur://<network>/<name or id>, ur://<name>
// alone, what ur bash calls a repository (<name>~<start of the id>, or its kind), and the start of an id of one that the
// caller can read.
//
// A Go app, whose paths have no repository beside them, has /<name>/<path> and ur://<name>/<path> too (PathPlace).
//
// It opens nothing. Every caller's own checks go by the id that comes out.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// The name under /evs that is the person's mail.
const evsPlaceMailName = "mail"

// What stands before a repository's id where its name could.
const repoIdPrefix = "id:"

// The digits that the start of an id has at least, and those that ur bash shows behind a name.
const (
	repoIdStartLength = 8
	repoIdShownLength = 4
)

var (
	// What a caller gave is neither an id nor the name of one repository.
	ErrRepoNameUnknown = errors.New("no repository has this name or id: evs_repos lists them")
	ErrRepoNameShared  = errors.New("two repositories have this name: use the id of one, which evs_repos lists")

	// The start of an id where only a whole one is taken.
	ErrRepoIdStart = errors.New("a deletion takes a repository's name or its whole id, never the start of one")
	// repo and path each name a repository, and not the same one, or a folder each.
	ErrEvsPlaceTwice = errors.New("repo and path name two places: give the file once, as /evs/<repository>/<path>")
	ErrEvsPlacePath  = errors.New("path is names joined by /, with no ..")
	ErrEvsPlaceMail  = errors.New("/evs/mail is your person's mail: mail_list and mail_read read it, and ur_bash")
	// A path with no repository.
	ErrEvsPlaceRepo = errors.New("which repository? Give the path as /evs/<repository>/<path>: evs_repos lists them")
	// A write names a branch.
	ErrEvsPlaceRef = errors.New("a file is written on its repository's main version: leave @<branch> out, or change the branch in a clone")
	// A write or a deletion names a folder.
	ErrEvsPlaceFolder = errors.New("a path that ends with / is a folder: name the file, as /evs/<repository>/<folder>/<file>")
)

// An address of a network that isn't this session's, or of none.
type EvsPlaceNetworkError struct {
	// This session's network, as an address begins.
	Own string
	// The repository of this network that the address may have meant, as a path, "" for none.
	Here string
}

func (self *EvsPlaceNetworkError) Error() string {
	if self.Own == "" {
		return "that address isn't known to be of this session's network, which can't be told now"
	}
	text := "that address isn't of this session's network, whose addresses begin with " + self.Own + "/"
	if self.Here != "" {
		text += ": " + self.Here + " is a repository of it"
	}
	return text
}

// Whether err says what is wrong with the place a caller named, in words it may read.
func IsEvsPlaceError(err error) bool {
	network := (*EvsPlaceNetworkError)(nil)
	return errors.As(err, &network) || slices.ContainsFunc([]error{
		ErrRepoNameUnknown, ErrRepoNameShared, ErrRepoIdStart, ErrEvsPlaceTwice, ErrEvsPlacePath, ErrEvsPlaceMail, ErrEvsPlaceRepo, ErrEvsPlaceRef, ErrEvsPlaceFolder,
	}, func(known error) bool { return errors.Is(err, known) })
}

// A place in the network's files. The zero repository is /evs itself.
type EvsPlace struct {
	RepoId Id
	// A branch, "" for the version that everyone reads.
	Ref string
	// Inside the repository, "" for its root.
	Path string
}

// What one session calls the repositories of its network. The names and the kinds are asked for once, when first needed.
// Not safe for concurrent use: a call makes its own.
type EvsPlaces struct {
	networkId Id
	// Whether text names the network, beside its id.
	isNetwork func(text string) bool
	names     func() (map[Id]string, error)
	// Those that the caller can read, and the locked ones, by kind.
	kinds func() map[Id]protocol.RepoKind
}

// What NewEvsPlaces takes. Nil names or kinds know none, and a nil IsNetwork no name of the network.
type EvsPlacesArgs struct {
	NetworkId Id
	IsNetwork func(text string) bool
	Names     func() (map[Id]string, error)
	Kinds     func() map[Id]protocol.RepoKind
}

func NewEvsPlaces(args *EvsPlacesArgs) *EvsPlaces {
	places := &EvsPlaces{networkId: args.NetworkId, isNetwork: args.IsNetwork}
	var names map[Id]string
	var namesErr error
	namesRead := false
	places.names = func() (map[Id]string, error) {
		if !namesRead && args.Names != nil {
			names, namesErr = args.Names()
		}
		namesRead = true
		return names, namesErr
	}
	var kinds map[Id]protocol.RepoKind
	places.kinds = func() map[Id]protocol.RepoKind {
		if kinds == nil && args.Kinds != nil {
			kinds = args.Kinds()
		}
		return kinds
	}
	return places
}

// The names of this Sidecar's network and its repositories. kinds is what its caller can read.
func (self *Sidecar) EvsPlaces(ctx context.Context, kinds func() map[Id]protocol.RepoKind) *EvsPlaces {
	args := &EvsPlacesArgs{IsNetwork: self.IsNetworkName, Kinds: kinds, Names: func() (map[Id]string, error) { return self.PersonRepoNames(ctx) }}
	if identity := self.Identity(); identity != nil {
		args.NetworkId = identity.NetworkId
	}
	return NewEvsPlaces(args)
}

// Whether text is a label or an alias of this Sidecar's network.
func (self *Sidecar) IsNetworkName(text string) bool {
	identity, root := self.Identity(), self.userRoot()
	if identity == nil || root == "" || text == "" {
		return false
	}
	table, err := self.NetworkLabels()
	if err != nil {
		return false
	}
	networkId, _, err := table.ResolveNetworkLabel(root, text, false)
	return err == nil && networkId == identity.NetworkId
}

// A repository's name as ur bash has it where a path can't hold it, which is one with a / in it.
func evsShownName(repoId Id, name string) string {
	return strings.ReplaceAll(name, "/", "-") + "~" + repoId.String()[:repoIdShownLength]
}

// Whether a name can be the first part of a path under /evs and mean the repository.
func evsNameStands(name string) bool {
	if name == "" || name == "." || name == ".." || name == evsPlaceMailName || strings.TrimSpace(name) != name || strings.HasPrefix(name, repoIdPrefix) ||
		!utf8.ValidString(name) || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	digits, isStart := repoIdStart(name)
	return !isStart && len(digits) != 2*len(Id{})
}

// The digits of an id or of its start, and whether it is a start: at least repoIdStartLength of them, dashes only where an
// id has them.
func repoIdStart(text string) (digits string, isStart bool) {
	for i, r := range strings.ToLower(text) {
		switch {
		case r == '-' && (i == 8 || i == 13 || i == 18 || i == 23):
		case '0' <= r && r <= '9' || 'a' <= r && r <= 'f':
			digits += string(r)
		default:
			return "", false
		}
	}
	return digits, repoIdStartLength <= len(digits) && len(digits) < 2*len(Id{})
}

// What each repository is called: its name, or for one that has none and that the caller can read, its kind, as in ur bash.
func (self *EvsPlaces) called() (map[Id]string, error) {
	names, err := self.names()
	if err != nil {
		return nil, err
	}
	called := map[Id]string{}
	for repoId, name := range names {
		if name != "" {
			called[repoId] = name
		}
	}
	for repoId, kind := range self.kinds() {
		if called[repoId] == "" {
			called[repoId] = harnessRepoKindName(kind)
		}
	}
	return called, nil
}

func evsCalledIds(called map[Id]string, name string) []Id {
	ids := []Id{}
	for repoId, held := range called {
		if held == name {
			ids = append(ids, repoId)
		}
	}
	return ids
}

// Those that text names as the first part of a path: by their name, or by what ur bash shows for one with a / in it.
func evsNamedIds(called map[Id]string, text string) []Id {
	ids := evsCalledIds(called, text)
	for repoId, name := range called {
		if strings.Contains(name, "/") && evsShownName(repoId, name) == text {
			ids = append(ids, repoId)
		}
	}
	return ids
}

// A repository as every tool writes it, and as the first part of a path under /evs.
func (self *EvsPlaces) Repo(repoId Id) string {
	if repoId == (Id{}) {
		return ""
	}
	names, err := self.names()
	name := names[repoId]
	if err != nil || !evsNameStands(strings.ReplaceAll(name, "/", "-")) {
		return repoIdPrefix + repoId.String()
	}
	written := name
	if strings.Contains(name, "/") {
		written = evsShownName(repoId, name)
	}
	if called, _ := self.called(); len(evsCalledIds(called, name)) != 1 || len(evsNamedIds(called, written)) != 1 {
		return repoIdPrefix + repoId.String()
	}
	return written
}

// A file or a folder of the network as every tool writes it.
func (self *EvsPlaces) File(place EvsPlace) string {
	if place.RepoId == (Id{}) {
		return evsPlaceRoot
	}
	repo := self.Repo(place.RepoId)
	if place.Ref != "" {
		if called, err := self.called(); err == nil && len(evsNamedIds(called, repo+"@"+place.Ref)) != 0 {
			// another repository is called what this one on the branch would be
			repo = repoIdPrefix + place.RepoId.String()
		}
		repo += "@" + place.Ref
	}
	text := evsPlaceRoot + "/" + repo
	if place.Path != "" {
		text += "/" + place.Path
	}
	return text
}

// A path on a repository's main version. See File.
func (self *EvsPlaces) Path(repoId Id, path string) string {
	return self.File(EvsPlace{RepoId: repoId, Path: path})
}

// The repository that a name or an id means. isWhole refuses the start of an id.
func (self *EvsPlaces) repoNamed(text string, isWhole bool) (Id, error) {
	if repoId, err := ParseId(strings.TrimPrefix(text, repoIdPrefix)); err == nil && repoId != (Id{}) {
		return repoId, nil
	}
	if text == "" {
		return Id{}, ErrRepoNameUnknown
	}
	called, err := self.called()
	if err != nil {
		return Id{}, err
	}
	found := evsNamedIds(called, text)
	if name, ok := strings.CutPrefix(text, repoIdPrefix); ok && len(found) == 0 && evsNameStands(name) {
		// a name where an id is written, which it can't be taken for
		found = evsNamedIds(called, name)
	}
	if len(found) == 0 {
		if at := strings.LastIndexByte(text, '~'); 0 <= at {
			// what ur bash shows for one of a name
			start := strings.ToLower(text[at+1:])
			for repoId, name := range called {
				if start != "" && strings.ReplaceAll(name, "/", "-") == text[:at] && strings.HasPrefix(repoId.String(), start) {
					found = append(found, repoId)
				}
			}
		}
	}
	if digits, isStart := repoIdStart(strings.TrimPrefix(text, repoIdPrefix)); isStart {
		started := []Id{}
		for repoId := range self.kinds() {
			if strings.HasPrefix(strings.ReplaceAll(repoId.String(), "-", ""), digits) && !slices.Contains(found, repoId) {
				started = append(started, repoId)
			}
		}
		if isWhole && len(started) != 0 && len(found) == 0 {
			return Id{}, ErrRepoIdStart
		}
		found = append(found, started...)
	}
	switch len(found) {
	case 0:
		return Id{}, ErrRepoNameUnknown
	case 1:
		return found[0], nil
	}
	return Id{}, ErrRepoNameShared
}

// The first part of a path under /evs, or the part of an address behind its network: a repository, with @<ref> or not. rest
// is what follows it, since a name may hold a /.
func (self *EvsPlaces) placeNamed(text string, isWhole bool) (*EvsPlace, error) {
	first, rest, _ := strings.Cut(strings.TrimLeft(text, "/"), "/")
	if first == "" {
		return &EvsPlace{Path: rest}, nil
	}
	repoId, err := self.repoNamed(first, isWhole)
	if err == nil {
		return &EvsPlace{RepoId: repoId, Path: rest}, nil
	}
	if !errors.Is(err, ErrRepoNameUnknown) {
		return nil, err
	}
	// the last @, since a name may hold one
	if at := strings.LastIndexByte(first, '@'); 0 < at && at+1 < len(first) {
		repoId, refErr := self.repoNamed(first[:at], isWhole)
		if refErr == nil {
			return &EvsPlace{RepoId: repoId, Ref: first[at+1:], Path: rest}, nil
		}
		if !errors.Is(refErr, ErrRepoNameUnknown) {
			return nil, refErr
		}
	}
	// a name with a /, written as it is
	called, calledErr := self.called()
	if calledErr != nil {
		return nil, calledErr
	}
	whole := first + "/" + rest
	found := []*EvsPlace{}
	for repoId, name := range called {
		if inside, ok := strings.CutPrefix(whole, name); ok && strings.Contains(name, "/") && (inside == "" || inside[0] == '/') {
			found = append(found, &EvsPlace{RepoId: repoId, Path: strings.TrimPrefix(inside, "/")})
		}
	}
	switch len(found) {
	case 0:
		return nil, err
	case 1:
		return found[0], nil
	}
	return nil, ErrRepoNameShared
}

// The place that a path of /evs or an address names. See evs_place_text.go.
func (self *EvsPlaces) placeOf(text string, isWhole bool) (*EvsPlace, error) {
	if address, ok := strings.CutPrefix(text, gitRemoteScheme); ok {
		network, inside, _ := strings.Cut(address, "/")
		networkId, err := ParseId(strings.TrimPrefix(network, repoIdPrefix))
		// <net>, as a usage line has it, can only be the session's own, since no network's name holds it
		isOwn := err == nil && networkId == self.networkId || self.isNetwork != nil && self.isNetwork(network) || strings.HasPrefix(network, "<") && strings.HasSuffix(network, ">")
		if self.networkId == (Id{}) || !isOwn {
			if called, calledErr := self.called(); inside == "" && err != nil && calledErr == nil && len(evsCalledIds(called, network)) != 0 {
				// a repository's name alone, since a network alone is no place
				return self.placeNamed(network, isWhole)
			}
			refusal := &EvsPlaceNetworkError{}
			if self.networkId != (Id{}) {
				refusal.Own = gitRemoteScheme + self.networkId.String()
			}
			if err != nil {
				// no id of a network, but a word such as net, or the repository's name twice
				refusal.Here = self.hereNamed(inside, network)
			}
			return nil, refusal
		}
		return self.placeNamed(inside, isWhole)
	}
	inside := strings.TrimPrefix(text, evsPlaceRoot)
	place, err := self.placeNamed(inside, isWhole)
	if first, _, _ := strings.Cut(strings.TrimLeft(inside, "/"), "/"); first == evsPlaceMailName {
		// the folder that ur bash has the mail in, whatever else is called so
		return nil, ErrEvsPlaceMail
	}
	return place, err
}

// The first of texts that names a repository which the caller can read, as a path.
func (self *EvsPlaces) hereNamed(texts ...string) string {
	called, err := self.called()
	if err != nil {
		return ""
	}
	for _, text := range texts {
		name, _, _ := strings.Cut(strings.TrimPrefix(text, repoIdPrefix), "/")
		ids := evsCalledIds(called, name)
		if len(ids) != 1 {
			continue
		}
		if _, readable := self.kinds()[ids[0]]; readable {
			return self.Path(ids[0], "")
		}
	}
	return ""
}

// A path inside a repository as EVS has it: no empty name, no ., and nothing above the root.
func evsPlacePath(text string) (string, error) {
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return "", ErrEvsPlacePath
	}
	names := []string{}
	for _, name := range strings.Split(text, "/") {
		switch name {
		case "", ".":
		case "..":
			return "", ErrEvsPlacePath
		default:
			names = append(names, name)
		}
	}
	return strings.Join(names, "/"), nil
}

// The one place that a call's repo and path mean together: the repository in either, or in both where they agree. The zero
// repository is /evs, which only a call that names no repository at all means.
func (self *EvsPlaces) Place(repo string, path string) (*EvsPlace, error) {
	place, err := self.place(repo, path, false)
	return place, self.Explained(err, repo, path)
}

// Place for a deletion, which takes no start of an id.
func (self *EvsPlaces) PlaceWhole(repo string, path string) (*EvsPlace, error) {
	place, err := self.place(repo, path, true)
	return place, self.Explained(err, repo, path)
}

func (self *EvsPlaces) place(repo string, path string, isWhole bool) (*EvsPlace, error) {
	var named, inPath *EvsPlace
	var err error
	if repo == "" {
		// a path beside no repository can only name its own
		path = evsPlaceRooted(path)
	}
	if repo != "" {
		if isEvsPlaceText(repo) {
			named, err = self.placeOf(repo, isWhole)
		} else {
			var repoId Id
			repoId, err = self.repoNamed(repo, isWhole)
			named = &EvsPlace{RepoId: repoId}
			if errors.Is(err, ErrRepoNameUnknown) {
				named, err = self.placeNamed(repo, isWhole)
			}
			if rooted := evsPlaceRooted(repo); rooted != repo && errors.Is(err, ErrRepoNameUnknown) {
				named, err = self.placeOf(rooted, isWhole)
			}
		}
		if err != nil {
			return nil, err
		}
		if named.Path, err = evsPlacePath(named.Path); err != nil {
			return nil, err
		}
		if *named == (EvsPlace{}) {
			named = nil
		}
	}
	if isEvsPlaceText(path) {
		if inPath, err = self.placeOf(path, isWhole); err != nil {
			return nil, err
		}
		path = inPath.Path
	}
	inside, err := evsPlacePath(path)
	if err != nil {
		return nil, err
	}
	switch {
	case inPath != nil && named != nil:
		inPath.Path = inside
		if inPath.RepoId != named.RepoId || named.Ref != "" && named.Ref != inPath.Ref || named.Path != "" && named.Path != inside {
			return nil, ErrEvsPlaceTwice
		}
		return inPath, nil
	case inPath != nil:
		inPath.Path = inside
		return inPath, nil
	case named != nil:
		if named.Path != "" && inside != "" {
			// a folder in each: the one in path may count from it or from the repository
			return nil, ErrEvsPlaceTwice
		}
		if inside != "" {
			named.Path = inside
		}
		return named, nil
	case inside != "":
		return nil, ErrEvsPlaceRepo
	}
	return &EvsPlace{}, nil
}

// How a text of a caller that has files of its own beside the network's says which of them it means (CO-261).
type evsPathForm int

const (
	// One of the caller's own files.
	evsPathOwn evsPathForm = iota
	// evs/... without a / before it, which can be a folder of the caller's own too.
	evsPathEither
	evsPathNetwork
)

// The form of a path. An evs path begins with a /, with ur:// or with a repository's whole id behind id:.
func evsPathFormOf(text string) evsPathForm {
	text = strings.TrimLeft(text, " \t\r\n")
	if strings.HasPrefix(text, "/") || strings.HasPrefix(text, evsAddressScheme) {
		return evsPathNetwork
	}
	first, _, _ := strings.Cut(text, "/")
	if id, ok := strings.CutPrefix(first, repoIdPrefix); ok {
		if _, err := ParseId(id); err == nil {
			return evsPathNetwork
		}
	}
	if inside, ok := strings.CutPrefix(evsPlaceRooted(text), evsPlaceRoot+"/"); ok && strings.Trim(inside, "/") != "" {
		return evsPathEither
	}
	return evsPathOwn
}

// The place that an evs path names, in every form that one has (CO-261, CO-277): /evs/<repository>/<path>, the same without
// its first / or without /evs, and an address with this network's name or id or with none. An address that begins with
// what this network and a repository are both called is the network's. isWhole refuses the start of an id. Its errors
// aren't Explained, for a caller that may not hear which repositories there are.
func (self *EvsPlaces) PathPlace(text string, isWhole bool) (*EvsPlace, error) {
	place, err := self.pathPlace(strings.TrimLeft(text, " \t\r\n"), isWhole)
	if err != nil {
		return nil, err
	}
	if place.Path, err = evsPlacePath(place.Path); err != nil {
		return nil, err
	}
	return place, nil
}

func (self *EvsPlaces) pathPlace(text string, isWhole bool) (*EvsPlace, error) {
	if address, ok := strings.CutPrefix(text, evsAddressScheme); ok {
		place, err := self.placeOf(text, isWhole)
		if network := (*EvsPlaceNetworkError)(nil); !errors.As(err, &network) {
			return place, err
		}
		place, repoErr := self.placeNamed(address, isWhole)
		if repoErr != nil {
			if errors.Is(repoErr, ErrRepoNameUnknown) {
				// neither a network nor a repository
				return nil, err
			}
			return nil, repoErr
		}
		if called, calledErr := self.called(); calledErr != nil {
			return nil, calledErr
		} else if _, ok := called[place.RepoId]; !ok {
			// an id that is no repository's here can be another network's
			return nil, err
		}
		return place, nil
	}
	if rooted := evsPlaceRooted(text); isEvsPlaceText(rooted) {
		return self.placeOf(rooted, isWhole)
	}
	if evsPathFormOf(text) != evsPathNetwork {
		return nil, ErrEvsPlaceRepo
	}
	return self.placeOf(evsPlaceRoot+"/"+strings.TrimLeft(text, "/"), isWhole)
}

// Whether a call's repo and path name a folder by a / at their end, which is no place for a write or a deletion: it could
// mean a file in it, or one of that name.
func EvsPlaceIsFolder(repo string, path string) bool {
	return strings.HasSuffix(cmp.Or(path, repo), "/")
}

// The repository that text means, in any of the forms above. A folder in it is no repository.
func (self *EvsPlaces) RepoId(text string) (Id, error) {
	place, err := self.Place(text, "")
	if err != nil {
		return Id{}, err
	}
	if place.RepoId == (Id{}) || place.Path != "" || place.Ref != "" {
		return Id{}, self.Explained(ErrRepoNameUnknown, text, "")
	}
	return place.RepoId, nil
}

// Each repository of a list. See RepoId.
func (self *EvsPlaces) RepoIds(texts []string) ([]Id, error) {
	repoIds := []Id{}
	for _, text := range texts {
		repoId, err := self.RepoId(text)
		if err != nil {
			return nil, err
		}
		repoIds = append(repoIds, repoId)
	}
	return repoIds, nil
}
