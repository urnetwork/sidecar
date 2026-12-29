// The repositories that a command names (DESIGN-COMPUTE §31.5's table; CO-253): the places in its usage that take a
// repository's id take its name too, and what another command, a tool or ur bash writes for it, as /evs/<name> and its
// address. The daemon reads them, with the reader that the tools have, and the command goes on with the id alone, so that
// what it asks the person and what it files say what they said. ur search and ur agents ask the daemon itself, which reads
// theirs (daemonRepoIds).

package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

const urMethodEvsPlaces = "evs.places"

// The arguments and options that name a repository, by command. "" is every other command's.
var urRepoOptions = map[string][]string{
	"":          {"<repo_id>"},
	"directory": {"<repo>", "--repo"},
	"mount":     {"--repo"},
	"record":    {"--repo"},
	"storage":   {"<repo>"},
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urEvsPlacesMethods)
}

type urEvsPlacesParams struct {
	Network string   `json:"network,omitempty"`
	Places  []string `json:"places"`
}

type urEvsPlace struct {
	RepoId sidecar.Id `json:"repo_id"`
	Ref    string     `json:"ref,omitempty"`
	Path   string     `json:"path,omitempty"`
}

type urEvsPlacesReply struct {
	Places []*urEvsPlace `json:"places"`
}

func urEvsPlacesMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	return []*sidecar.DaemonMethod{{
		Name: urMethodEvsPlaces, Network: true,
		Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &urEvsPlacesParams{}
			if err := decodeUrParams(call, params); err != nil {
				return nil, err
			}
			places := call.Sidecar.ReadablePlaces(ctx)
			reply := &urEvsPlacesReply{}
			for _, text := range params.Places {
				// a command may delete by what it names, so none takes the start of an id
				place, err := places.PlaceWhole(text, "")
				if err != nil {
					return nil, err
				}
				reply.Places = append(reply.Places, &urEvsPlace{RepoId: place.RepoId, Ref: place.Ref, Path: place.Path})
			}
			return reply, nil
		},
	}}
}

// The places that texts name. The daemon is asked only where one is no id.
func (self *urCli) evsPlaces(ctx context.Context, network string, texts []string) ([]*urEvsPlace, error) {
	places := []*urEvsPlace{}
	for _, text := range texts {
		if repoId, err := sidecar.ParseToolId(text); err == nil {
			places = append(places, &urEvsPlace{RepoId: repoId})
		}
	}
	if len(places) == len(texts) {
		return places, nil
	}
	reply := &urEvsPlacesReply{}
	if err := self.callDaemon(ctx, urMethodEvsPlaces, &urEvsPlacesParams{Network: network, Places: texts}, false, reply); err != nil {
		return nil, fmt.Errorf("%s is no repo id: %w", strings.Join(texts, ", "), err)
	}
	if len(reply.Places) != len(texts) || slices.ContainsFunc(reply.Places, func(place *urEvsPlace) bool { return place.RepoId == (sidecar.Id{}) }) {
		return nil, sidecar.ErrRepoNameUnknown
	}
	return reply.Places, nil
}

// Puts the ids of the repositories that a command's options name in the options. A path or a branch that came with one is
// the command's own where it takes one and got none.
func (self *urCli) readRepoOptions(ctx context.Context, name string, options docopt.Opts) error {
	keys, ok := urRepoOptions[name]
	if !ok {
		keys = urRepoOptions[""]
	}
	for _, key := range keys {
		var texts []string
		switch value := options[key].(type) {
		case string:
			texts = []string{value}
		case []string:
			texts = value
		}
		if len(texts) == 0 || slices.Contains(texts, "") {
			continue
		}
		places, err := self.evsPlaces(ctx, urOptionString(options, "--network"), texts)
		if err != nil {
			return err
		}
		ids := []string{}
		for _, place := range places {
			if place.Path != "" || place.Ref != "" {
				if len(places) != 1 {
					return sidecar.ErrRepoNameUnknown
				}
				if err := urTakePlace(options, "<path>", place.Path); err != nil {
					return err
				}
				if err := urTakePlace(options, "--ref", place.Ref); err != nil {
					return err
				}
			}
			ids = append(ids, place.RepoId.String())
		}
		if _, isList := options[key].([]string); isList {
			options[key] = ids
		} else {
			options[key] = ids[0]
		}
	}
	return nil
}

// Puts value in an option that a command has and got nothing for.
func urTakePlace(options docopt.Opts, key string, value string) error {
	if value == "" {
		return nil
	}
	held, has := options[key]
	switch held := held.(type) {
	case nil:
		if has {
			options[key] = value
			return nil
		}
	case string:
		if strings.Trim(held, "/") == value {
			return nil
		}
	case []string:
		if len(held) == 0 {
			options[key] = []string{value}
			return nil
		}
		if len(held) == 1 && held[0] == value {
			return nil
		}
	}
	return errors.New("this takes a repository, not a place in one: " + value)
}
