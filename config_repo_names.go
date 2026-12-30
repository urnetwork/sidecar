//go:build !ios_extension && !sidecar_http

// The names a network's admins give its repos (§11.12's display names; D-EVS-78's name clash). A name stays in the
// network's encrypted config, under the repo's id in the head's names file beside the devices' and the auth keys'
// names, and every device that reads the config shows it. No server stores or is sent one.
//
//	write   an Owner's or Admin's device, the person having confirmed it: the head is saved and named by a base as any
//	        config change is, several names in one. An empty name removes one
//	apart   a name is a line of text a person reads, never an authorization input: a policy names a repo by its label
//	        (the labels file), which this never writes, so naming a repo changes who may read nothing. Two repos may
//	        have one name
//	bound   a head names at most MaxCount repos, and one more is refused, since a repo's age says nothing of its use

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A name no config head takes for a repo.
	ErrConfigRepoNameInvalid = errors.New("a repo's name is one line of text of at most 128 bytes")
	// The head names as many repos as it may.
	ErrConfigRepoNamesFull = errors.New("the network's config names as many repos as it may")
)

// The bounds of a head's repo names.
type ConfigRepoNameSettings struct {
	NameMaxByteCount int
	MaxCount         int
}

// Fresh settings: names of 128 bytes, as the directory's (§16.11), 2,000 of them.
func DefaultConfigRepoNameSettings() *ConfigRepoNameSettings {
	return &ConfigRepoNameSettings{NameMaxByteCount: 128, MaxCount: 2000}
}

// name as the config keeps it, without the spaces around it; empty where it is empty, and ErrConfigRepoNameInvalid for
// text that is no single line of at most the bound.
func ConfigRepoNameOf(name string, settings *ConfigRepoNameSettings) (string, error) {
	if settings == nil {
		settings = DefaultConfigRepoNameSettings()
	}
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || settings.NameMaxByteCount < len(name) ||
		strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", ErrConfigRepoNameInvalid
	}
	return name, nil
}

// The repos the head names. A row this release cannot show, an id of another length or a name past its bound, is left
// out, since a name must not keep a device from the config that holds it.
func (self *ConfigHead) RepoNames() (map[Id]string, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	names := map[Id]string{}
	for _, row := range table.GetRepos() {
		repoId, err := IdFromBytes(row.GetRepoId())
		if err != nil {
			continue
		}
		if name, err := ConfigRepoNameOf(row.GetName(), nil); err == nil && name != "" {
			names[repoId] = name
		}
	}
	return names, nil
}

// This head with each repo named as names says, or unnamed for an empty one; every other name and file kept. The head
// itself where that is what it holds.
func (self *ConfigHead) withRepoNames(names map[Id]string, settings *ConfigRepoNameSettings) (*ConfigHead, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	held, err := self.RepoNames()
	if err != nil {
		return nil, err
	}
	next := maps.Clone(held)
	for repoId, name := range names {
		if name == "" {
			delete(next, repoId)
		} else {
			next[repoId] = name
		}
	}
	if maps.Equal(held, next) {
		return self, nil
	}
	if settings.MaxCount < len(next) && len(held) < len(next) {
		return nil, ErrConfigRepoNamesFull
	}
	edited := proto.Clone(table).(*protocol.ConfigNameTable)
	edited.Repos = nil
	for repoId, name := range next {
		edited.Repos = append(edited.Repos, &protocol.ConfigRepoName{RepoId: repoId.Bytes(), Name: name})
	}
	slices.SortFunc(edited.Repos, func(a *protocol.ConfigRepoName, b *protocol.ConfigRepoName) int {
		return cmp.Compare(string(a.GetRepoId()), string(b.GetRepoId()))
	})
	return self.withNameTable(edited)
}

// The repos the network's config names, as this device last verified it: false before it holds a verified head.
func (self *Sidecar) RepoNames() (map[Id]string, bool) {
	_, head, ok := self.computeConfigHead()
	if !ok {
		return nil, false
	}
	names, err := head.RepoNames()
	return names, err == nil
}

// RepoNames less the repos the network's log no longer holds or holds deleted, whose rows a config may keep: what a name
// typed by a person may mean. False before this device holds a verified head.
func (self *Sidecar) StandingRepoNames() (map[Id]string, bool) {
	names, ok := self.RepoNames()
	if !ok {
		return nil, false
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil, false
	}
	state := authority.client.State()
	if state == nil {
		return nil, false
	}
	return standingRepoNames(state, names), true
}

// names less the repos state no longer holds or holds deleted.
func standingRepoNames(state *ConfigState, names map[Id]string) map[Id]string {
	maps.DeleteFunc(names, func(repoId Id, _ string) bool {
		row := state.Repo(repoId)
		return row == nil || !aclRepoRowStands(row)
	})
	return names
}

// StandingRepoNames for what cannot go on without them: a device that holds no head yet reads the one its newest base
// names. After a restart it holds none until something asks for it, and on a quiet device nothing does. A config without a
// base names nothing.
func (self *Sidecar) readStandingRepoNames(ctx context.Context) (map[Id]string, error) {
	if names, ok := self.StandingRepoNames(); ok {
		return names, nil
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok || authority.client == nil || authority.client.args == nil {
		return nil, ErrSidecarActNoAuthority
	}
	client := authority.client
	if fork := client.Fork(); fork != nil {
		return nil, fmt.Errorf("%w: the network's log is forked", ErrConfigHeadUnavailable)
	}
	state := client.State()
	if state == nil {
		return nil, ErrSidecarActNoAuthority
	}
	base := state.Base()
	if base == nil {
		return map[Id]string{}, nil
	}
	if client.args.Heads == nil {
		return nil, fmt.Errorf("%w: no config head reader", ErrConfigHeadUnavailable)
	}
	head, err := client.args.Heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	names, err := head.RepoNames()
	if err != nil {
		return nil, err
	}
	return standingRepoNames(state, names), nil
}

// Names repos for everyone who reads the network's config, or removes a repo's name for an empty one: a person's
// confirmed act on an Owner's or Admin's device, done once the base naming the head is published. The names go into
// the encrypted head alone. ErrSidecarActMode for any other origin, ErrConfigRepoNameInvalid, a repo the network's log
// does not hold included, ErrServiceSettingsSigner's refusal for a device that is no admin's, and the writer's own
// errors.
func (self *Sidecar) SetRepoNames(ctx context.Context, names map[Id]string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return ErrSidecarActNoAuthority
	}
	state := authority.client.State()
	if state == nil {
		return ErrSidecarActNoAuthority
	}
	for repoId, name := range names {
		if row := state.Repo(repoId); row == nil || name != "" && !aclRepoRowStands(row) {
			return fmt.Errorf("%w: the network holds no repo %s", ErrConfigRepoNameInvalid, repoId)
		}
	}
	return self.saveRepoNames(ctx, names)
}

// SetRepoNames' save, for a caller that holds the person's confirmed act: a merge also names the repos it is about to
// create.
func (self *Sidecar) saveRepoNames(ctx context.Context, names map[Id]string) error {
	settings := DefaultConfigRepoNameSettings()
	next := map[Id]string{}
	for repoId, text := range names {
		name, err := ConfigRepoNameOf(text, settings)
		if err != nil {
			return err
		}
		next[repoId] = name
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return ErrSidecarActNoAuthority
	}
	state := authority.client.State()
	if state == nil {
		return ErrSidecarActNoAuthority
	}
	identity := self.Identity()
	if identity == nil {
		return ErrSidecarNoIdentity
	}
	if err := configServiceSettingsSigner(state, identity.SidecarId); err != nil {
		return err
	}
	writer := authority.client.ConfirmedWriter()
	if writer == nil {
		return errors.New("no config writer runs for this network on this device")
	}
	_, err := writer.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		return head.withRepoNames(next, settings)
	})
	if errors.Is(err, ErrConfigWriterNothing) {
		// the config names them so already
		return nil
	}
	return err
}
