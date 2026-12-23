//go:build !ios_extension && !sidecar_http

// The names a team's admins give its auth keys (§7.5; QD-1763). A name stays in the network's encrypted config, under
// the key's id in the head's names file, and every device that reads the config shows it once it has synced. The server
// makes the key and lists it, and neither stores nor is sent the name.
//
//	write   an Owner's or Admin's device, the person having confirmed it: the head is saved and named by a base as any
//	        config change is. An empty name removes one, as revoking the key does
//	bound   a name is a line of text a person reads, never an authorization input. The table keeps the newest
//	        MaxCount keys: an id starts with its key's creation time, so the oldest go first, whose keys have long expired

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A name no config head takes for an auth key.
var ErrConfigAuthKeyNameInvalid = errors.New("an auth key's name is one line of text of at most 64 characters")

// The bounds of a head's auth key names.
type ConfigAuthKeyNameSettings struct {
	NameMaxRuneCount int
	MaxCount         int
}

// Fresh settings: names of 64 characters, 2,000 of them.
func DefaultConfigAuthKeyNameSettings() *ConfigAuthKeyNameSettings {
	return &ConfigAuthKeyNameSettings{NameMaxRuneCount: 64, MaxCount: 2000}
}

// name as the config keeps it, without the spaces around it; empty where it is empty, and ErrConfigAuthKeyNameInvalid
// for text that is no single line of at most the bound.
func ConfigAuthKeyNameOf(name string, settings *ConfigAuthKeyNameSettings) (string, error) {
	if settings == nil {
		settings = DefaultConfigAuthKeyNameSettings()
	}
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) || settings.NameMaxRuneCount < utf8.RuneCountInString(name) ||
		strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", ErrConfigAuthKeyNameInvalid
	}
	return name, nil
}

// The auth keys the head names. A row this release cannot show, an id of another length or a name past its bound, is
// left out, since a label must not keep a device from the config that holds it.
func (self *ConfigHead) AuthKeyNames() (map[Id]string, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	names := map[Id]string{}
	for _, row := range table.GetAuthKeys() {
		authKeyId, err := IdFromBytes(row.GetAuthKeyId())
		if err != nil {
			continue
		}
		if name, err := ConfigAuthKeyNameOf(row.GetName(), nil); err == nil && name != "" {
			names[authKeyId] = name
		}
	}
	return names, nil
}

// This head with authKeyId named name, or unnamed for an empty one; every other name and file kept. The head itself
// where that is what it holds.
func (self *ConfigHead) withAuthKeyName(authKeyId Id, name string, settings *ConfigAuthKeyNameSettings) (*ConfigHead, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	held, err := self.AuthKeyNames()
	if err != nil {
		return nil, err
	}
	if held[authKeyId] == name {
		return self, nil
	}
	delete(held, authKeyId)
	if name != "" {
		held[authKeyId] = name
	}
	edited := proto.Clone(table).(*protocol.ConfigNameTable)
	edited.AuthKeys = nil
	for keyId, keyName := range held {
		edited.AuthKeys = append(edited.AuthKeys, &protocol.ConfigAuthKeyName{AuthKeyId: keyId.Bytes(), Name: keyName})
	}
	slices.SortFunc(edited.AuthKeys, func(a *protocol.ConfigAuthKeyName, b *protocol.ConfigAuthKeyName) int {
		return cmp.Compare(string(a.GetAuthKeyId()), string(b.GetAuthKeyId()))
	})
	if over := len(edited.AuthKeys) - max(settings.MaxCount, 1); 0 < over {
		edited.AuthKeys = edited.AuthKeys[over:]
	}
	if len(edited.GetNames()) == 0 && len(edited.GetAuthKeys()) == 0 && len(edited.GetRepos()) == 0 {
		return self.WithFile(ConfigHeadNamesPath, nil)
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(edited)
	if err != nil {
		return nil, err
	}
	return self.WithFile(ConfigHeadNamesPath, data)
}

// The auth keys the network's config names, as this device last verified it: false before it holds a verified head.
func (self *Sidecar) AuthKeyNames() (map[Id]string, bool) {
	_, head, ok := self.computeConfigHead()
	if !ok {
		return nil, false
	}
	names, err := head.AuthKeyNames()
	return names, err == nil
}

// Names authKeyId for everyone who reads the network's config, or removes its name for an empty one: a person's
// confirmed act on an Owner's or Admin's device, done once the base naming the head is published. The name goes into
// the encrypted head alone. ErrSidecarActMode for any other origin, ErrConfigAuthKeyNameInvalid,
// ErrServiceSettingsSigner's refusal for a device that is no admin's, and the writer's own errors.
func (self *Sidecar) SetAuthKeyName(ctx context.Context, authKeyId Id, name string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	settings := DefaultConfigAuthKeyNameSettings()
	name, err := ConfigAuthKeyNameOf(name, settings)
	if err != nil {
		return err
	}
	if authKeyId == (Id{}) {
		return fmt.Errorf("%w: no auth key", ErrConfigAuthKeyNameInvalid)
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
	_, err = writer.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		return head.withAuthKeyName(authKeyId, name, settings)
	})
	if errors.Is(err, ErrConfigWriterNothing) {
		// the config names it so already
		return nil
	}
	return err
}
