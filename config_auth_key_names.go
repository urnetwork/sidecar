//go:build !ios_extension && !sidecar_http

// The names a team's admins give its auth keys (§7.5; QD-1763). A name stays in the network's encrypted config, under
// the key's id in the head's names file, and every device that reads the config shows it once it has synced. The server
// makes the key and lists it, and neither stores nor is sent the name.
//
//	write   an Owner's or Admin's device, the person having confirmed it: the head is saved and named by a base as any
//	        config change is. An empty name removes one
//	device  a pre-approved key's name stands beside the Delegation that its devices were let in by, so that each of them
//	        shows it, and keeps it once the key has ended (device_let_in.go)
//	bound   a name is a line of text a person reads, never an authorization input. The table keeps the newest
//	        MaxCount keys: an id starts with its key's creation time, so the oldest go first, whose keys have long expired

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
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

// An auth key as the network's config names it.
type AuthKeyNamed struct {
	Name string
	// The Delegation that a pre-approved key's devices are let in by, nil for any other key.
	DelegationId []byte
}

// The auth keys that AuthKeyNames shows, each with its Delegation.
func (self *ConfigHead) authKeysNamed() (map[Id]*AuthKeyNamed, error) {
	names, err := self.AuthKeyNames()
	if err != nil {
		return nil, err
	}
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	named := map[Id]*AuthKeyNamed{}
	for _, row := range table.GetAuthKeys() {
		authKeyId := configIdOrZero(row.GetAuthKeyId())
		if name := names[authKeyId]; name != "" {
			named[authKeyId] = &AuthKeyNamed{Name: name, DelegationId: bytes.Clone(row.GetDelegationId())}
		}
	}
	return named, nil
}

// This head with authKeyId named name, or unnamed for an empty one; every other name and file kept. delegationId is a
// pre-approved key's, nil for what the head holds of it. The head itself where that is what it holds.
func (self *ConfigHead) withAuthKeyName(authKeyId Id, delegationId []byte, name string, settings *ConfigAuthKeyNameSettings) (*ConfigHead, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	held, err := self.AuthKeyNames()
	if err != nil {
		return nil, err
	}
	edited := proto.Clone(table).(*protocol.ConfigNameTable)
	edited.AuthKeys = nil
	heldDelegationId := []byte(nil)
	for _, row := range table.GetAuthKeys() {
		switch keyId := configIdOrZero(row.GetAuthKeyId()); {
		case held[keyId] == "":
			// no release shows it
		case keyId == authKeyId:
			heldDelegationId = row.GetDelegationId()
		default:
			edited.AuthKeys = append(edited.AuthKeys, &protocol.ConfigAuthKeyName{
				AuthKeyId: keyId.Bytes(), Name: held[keyId], DelegationId: bytes.Clone(row.GetDelegationId()),
			})
		}
	}
	if len(delegationId) == 0 {
		delegationId = heldDelegationId
	}
	if held[authKeyId] == name && bytes.Equal(delegationId, heldDelegationId) {
		return self, nil
	}
	if name != "" {
		edited.AuthKeys = append(edited.AuthKeys, &protocol.ConfigAuthKeyName{
			AuthKeyId: authKeyId.Bytes(), Name: name, DelegationId: bytes.Clone(delegationId),
		})
	}
	slices.SortFunc(edited.AuthKeys, func(a *protocol.ConfigAuthKeyName, b *protocol.ConfigAuthKeyName) int {
		return cmp.Compare(string(a.GetAuthKeyId()), string(b.GetAuthKeyId()))
	})
	if over := len(edited.AuthKeys) - max(settings.MaxCount, 1); 0 < over {
		edited.AuthKeys = edited.AuthKeys[over:]
	}
	return self.withNameTable(edited)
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

// AuthKeyNames, each with the Delegation that its devices are let in by.
func (self *Sidecar) AuthKeysNamed() (map[Id]*AuthKeyNamed, bool) {
	_, head, ok := self.computeConfigHead()
	if !ok {
		return nil, false
	}
	named, err := head.authKeysNamed()
	return named, err == nil
}

// Names authKeyId for everyone who reads the network's config, or removes its name for an empty one: a person's
// confirmed act on an Owner's or Admin's device, done once the base naming the head is published. The name goes into
// the encrypted head alone. ErrSidecarActMode for any other origin, ErrConfigAuthKeyNameInvalid,
// ErrServiceSettingsSigner's refusal for a device that is no admin's, and the writer's own errors.
func (self *Sidecar) SetAuthKeyName(ctx context.Context, authKeyId Id, name string, origin SidecarActOrigin) error {
	return self.SetPreApprovedAuthKeyName(ctx, authKeyId, nil, name, origin)
}

// SetAuthKeyName for a pre-approved key, whose devices show the name by their Delegation, delegationId.
func (self *Sidecar) SetPreApprovedAuthKeyName(ctx context.Context, authKeyId Id, delegationId []byte, name string, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	settings := DefaultConfigAuthKeyNameSettings()
	name, err := ConfigAuthKeyNameOf(name, settings)
	if err != nil {
		return err
	}
	if authKeyId == (Id{}) || len(delegationId) != 0 && len(delegationId) != sha256.Size {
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
		return head.withAuthKeyName(authKeyId, delegationId, name, settings)
	})
	if errors.Is(err, ErrConfigWriterNothing) {
		// the config names it so already
		return nil
	}
	return err
}
