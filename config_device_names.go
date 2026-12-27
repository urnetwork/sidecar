//go:build !ios_extension && !sidecar_http

// The names a network's admins give its devices (§7.7): the row in the config head's names file that ConfigNames reads a
// device's client name from, which its private name comes from (§12.9).
//
//	write   an Owner's or Admin's device, the person having confirmed it, of any device the network holds: the head is
//	        saved and named by a base as any config change is. An empty name removes one
//	bound   a name is what ValidateConfigClientName takes, so no name a platform host, a burner or a Team scope has. Two
//	        devices may be given one name: the one admitted later shows it with -2, -3 and on
//	sealed  the names file is content of the config repo: no server stores or is sent a name

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A device to name that the network does not hold, or holds no longer.
var ErrConfigDeviceNameUnknown = errors.New("the network holds no such device")

// The names file with table in it, or without the file where table names nothing.
func (self *ConfigHead) withNameTable(table *protocol.ConfigNameTable) (*ConfigHead, error) {
	if len(table.GetNames()) == 0 && len(table.GetAuthKeys()) == 0 && len(table.GetRepos()) == 0 {
		return self.WithFile(ConfigHeadNamesPath, nil)
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(table)
	if err != nil {
		return nil, err
	}
	return self.WithFile(ConfigHeadNamesPath, data)
}

// This head with sidecarId named name, or unnamed for an empty one; every other name and file kept. The head itself
// where that is what it holds. Checks nothing of the name.
func (self *ConfigHead) withDeviceName(sidecarId Id, name string) (*ConfigHead, error) {
	table, err := self.Names()
	if err != nil {
		return nil, err
	}
	edited := proto.Clone(table).(*protocol.ConfigNameTable)
	edited.Names = slices.DeleteFunc(edited.Names, func(row *protocol.ConfigName) bool {
		return bytes.Equal(row.GetSidecarId(), sidecarId.Bytes())
	})
	if name != "" {
		edited.Names = append(edited.Names, &protocol.ConfigName{SidecarId: sidecarId.Bytes(), Name: name})
	}
	// in id order, so a name given again changes nothing
	slices.SortFunc(edited.Names, func(a *protocol.ConfigName, b *protocol.ConfigName) int {
		return bytes.Compare(a.GetSidecarId(), b.GetSidecarId())
	})
	if slices.EqualFunc(edited.Names, table.GetNames(), func(a *protocol.ConfigName, b *protocol.ConfigName) bool {
		return proto.Equal(a, b)
	}) {
		return self, nil
	}
	return self.withNameTable(edited)
}

// Names a device for everyone who reads the network's config, or removes its name for an empty one: a person's
// confirmed act on an Owner's or Admin's device, done once the base naming the head is published. Answers the name the
// network shows for it, which carries a suffix where a device admitted earlier has the same. ErrSidecarActMode for any
// other origin, ErrConfigClientNameInvalid and ErrConfigClientNameReserved, ErrConfigDeviceNameUnknown,
// ErrServiceSettingsSigner's refusal for a device that is no admin's, and the writer's own errors.
func (self *Sidecar) SetDeviceName(ctx context.Context, sidecarId Id, name string, origin SidecarActOrigin) (string, error) {
	if origin != SidecarActConfirmed {
		return "", ErrSidecarActMode
	}
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return "", ErrSidecarActNoAuthority
	}
	state := authority.client.State()
	if state == nil {
		return "", ErrSidecarActNoAuthority
	}
	if name != "" {
		if err := ValidateConfigClientName(name, state.TeamScopeLabels()); err != nil {
			return "", err
		}
		// a name may be taken back from a device that is gone, and given to none
		if _, standing := state.standingSidecar(sidecarId, state.TimeMs()); !standing {
			return "", fmt.Errorf("%w: %s", ErrConfigDeviceNameUnknown, sidecarId)
		}
	}
	identity := self.Identity()
	if identity == nil {
		return "", ErrSidecarNoIdentity
	}
	if err := configServiceSettingsSigner(state, identity.SidecarId); err != nil {
		return "", err
	}
	writer := authority.client.ConfirmedWriter()
	if writer == nil {
		return "", errors.New("no config writer runs for this network on this device")
	}
	shown := ""
	_, err := writer.SaveHead(ctx, func(head *ConfigHead) (*ConfigHead, error) {
		next, err := head.withDeviceName(sidecarId, name)
		if err != nil || name == "" {
			return next, err
		}
		table, err := next.Names()
		if err != nil {
			return nil, err
		}
		// one refused row hides every name: the error says whose it is
		labels, err := ConfigNames(table, state.Rows().GetSidecars(), state.TeamScopeLabels())
		if err != nil {
			return nil, err
		}
		shown = labels[sidecarId]
		return next, nil
	})
	if err != nil && !errors.Is(err, ErrConfigWriterNothing) {
		return "", err
	}
	return shown, nil
}
