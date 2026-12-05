//go:build !ios_extension && !sidecar_http && !js

// The first desktop list is a separate, local act from acknowledging the person-wide listeners disclosure
// (DESIGN-COMPUTE §26.6). This record lives in the desktop's own sealed state, never in EVS or a member's vault.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

const listenersDesktopConfirmationDomain = "urnetwork/listeners-first-list/v1\x00"

var errListenersDesktopConfirmation = errors.New("listeners: this desktop has not confirmed the current first list")

// The admitted member desktop whose local act is held here. No tagged or cloud sidecar gets this scope.
type listenersDesktopScope struct {
	networkId Id
	sidecarId Id
	memberId  Id
}

// IDs and the content digest have fixed lengths. A copied record cannot confirm a different network, member or desktop.
type listenersDesktopConfirmation struct {
	store SidecarStore
	scope listenersDesktopScope
}

// A fresh local reader of the sealed state. The caller constructs scope from verified admission, not from UI input.
func openListenersDesktopConfirmation(store SidecarStore, scope listenersDesktopScope) (*listenersDesktopConfirmation, error) {
	if store == nil || scope.networkId == (Id{}) || scope.sidecarId == (Id{}) || scope.memberId == (Id{}) {
		return nil, errListenersDesktopConfirmation
	}
	local, err := store.Directory("network-"+scope.networkId.String(), "")
	if err != nil {
		return nil, err
	}
	return &listenersDesktopConfirmation{store: local, scope: scope}, nil
}

// Each distinct desktop/member has its own slot even where a test reopens the same sealed store.
func (self *listenersDesktopConfirmation) name() string {
	return "first-list-" + self.scope.sidecarId.String() + "-" + self.scope.memberId.String()
}

// The original record's exact scope. A record that does not fit is not silently treated as a known confirmation.
func (self *listenersDesktopConfirmation) header() []byte {
	return bytes.Join([][]byte{[]byte(listenersDesktopConfirmationDomain),
		self.scope.networkId.Bytes(), self.scope.sidecarId.Bytes(), self.scope.memberId.Bytes()}, nil)
}

// Verifies the complete authenticated record, including its scope. Missing is unconfirmed, an unreadable record fails closed.
func (self *listenersDesktopConfirmation) held() (bool, error) {
	reader, err := self.store.Open(self.name())
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer reader.Close()
	header := self.header()
	expected := len(header) + sha256.Size
	data, err := io.ReadAll(io.LimitReader(reader, int64(expected)+1))
	if err != nil {
		return false, err
	}
	if len(data) != expected || !bytes.HasPrefix(data, header) || bytes.Equal(data[len(header):], make([]byte, sha256.Size)) {
		return false, fmt.Errorf("%w: malformed sealed first-list record", errListenersDesktopConfirmation)
	}
	return true, nil
}

// Commits once after the person sees this desktop's current list. The current digest is derived by the publisher;
// neither a remote agent nor a stale preview can confirm, and an existing confirmation is not rewritten.
func (self *listenersDesktopConfirmation) confirm(
	shown, current [sha256.Size]byte, origin SidecarActOrigin, harnessAncestor bool,
) error {
	if origin != SidecarActConfirmed || harnessAncestor {
		return ErrSidecarActMode
	}
	if shown == ([sha256.Size]byte{}) || shown != current {
		return errListenersDesktopConfirmation
	}
	if held, err := self.held(); held || err != nil {
		return err
	}
	writer, err := self.store.Create(self.name())
	if err != nil {
		return err
	}
	defer writer.Close()
	data := append(self.header(), current[:]...)
	if count, err := writer.Write(data); err != nil {
		return err
	} else if count != len(data) {
		return io.ErrShortWrite
	}
	return writer.Commit()
}
