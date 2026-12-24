// Which authorization log a repo's key records are of (§7.9's join row, §10.5's merge row).
//
// A device that joins another store follows that store's log and keeps its keychain, so its records of a repo can be of
// another log than the state a flow runs at. Beside them stands the log they are of, A_0. A flow that takes, rotates or
// hands on a repo's keys runs only at a state of that log. The records themselves stay as they are, and what they open
// stays readable, since a device reads by them what it kept.
//
//	written  at the first flow whose state is of the records' log: the pin of the newest generation this device
//	         accepted, a carried one's by its form's (movedFloor), lies on the state's chain
//	unsure   a pin before what the state retains tells nothing. Records with no log named are then of the log the
//	         device enrolled in, the only one it followed before its first join
//	moved    a verified GroupForm that carries the ladder of the records' log takes them along (adoptReformInFlow)

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

// The repo's key records are of another log than the state. Nothing of the two compares, so it is no fork.
var errGkmOtherLog = fmt.Errorf("%w: the repo's key records are of another log", ErrGkmAuthOffChain)

// A verified state that tells which log it is of: A_0, the SHA-256 of its Signed Genesis. ConfigState does. The records
// of a state that doesn't are judged by their pins alone.
type GkmLogView interface {
	GenesisSha256() []byte
}

// The state's A_0, nil for a state that doesn't tell it.
func gkmStateLog(state GkmAuthView) []byte {
	if view, ok := state.(GkmLogView); ok {
		if log := view.GenesisSha256(); len(log) == sha256.Size {
			return log
		}
	}
	return nil
}

// The keychain name of the log a repo's records are of.
func gkmLogRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "log")
}

// The log the repo's records are of, nil where none is named yet.
func (self *GkmGroupClient) recordsLog(repoId Id) ([]byte, error) {
	encoded, err := self.getRecord(gkmLogRecordName(repoId))
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(encoded) != 1+sha256.Size || encoded[0] != gkmRecordVersion {
		return nil, fmt.Errorf("%w: the log of a repo's records", ErrGkmMalformed)
	}
	return encoded[1:], nil
}

// Names the log the repo's records are of.
func (self *GkmGroupClient) putRecordsLog(repoId Id, log []byte) error {
	defer lockGkmRepoRecords(repoId)()
	if err := self.records.checkForgotten(repoId); err != nil {
		return err
	}
	return self.args.Secrets.Put(gkmLogRecordName(repoId), append([]byte{gkmRecordVersion}, log...))
}

// Nil where the repo's records are of state's log, or this device holds none; errGkmOtherLog where they are of
// another. The caller holds the group's flow.
func (self *gkmGroupManager) checkRecordsLog(state GkmAuthView) error {
	client := self.client
	log := gkmStateLog(state)
	if log == nil {
		return nil
	}
	named, err := client.recordsLog(self.repoId)
	if err != nil {
		return err
	}
	if named != nil {
		if !bytes.Equal(named, log) {
			return errGkmOtherLog
		}
		return nil
	}
	pins, err := client.repoPins(self.repoId)
	if errors.Is(err, ErrGkmKeyMissing) || err == nil && pins.generation == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	floor, _, moved, err := self.movedFloor(pins, pins.generation)
	if err != nil {
		return err
	}
	if !moved {
		held, err := client.heldGeneration(self.repoId, pins.generation)
		if errors.Is(err, ErrGkmKeyMissing) {
			return nil
		}
		if err != nil {
			return err
		}
		floor = held.generation.Rotate.GetAuth()
	}
	switch standing := gkmPinStanding(state, floor); {
	case errors.Is(standing, ErrGkmAuthOffChain):
		return errGkmOtherLog
	case errors.Is(standing, ErrGkmAuthAhead):
		// the state may lag its own log: each flow waits by the pin's position
		return nil
	case standing != nil && client.args.EnrolledLog != nil:
		if enrolled := client.args.EnrolledLog(); len(enrolled) != 0 && !bytes.Equal(enrolled, log) {
			return errGkmOtherLog
		}
	}
	return client.putRecordsLog(self.repoId, log)
}

// Whether forms verified at state may take the repo's records along: one that carries another log's ladder only where
// the records are of that log, and any other only where they are of state's. carried is the form of the walk that
// carries a ladder, the nearest to this device's group, nil for none. Records with no log named go with either, as their
// ladder still has to match the form's.
func (self *gkmGroupManager) checkFormLog(state GkmAuthView, carried *gkmVerifiedForm) error {
	if carried == nil {
		return self.checkRecordsLog(state)
	}
	named, err := self.client.recordsLog(self.repoId)
	if err != nil || named == nil || bytes.Equal(named, carried.moved.SourceGenesis[:]) {
		return err
	}
	return errGkmOtherLog
}
