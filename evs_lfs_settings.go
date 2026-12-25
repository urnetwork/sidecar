//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The git-lfs store's settings file (§11.11's prune row; plan-EVS2-lfs-settings, QD-258; EVS2-M10-28): a versioned file
// `settings` at ur/lfs's root, one path component of those 8 bytes, which no object's 2-character first directory can
// be, written at versioning 0 in every repo though the store's objects are 1, as one inline record. Its body is
//
//	message EvsLfsSettings { uint32 window_days = 1; }
//
// marshaled deterministically and sealed as any file, so it needs no §2.8 row. Until evs.proto carries the message
// (design-records), the field is encoded and read here by its wire form, which is byte-equal to the message's
// deterministic marshal.
//
//	window   N is LfsPruneWindow (30 days) when the file was never written, when an admin removed it and when window_days
//	         is 0; 1 to 6 read as the floor,
//	         LfsPruneWindowFloor (7 days); 7 or more as written. The tip check's 5-day freshness rests on N >= 7, so no
//	         value reads below the floor
//	signer   a version, a removal among them, counts only if its push's signer held repo admin (§8.8) at its signed
//	         time in the state the reader holds; any other alarms and is passed over, the newest version an admin signed
//	         standing, found by the path's history, at most LfsSettingsVersionMaxCount versions of it
//	unknown  where versions stand and none an admin signed is found, or it does not decode, the window is unknown
//	         (ErrEvsLfsWindowUnknown) and nothing is pruned: any writer of ur/lfs may write over the file, and the window
//	         an admin set below may be longer than the default
//	write    `ur evs lfs window <days>` writes it, 7 to LfsWindowMaxDays (365), as the store's reserved writer at
//	         versioning 0
//	read     a version is read into a blob, past its budget in the sealed store (blob.go), and decoded from it field
//	         by field, an unknown field's bytes skipped as they are read: nothing bounds the file, which any writer of
//	         ur/lfs may put before a reader judges its signer, so none is held whole in RAM (owner decision 815)
//
// Desktop legs only. Package-level functions are safe for concurrent use.

package sidecar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// The settings file's path on ur/lfs, an identifier.
const EvsLfsSettingsPath = "settings"

// The most settings versions no admin signed that one read alarms.
const evsLfsAlarmMaxCount = 16

var (
	// A window the command refuses: under 7 days or past LfsWindowMaxDays.
	ErrEvsLfsWindowInvalid = errors.New("evs: a git-lfs prune window outside 7 to 365 days")
	// The settings file was written, and the window an admin set in it can't be told: nothing is pruned.
	ErrEvsLfsWindowUnknown = errors.New("evs: the git-lfs prune window an admin set can't be read")
)

// EvsLfsSettings{window_days} as its deterministic marshal: field 1 a varint, absent for 0.
func EncodeEvsLfsSettings(windowDays uint32) []byte {
	if windowDays == 0 {
		return []byte{}
	}
	encoded := protowire.AppendTag(nil, 1, protowire.VarintType)
	return protowire.AppendVarint(encoded, uint64(windowDays))
}

// An EvsLfsSettings body's window_days: unknown fields skipped, as any proto reader does; bytes that do not parse are
// an error, with which a prune removes nothing.
func DecodeEvsLfsSettings(body []byte) (uint32, error) {
	return decodeEvsLfsSettingsFrom(bytes.NewReader(body))
}

// DecodeEvsLfsSettings over a reader, a field at a time: an unknown field's bytes, and a group's fields to its end,
// are skipped as they are read, never held (the file header's read row).
func decodeEvsLfsSettingsFrom(body io.Reader) (uint32, error) {
	reader := bufio.NewReader(body)
	windowDays := uint32(0)
	// the field numbers of the groups being skipped, innermost last
	groups := []protowire.Number{}
	for {
		tag, err := binary.ReadUvarint(reader)
		if errors.Is(err, io.EOF) && len(groups) == 0 {
			return windowDays, nil
		}
		number, wireType := protowire.DecodeTag(tag)
		if err != nil || number < protowire.MinValidNumber {
			return 0, fmt.Errorf("%w: a git-lfs settings file's tag", ErrEvsPushInvalid)
		}
		switch {
		case len(groups) == 0 && number == 1 && wireType == protowire.VarintType:
			value, err := binary.ReadUvarint(reader)
			if err != nil || uint64(^uint32(0)) < value {
				return 0, fmt.Errorf("%w: a git-lfs settings file's window_days", ErrEvsPushInvalid)
			}
			windowDays = uint32(value)
		case wireType == protowire.VarintType:
			_, err = binary.ReadUvarint(reader)
		case wireType == protowire.Fixed32Type:
			_, err = reader.Discard(4)
		case wireType == protowire.Fixed64Type:
			_, err = reader.Discard(8)
		case wireType == protowire.BytesType:
			var length uint64
			if length, err = binary.ReadUvarint(reader); err == nil {
				if math.MaxInt64 < length {
					err = io.ErrUnexpectedEOF
				} else {
					_, err = io.CopyN(io.Discard, reader, int64(length))
				}
			}
		case wireType == protowire.StartGroupType:
			groups = append(groups, number)
		case wireType == protowire.EndGroupType && 0 < len(groups) && groups[len(groups)-1] == number:
			groups = groups[:len(groups)-1]
		default:
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return 0, fmt.Errorf("%w: a git-lfs settings file's field %d", ErrEvsPushInvalid, number)
		}
	}
}

// N for window_days: see the file header.
func EvsLfsWindow(windowDays uint32, settings *EvsSettings) time.Duration {
	switch {
	case windowDays == 0:
		return settings.LfsPruneWindow
	case time.Duration(windowDays)*24*time.Hour < settings.LfsPruneWindowFloor:
		return settings.LfsPruneWindowFloor
	}
	return time.Duration(windowDays) * 24 * time.Hour
}

// The window the store's settings file sets, read now: the default where none was ever written and where an admin removed
// it. A version, a removal among them, counts only if its push's signer held repo admin by isAdmin (nil: none is
// checked, which only a test passes), each newer one alarming through alarm. ErrEvsLfsWindowUnknown where versions stand
// and none that counts was found or read: a window longer than the default may stand below, so nothing is pruned by one.
func (self *EvsLfsStore) Window(ctx context.Context, isAdmin func(signerId Id, signedAt time.Time) bool, alarm func(err error)) (time.Duration, error) {
	version, err := self.adminSettings(ctx, isAdmin, alarm)
	if err != nil {
		return 0, err
	}
	if version == nil || version.Removed {
		return self.settings.LfsPruneWindow, nil
	}
	// the version's bytes in a blob, in memory within its budget and past it in the sealed store (the file header's
	// read row)
	body := NewBlobWriter(self.repo.client.args.Store, nil)
	defer body.Abort()
	if _, err := self.repo.ReadVersion(ctx, &EvsReadArgs{RefName: EvsLfsRefName, Path: EvsLfsSettingsPath, Version: version.Version}, body); err != nil {
		return 0, err
	}
	content, err := body.Blob()
	if err != nil {
		return 0, err
	}
	defer content.Close()
	reader := content.Reader()
	defer reader.Close()
	windowDays, err := decodeEvsLfsSettingsFrom(reader)
	if err != nil {
		if alarm != nil {
			alarm(err)
		}
		return 0, fmt.Errorf("%w: version %d: %w", ErrEvsLfsWindowUnknown, version.Version, err)
	}
	return EvsLfsWindow(windowDays, self.settings), nil
}

// The newest version of the settings file a repo admin signed by isAdmin, each newer one no admin signed alarming, the
// first evsLfsAlarmMaxCount of them: nil where the file was never written, ErrEvsLfsWindowUnknown where none is found
// in LfsSettingsVersionMaxCount versions.
func (self *EvsLfsStore) adminSettings(ctx context.Context, isAdmin func(signerId Id, signedAt time.Time) bool, alarm func(err error)) (*EvsHistoryVersion, error) {
	args := &EvsReadArgs{RefName: EvsLfsRefName, Path: EvsLfsSettingsPath, Fresh: true, VersionCount: 1}
	for count := 0; ; {
		history, err := self.repo.History(ctx, args)
		if errors.Is(err, ErrEvsPathAbsent) && count == 0 {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, version := range history.Versions {
			if isAdmin == nil || isAdmin(version.SignerSidecarId, version.Time) {
				return version, nil
			}
			if count < evsLfsAlarmMaxCount {
				evsLfsAlarmUnsigned(alarm, version.Version)
			}
			count += 1
		}
		if !history.More() || self.settings.LfsSettingsVersionMaxCount <= count {
			return nil, fmt.Errorf("%w: none of its newest %d versions is an admin's", ErrEvsLfsWindowUnknown, count)
		}
		args.Fresh, args.After = false, history
	}
}

// Alarms a settings version no repo admin signed, which a reader passes over.
func evsLfsAlarmUnsigned(alarm func(err error), version uint64) {
	if alarm != nil {
		alarm(fmt.Errorf("a git-lfs settings version %d no repo admin signed: passed over for the newest version an admin signed", version))
	}
}

// Writes the settings file with windowDays, 7 to LfsWindowMaxDays: `ur evs lfs window <days>`. A write that moved
// under it answers the planner's *EvsPathConflictError, and the command reads and writes again.
func (self *EvsLfsStore) SetWindow(ctx context.Context, windowDays uint32) (*EvsWritePathsResult, error) {
	if time.Duration(windowDays)*24*time.Hour < self.settings.LfsPruneWindowFloor || self.settings.LfsWindowMaxDays < windowDays {
		return nil, fmt.Errorf("%w: %d days", ErrEvsLfsWindowInvalid, windowDays)
	}
	write := &EvsPathWrite{
		Path:    EvsLfsSettingsPath,
		Content: bytes.NewReader(EncodeEvsLfsSettings(windowDays)),
		// versioning 0, though the store's objects are 1 (QD-258)
		Options: &EvsWriteOptions{Reserved: EvsReservedLfs, Versioning: EvsVersioningOn},
	}
	return self.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}})
}
