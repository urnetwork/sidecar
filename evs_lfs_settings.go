//go:build !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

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
//	signer   a version, a removal among them, counts only if its push's signer held repo admin (§8.8) at the push's
//	         auth pin; any other alarms and is passed over, the newest version an admin signed standing, found by the
//	         path's history, at most LfsSettingsVersionMaxCount versions of it
//	unsure   what a prune would act on is never guessed (ErrEvsLfsWindowUnsure): a standing version that does not parse,
//	         a signer whose rights at its pin the reader's rows no longer tell (EvsLfsRepoAdmin), and versions of which
//	         none an admin signed is found each leave the window unknown and nothing is pruned: any writer of ur/lfs may
//	         write over the file, and the window an admin set below may be longer than the default. An admin's next
//	         `ur evs lfs window` settles all three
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

// A window the command refuses: under 7 days or past LfsWindowMaxDays.
var ErrEvsLfsWindowInvalid = errors.New("evs: a git-lfs prune window outside 7 to 365 days")

// A settings file whose window cannot be told: see the file header's unsure row. A prune removes nothing on it.
var ErrEvsLfsWindowUnsure = errors.New("evs: the git-lfs prune window is unsure; a repo admin's `ur evs lfs window <days>` sets it again")

// Whether a settings version's signer held repo admin at its push's auth position, or an error where that cannot be
// told (EvsLfsRepoAdmin).
type EvsLfsAdminFunction func(signerId Id, authPosition uint64) (bool, error)

// EvsLfsSettings{window_days} as its deterministic marshal: field 1 a varint, absent for 0.
func EncodeEvsLfsSettings(windowDays uint32) []byte {
	if windowDays == 0 {
		return []byte{}
	}
	encoded := protowire.AppendTag(nil, 1, protowire.VarintType)
	return protowire.AppendVarint(encoded, uint64(windowDays))
}

// An EvsLfsSettings body's window_days: unknown fields skipped, as any proto reader does; bytes that do not parse are
// an error, on which a prune removes nothing.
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
// checked, which only a test passes), each newer one alarming through alarm. ErrEvsLfsWindowUnsure where versions stand
// and none that counts was found or read: a window longer than the default may stand below, so nothing is pruned by one.
func (self *EvsLfsStore) Window(ctx context.Context, isAdmin EvsLfsAdminFunction, alarm func(err error)) (time.Duration, error) {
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
		return 0, fmt.Errorf("%w: version %d: %w", ErrEvsLfsWindowUnsure, version.Version, err)
	}
	return EvsLfsWindow(windowDays, self.settings), nil
}

// The newest version of the settings file a repo admin signed by isAdmin, each newer one no admin signed alarming, the
// first evsLfsAlarmMaxCount of them: nil where the file was never written, ErrEvsLfsWindowUnsure where none is found
// in LfsSettingsVersionMaxCount versions, or where isAdmin cannot tell a signer's rights.
func (self *EvsLfsStore) adminSettings(ctx context.Context, isAdmin EvsLfsAdminFunction, alarm func(err error)) (*EvsHistoryVersion, error) {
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
			count += 1
			if version.Ignored {
				// the repo's prefix rules give the signer no such path
				continue
			}
			if isAdmin == nil {
				return version, nil
			}
			admin, err := isAdmin(version.SignerSidecarId, version.AuthPosition)
			if err != nil {
				return nil, fmt.Errorf("%w: version %d: %w", ErrEvsLfsWindowUnsure, version.Version, err)
			}
			if admin {
				return version, nil
			}
			if count <= evsLfsAlarmMaxCount {
				evsLfsAlarmUnsigned(alarm, version.Version)
			}
		}
		if !history.More() || self.settings.LfsSettingsVersionMaxCount <= count {
			return nil, fmt.Errorf("%w: none of its newest %d versions is an admin's", ErrEvsLfsWindowUnsure, count)
		}
		args.Fresh, args.After = false, history
	}
}

// A state whose rows tell a repo's admins at every position from its retention point on: *ConfigState.
type evsLfsAdminState interface {
	RetentionPoint() uint64
	Acl() (*AclState, error)
}

// Whether a signer held repo admin of repo at an auth position, by the newest verified state: its rows answer every
// position from the state's retention point on (AclState.RepoAdminAt), and before it they still show an admin who
// stands, or one removed since, but not one whose row has left, for whom the answer is an error and never a no.
func EvsLfsRepoAdmin(repo *EvsRepo) EvsLfsAdminFunction {
	return func(signerId Id, authPosition uint64) (bool, error) {
		newest, err := repo.client.verifier.config()
		if err != nil {
			return false, err
		}
		state, ok := newest.(evsLfsAdminState)
		if !ok {
			return false, fmt.Errorf("%w: a state that tells no repo's admins", ErrEvsNoConfig)
		}
		return evsLfsAdminAt(state, repo.repoId, signerId, authPosition)
	}
}

// EvsLfsRepoAdmin's answer by one state.
func evsLfsAdminAt(state evsLfsAdminState, repoId Id, signerId Id, authPosition uint64) (bool, error) {
	acl, err := state.Acl()
	if err != nil {
		return false, err
	}
	if acl.RepoAdminAt(repoId, signerId, authPosition) {
		return true, nil
	}
	if authPosition < state.RetentionPoint() {
		return false, fmt.Errorf("%w: whether its signer was a repo admin at position %d", ErrGkmAuthNotRetained, authPosition)
	}
	return false, nil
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
	return self.repo.WritePaths(ctx, &EvsWritePathsArgs{RefName: EvsLfsRefName, Writes: []*EvsPathWrite{write}, insists: true})
}
