//go:build !ios_extension && !sidecar_http

// What a Go app may do (DESIGN-COMPUTE.md §58.6; CO-196; WASM-4, WASM-5): the person's yes to one thing, a folder, a
// name at the TLS edge or a recipient, for one exact file. It is kept in the person's vault under the SHA-256 of the
// .wasm file, which the host works out from the bytes it is about to run, so a file that was built again has another
// name there and nothing under it. No agent, no mount and no Go app reads or writes that place (harness_guard.go's "go
// apps" row, and MCP's).
//
//	go-apps/files/<sha256>       what the person allowed that file (GoAppGrants)
//	go-apps/apps/<app>           the Go app of a source folder: its last file, and where it is kept running
//	go-apps/devices/<device>/<app>   how it runs on that device, written by that device alone
//	go-apps/built/<app>          the file itself, where its source folder is a git repository: git would keep each build
//	                             for good, and send it to everyone who clones it
//
// Each is written on the version that was read, so two devices of the person never undo one another: the later one
// reads again. The vault's own rules hold for all of it: only the member's consented devices open it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	goAppVaultDirectory       = "go-apps"
	goAppVaultFileDirectory   = "go-apps/files"
	goAppVaultAppDirectory    = "go-apps/apps"
	goAppVaultDeviceDirectory = "go-apps/devices"
	goAppVaultBuiltDirectory  = "go-apps/built"
)

// The access that a permission gives, and what the person answers a question with.
const (
	GoAppAccessReadWrite = "read_write"
	GoAppAccessRead      = "read"
	GoAppAccessAllow     = "allow"
	GoAppAccessDeny      = "deny"
)

// One thing that the person allowed a file.
type GoAppPermission struct {
	// names it for keep and withdraw; from its area, thing and device
	Key  string `json:"key"`
	Area string `json:"area"`
	// evs: <repo id>:<path from the repo's root>, its root as <repo id>:. tls: tls/<port>/<host>. mail: an address.
	// internet: a host. dial and listen: a name of the network
	Thing string `json:"thing"`
	// the thing as a person reads it, untrusted where the program chose it
	Name string `json:"name"`
	// evs: the thing is one file, and the permission is for nothing in a folder that has its name
	IsFile bool   `json:"is_file,omitempty"`
	Access string `json:"access"`
	// a publish: the one device it is for, who may open it and until when. The device's name is filled in where it is
	// shown, "" where it isn't known, and never kept.
	DeviceId      *Id    `json:"device_id,omitempty"`
	DeviceName    string `json:"device_name,omitempty"`
	Audience      string `json:"audience,omitempty"`
	ExpiresMillis int64  `json:"expires_millis,omitempty"`
	// the grant that this device's publish runs under, which withdrawing it ends
	GrantId  []byte `json:"grant_id,omitempty"`
	AtMillis int64  `json:"at_millis"`
	// a publish that the person allowed at the very device it is for, which then asks its unlock (person_start.go)
	Started bool `json:"started,omitempty"`
}

// What one file may do, as the vault keeps it.
type GoAppGrants struct {
	AppKey string `json:"app"`
	Sha256 string `json:"sha256"`
	// the person saw what the file can use, and ran it
	Seen        bool               `json:"seen,omitempty"`
	Permissions []*GoAppPermission `json:"permissions,omitempty"`
}

// A permission's key: its area and thing, and its device where it is for one.
func goAppPermissionKey(area string, thing string, deviceId *Id) string {
	device := ""
	if deviceId != nil {
		device = deviceId.String()
	}
	sum := sha256.Sum256([]byte(area + "\x00" + thing + "\x00" + device))
	return hex.EncodeToString(sum[:16])
}

// What a call wants to use.
type goAppNeed struct {
	area  string
	thing string
	name  string
	// the thing is one file, and not a folder with what lies in it
	isFile bool
	// it writes; a folder's read asks for reading and writing together, and takes reading alone
	write bool
	// a publish, for this device
	deviceId *Id
	// what the program proposes for it
	audience string
	duration time.Duration
	// what the person can choose from: the whole host, who may open it, and the longest time
	host      string
	audiences []string
	longest   time.Duration
}

// The key of the permission that would cover this need.
func (self *goAppNeed) key() string {
	return goAppPermissionKey(self.area, self.thing, self.deviceId)
}

// How a permission stands to a need.
type goAppCover int

const (
	goAppCoverNone goAppCover = iota
	// the person let it read this and no more, so a write is refused without asking again
	goAppCoverReadOnly
	goAppCoverWhole
)

// Whether a permission covers what is needed: its own thing, and for a folder everything under it. Text that only
// begins alike is no folder. One for a file covers no folder of that name, whose content the person wasn't told of.
func (self *GoAppPermission) covers(need *goAppNeed, now time.Time) goAppCover {
	if self.Area != need.area || self.ExpiresMillis != 0 && self.ExpiresMillis <= now.UnixMilli() {
		return goAppCoverNone
	}
	if self.DeviceId != nil && (need.deviceId == nil || *self.DeviceId != *need.deviceId) || self.DeviceId == nil && need.deviceId != nil {
		return goAppCoverNone
	}
	if self.Area != goAppAreaEvs {
		if self.Thing == need.thing && self.Access == GoAppAccessAllow {
			return goAppCoverWhole
		}
		return goAppCoverNone
	}
	held, heldPath, _ := strings.Cut(self.Thing, ":")
	wanted, wantedPath, _ := strings.Cut(need.thing, ":")
	if held != wanted || heldPath != "" && wantedPath != heldPath && !strings.HasPrefix(wantedPath, heldPath+"/") {
		return goAppCoverNone
	}
	if self.IsFile && (!need.isFile || wantedPath != heldPath) {
		return goAppCoverNone
	}
	switch self.Access {
	case GoAppAccessReadWrite:
		return goAppCoverWhole
	case GoAppAccessRead:
		if need.write {
			return goAppCoverReadOnly
		}
		return goAppCoverWhole
	}
	return goAppCoverNone
}

// How the file's permissions stand to a need, and the one that says so.
func (self *GoAppGrants) covers(need *goAppNeed, now time.Time) (goAppCover, *GoAppPermission) {
	best, by := goAppCoverNone, (*GoAppPermission)(nil)
	for _, permission := range self.Permissions {
		if cover := permission.covers(need, now); best < cover {
			best, by = cover, permission
		}
	}
	return best, by
}

// Puts a permission in, in the place of one for the same thing.
func (self *GoAppGrants) put(permission *GoAppPermission) {
	self.Permissions = slices.DeleteFunc(self.Permissions, func(held *GoAppPermission) bool { return held.Key == permission.Key })
	self.Permissions = append(self.Permissions, permission)
}

// The permission under key, nil for none.
func (self *GoAppGrants) permission(key string) *GoAppPermission {
	for _, permission := range self.Permissions {
		if permission.Key == key {
			return permission
		}
	}
	return nil
}

// A copy that shares nothing with this one.
func (self *GoAppGrants) clone() *GoAppGrants {
	cloned := *self
	cloned.Permissions = make([]*GoAppPermission, len(self.Permissions))
	for i, permission := range self.Permissions {
		copied := *permission
		cloned.Permissions[i] = &copied
	}
	return &cloned
}

var (
	// somebody wrote the vault's file since it was read
	errGoAppStoreMoved = errors.New("go app: the vault's file moved")
	// a file of the vault that doesn't read as this version writes it: nothing is allowed by it
	ErrGoAppStoreInvalid = errors.New("go app: what the vault holds doesn't read")
	// the vault isn't open on this device
	ErrGoAppUnavailable = errors.New("go app: the person's vault isn't open on this device")
)

// Where the permissions and the Go apps are kept: the person's vault, or a test's map. A version is what the next write
// is made on, "" for a file that isn't there. Safe for concurrent use.
type goAppStore interface {
	load(ctx context.Context, path string) (data []byte, version string, err error)
	// errGoAppStoreMoved where the file has another version by now. nil data removes it
	replace(ctx context.Context, path string, version string, data []byte) (string, error)
	list(ctx context.Context, directory string) ([]string, error)
}

// Reads a file of the store into into, and answers its version. One that isn't there leaves into as it is.
func loadGoAppFile(ctx context.Context, store goAppStore, path string, into any) (string, error) {
	data, version, err := store.load(ctx, path)
	if err != nil || version == "" {
		return "", err
	}
	if err := json.Unmarshal(data, into); err != nil {
		return "", fmt.Errorf("%w: %w", ErrGoAppStoreInvalid, err)
	}
	return version, nil
}

// How often a change is made again on what another device wrote in between.
const goAppStoreTryCount = 5

// Changes a file of the store by edit, which gets what is there now, or an empty one, and says whether to write it.
func changeGoAppFile[T any](ctx context.Context, store goAppStore, path string, edit func(current *T) (bool, error)) (*T, error) {
	for try := 1; ; try += 1 {
		current := new(T)
		version, err := loadGoAppFile(ctx, store, path, current)
		if err != nil {
			return nil, err
		}
		if write, err := edit(current); err != nil || !write {
			return current, err
		}
		data, err := json.Marshal(current)
		if err != nil {
			return nil, err
		}
		if _, err := store.replace(ctx, path, version, data); err == nil {
			return current, nil
		} else if !errors.Is(err, errGoAppStoreMoved) || try == goAppStoreTryCount {
			return nil, err
		}
	}
}

// The person's vault as the store (file_draft_vault.go's rules: the consented vault of the member whose device this is,
// looked at anew before every operation).
type goAppVault struct {
	sidecar      *Sidecar
	maxByteCount int
}

// Whether a path of the vault is one it keeps for Go apps, however it is written, for the agents' guards.
func GoAppProtectedPath(name string) bool {
	return harnessGuardFamily(name, goAppVaultDirectory) || harnessGuardFamily(path.Clean("/"+name), "/"+goAppVaultDirectory)
}

// The person's vault on this device's storage client.
func (self *goAppVault) repo() (*EvsRepo, error) {
	record, err := self.sidecar.Record()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGoAppUnavailable, err)
	}
	writer := record.writer
	auth := writer.auth()
	vault, ok := recordProgramVault(auth, writer.sidecarId)
	if !ok {
		return nil, recordVaultWaiting(auth, writer.sidecarId, ErrGoAppUnavailable)
	}
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, ErrGoAppUnavailable
	}
	repo := client.Repo(vault)
	row, err := repo.repoRow()
	if err != nil {
		return nil, err
	}
	if row.GetKind() != protocol.RepoKind_REPO_KIND_VAULT {
		return nil, ErrGoAppUnavailable
	}
	return repo, nil
}

// The newest version, this device's own waiting change first. While the storage is away it is the one kept here.
func (self *goAppVault) load(ctx context.Context, path string) ([]byte, string, error) {
	repo, err := self.repo()
	if err != nil {
		return nil, "", err
	}
	content, info, err := readGoAppEvsFile(ctx, repo, path, self.maxByteCount)
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	return content, goAppEvsVersion(info), nil
}

// Writes a file on the version that was read, or removes it where data is nil, and answers its new version.
func (self *goAppVault) replace(ctx context.Context, path string, version string, data []byte) (string, error) {
	repo, err := self.repo()
	if err != nil {
		return "", err
	}
	if self.maxByteCount < len(data) {
		return "", ErrGoAppStoreInvalid
	}
	args := &EvsWriteArgs{Path: path, Remove: data == nil}
	if data != nil {
		args.Content, args.Size = bytes.NewReader(data), int64(len(data))
	}
	if !goAppEvsBase(args, version) {
		return "", errGoAppStoreMoved
	}
	isPassing := goAppPassing(path)
	if isPassing && data != nil {
		args.Versioning = "off"
	}
	result, err := repo.Write(ctx, args)
	if goAppEvsMoved(err) || isPassing && errors.Is(err, ErrEvsVersionlessConflict) {
		return "", errGoAppStoreMoved
	}
	if err != nil {
		return "", err
	}
	return goAppEvsWritten(result), nil
}

// The names in a folder, none where there is no such folder.
func (self *goAppVault) list(ctx context.Context, directory string) ([]string, error) {
	repo, err := self.repo()
	if err != nil {
		return nil, err
	}
	listing, err := repo.List(ctx, &EvsReadArgs{Path: directory, NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range listing.Entries {
		names = append(names, string(entry.Name))
	}
	return names, nil
}

// The repo calls that a Go app's files and the vault's go through: *EvsRepo, or a test's.
type goAppEvsRepo interface {
	List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error)
	ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error)
	ReadQueued(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error)
	ReadVersion(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error)
	Write(ctx context.Context, args *EvsWriteArgs) (*EvsWriteResult, error)
	WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error)
	FollowFolder(ctx context.Context, args *EvsFollowArgs) (EvsFolderFollower, error)
}

// A file's version as text: what the next write is made on, `queued:<id>` for a change that waits on this device.
func goAppEvsVersion(info *EvsFileInfo) string {
	if info.Queued != nil {
		return EvsQueuedBase(info.Queued.QueueId)
	}
	return strconv.FormatUint(info.Version, 10)
}

// The committed version that a version's text names; false for a change that waits.
func parseGoAppVersion(version string) (uint64, bool) {
	number, err := strconv.ParseUint(version, 10, 64)
	return number, err == nil && number != 0
}

// The version that a write made, or its place among those that wait on this device.
func goAppEvsWritten(result *EvsWriteResult) string {
	if result.Queued != nil {
		return EvsQueuedBase(result.Queued.QueueId)
	}
	return strconv.FormatUint(result.PathVersion, 10)
}

// Holds a write to the version that was read, "" for a file that wasn't there. False for a text that is none.
func goAppEvsBase(args *EvsWriteArgs, version string) bool {
	if queueId, ok := ParseEvsQueuedBase(version); ok {
		args.IfQueued = &queueId
		return true
	}
	base := uint64(0)
	if version != "" {
		parsed, err := strconv.ParseUint(version, 10, 64)
		if err != nil {
			return false
		}
		base = parsed
	}
	args.IfBaseVersion = &base
	return true
}

// Whether a write failed because somebody else wrote.
func goAppEvsMoved(err error) bool {
	conflict := &EvsPathConflictError{}
	return errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict)
}

// Writes or removes a file on the version that was read. A folder kept as a git repository takes it as one commit, in
// label's name with this message, and what may be kept only for a while makes none: ErrEvsGitRef.
func writeGoAppEvsFile(ctx context.Context, repo goAppEvsRepo, write *EvsWriteArgs, content []byte, message string, label string) (*EvsWriteResult, error) {
	if !write.Remove {
		write.Content, write.Size = bytes.NewReader(content), int64(len(content))
	}
	result, err := repo.Write(ctx, write)
	if !errors.Is(err, ErrEvsGitRef) || write.IfBaseVersion == nil || write.LimitedUse {
		return result, err
	}
	commit := &EvsWriteAtTipArgs{Path: write.Path, BaseVersion: *write.IfBaseVersion, Remove: write.Remove, Message: message, AgentLabel: label,
		AgentId: write.AgentId, Tainted: write.Tainted}
	if !write.Remove {
		commit.Content = bytes.NewReader(content)
	}
	committed, err := repo.WriteAtTip(ctx, commit)
	if err != nil {
		return nil, err
	}
	return &EvsWriteResult{PushId: committed.PushId, Version: committed.Version, PathVersion: committed.PathVersion}, nil
}

// The newest version of a file: from the storage where it can be reached, else the copy this device kept. Its sealed
// size is held to maxByteCount before anything of it is read.
func readGoAppEvsFile(ctx context.Context, repo goAppEvsRepo, path string, maxByteCount int) ([]byte, *EvsFileInfo, error) {
	read := func(fresh bool) ([]byte, *EvsFileInfo, error) {
		content := &harnessLimitedBuffer{limit: int64(maxByteCount)}
		info, err := repo.ReadQueued(ctx, &EvsReadArgs{Path: path, Fresh: fresh, NoWait: true, Provenance: true, MaxByteCount: int64(maxByteCount)}, content)
		if err != nil {
			if content.over {
				err = ErrEvsReadTooLarge
			}
			return nil, nil, err
		}
		return content.buffer.Bytes(), info, nil
	}
	content, info, err := read(true)
	if _, away := EvsHolderOfflineOf(err); away {
		return read(false)
	}
	return content, info, err
}
