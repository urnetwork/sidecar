//go:build !ios_extension && !sidecar_http

// A new Go app (owner decision 1208; DESIGN-UI T13): a folder with a main.go and a go.mod that build and run as they
// stand, for the person to go on from.
//
//	where   one repo of kind general, made for the person's Go apps with the first of them and private to them. Its id is
//	        in the vault before anything is filed, so all of their devices use the same one, and what was cut short is
//	        gone on with. Where it was deleted, the next Go app gets another. A person who wants a Go app in a repo of
//	        their own puts a go.mod there: that is one too
//	name    the folder's, and with it the Go app's for good. A folder that is there is left alone, but for one that holds
//	        nothing but what this wrote before it was cut short
//	order   main.go, then go.mod, which makes the folder a Go app, then the Go app's record, which lists it

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	goAppVaultHomePath = goAppVaultDirectory + "/home"
	// the repo's name for whoever lists the person's repos
	goAppHomeDisplayName = "Go apps"
	// a folder's name in the repo and the file's beside it, <name>.wasm, both hold it
	goAppNameMaxByteCount = 64
)

// The repo of the person's new Go apps, as the vault keeps it.
type goAppHome struct {
	RepoId Id `json:"repo_id"`
	// the device that makes it
	DeviceId Id `json:"device_id"`
	// 0 until it is there
	MadeAtMillis int64 `json:"made_at_millis,omitempty"`
}

// Makes a Go app named name, and answers its key.
func (self *GoApps) New(ctx context.Context, name string) (string, error) {
	if err := goAppPersonCalls(ctx); err != nil {
		return "", err
	}
	name = strings.TrimSpace(name)
	if !goAppNameValid(name) {
		return "", goAppRefusal(GoAppRefusedName, "a Go app's name is one short line without a slash", nil)
	}
	self.newLock.Lock()
	defer self.newLock.Unlock()
	repoId, err := self.home(ctx)
	if err != nil {
		return "", goAppNewRefusal(err)
	}
	repo := self.network().evsRepo(repoId)
	if repo == nil {
		return "", ErrGoAppUnavailable
	}
	key := GoAppKey(repoId, name)
	files := goAppNewSource(name, self.goLine())
	left, err := self.leftOfNew(ctx, repo, key, name, files)
	if err != nil {
		return "", goAppNewRefusal(err)
	}
	for _, file := range files {
		if left[file.name] {
			continue
		}
		write := &EvsWriteArgs{Path: name + "/" + file.name, Content: bytes.NewReader(file.content), Size: int64(len(file.content))}
		goAppEvsBase(write, "")
		if _, err := repo.Write(ctx, write); goAppEvsMoved(err) {
			// another device of the person's makes one of that name now
			return "", goAppRefusal(GoAppRefusedExists, "there is already a folder with this name", err)
		} else if err != nil {
			return "", goAppNewRefusal(err)
		}
	}
	if _, err := self.changeRecord(ctx, key, func(record *goAppRecord) error { return nil }); err != nil {
		return "", goAppNewRefusal(err)
	}
	self.notify(key, false)
	return key, nil
}

// Whether a folder, a file beside its source and the file editor's address can hold the name. An address names a branch
// after an "@".
func goAppNameValid(name string) bool {
	return name != "" && len(name) <= goAppNameMaxByteCount && !strings.HasPrefix(name, ".") && gitHostTextValid(name) && !strings.ContainsAny(name, `/\@:`)
}

// One file of a new Go app.
type goAppNewFile struct {
	name    string
	content []byte
}

// The package that a Go app reaches the network and the person's files by, which comes with the compiler. It is put together
// here because a release rewrites quoted paths of the root module.
const goAppBridgeImportPath = "github.com/urnetwork/" + "sidecar/ur"

// The first program, with what it prints and the package's path. It says how files are opened, since nothing else in the
// folder does (§58.5.2).
const goAppNewMain = `package main

import "fmt"

func main() {
	fmt.Println(%q)

	// Import %q to open your files in EVS. The first use of each folder asks you.
	//
	//	in, err := ur.Open("/evs/<repository>/<path>", "r")
	//	out, err := ur.Open("notes/today.txt", "w") // in this folder; out.Close() saves it
}
`

// What a new Go app starts from, in the order it is written: it needs no module, and asks for nothing when it runs.
func goAppNewSource(name string, goLine string) []*goAppNewFile {
	module := strings.Trim(strings.Map(func(c rune) rune {
		switch {
		case 'a' <= c && c <= 'z', '0' <= c && c <= '9':
			return c
		case 'A' <= c && c <= 'Z':
			return c - 'A' + 'a'
		}
		return '-'
	}, name), "-")
	if module == "" {
		module = "app"
	}
	return []*goAppNewFile{
		{name: "main.go", content: fmt.Appendf(nil, goAppNewMain, "Hello from "+name, goAppBridgeImportPath)},
		// a path with a dot, since "time" alone would be Go's own package
		{name: "go.mod", content: fmt.Appendf(nil, "module app.example/%s\n\ngo %s\n", module, goLine)},
	}
}

// The Go version for a go.mod, as 1.27: what builds here, else what this app was built with. Without the patch, so that
// an app a little older builds it too.
func (self *GoApps) goLine() string {
	version := runtime.Version()
	if builder := self.theHost().Builder; builder != nil {
		if goVersion, _ := builder.GoAppToolchain(); goVersion != "" {
			version = goVersion
		}
	}
	parts := strings.SplitN(strings.TrimPrefix(version, "go"), ".", 3)
	if len(parts) < 2 {
		return "1.27"
	}
	minor := parts[1][:len(parts[1])-len(strings.TrimLeft(parts[1], "0123456789"))]
	if parts[0] != "1" || minor == "" {
		return "1.27"
	}
	return "1." + minor
}

// Which of files the folder has already from a try that was cut short. A refusal where the folder is somebody's.
func (self *GoApps) leftOfNew(ctx context.Context, repo goAppEvsRepo, key string, folder string, files []*goAppNewFile) (map[string]bool, error) {
	taken := goAppRefusal(GoAppRefusedExists, "there is already a folder with this name", nil)
	root, err := listGoAppEvs(ctx, repo, "")
	if err != nil {
		return nil, err
	}
	stands := false
	for _, entry := range root {
		switch name := string(entry.Name); {
		case name == folder && entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY:
			stands = true
		case strings.EqualFold(name, folder):
			// one folder of the two would be lost where a clone lies on a disk that knows no case
			return nil, taken
		}
	}
	left := map[string]bool{}
	if !stands {
		return left, nil
	}
	if version, err := loadGoAppFile(ctx, self.parts.store, goAppRecordPath(key), &goAppRecord{}); err != nil {
		return nil, err
	} else if version != "" {
		return nil, taken
	}
	entries, err := listGoAppEvs(ctx, repo, folder)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		same := false
		for _, file := range files {
			if string(entry.Name) != file.name {
				continue
			}
			content, _, err := readGoAppEvsFile(ctx, repo, folder+"/"+file.name, self.parts.settings.StoreByteCount)
			if err != nil && !errors.Is(err, ErrEvsReadTooLarge) {
				return nil, err
			}
			same = err == nil && bytes.Equal(content, file.content)
		}
		if !same {
			return nil, taken
		}
		left[string(entry.Name)] = true
	}
	return left, nil
}

// A folder's entries, none where it isn't there.
func listGoAppEvs(ctx context.Context, repo goAppEvsRepo, folder string) ([]*EvsListEntry, error) {
	listing, err := repo.List(ctx, &EvsReadArgs{Path: folder, NoWait: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return listing.Entries, nil
}

// The repo that new Go apps go into. Made here where there is none, which needs the network.
func (self *GoApps) home(ctx context.Context) (Id, error) {
	deviceId, _, err := self.parts.thisDevice()
	if err != nil {
		return Id{}, err
	}
	repos := self.parts.repos
	held := &goAppHome{}
	if _, err := loadGoAppFile(ctx, self.parts.store, goAppVaultHomePath, held); err != nil {
		return Id{}, err
	}
	if held.MadeAtMillis != 0 {
		if standing, err := repos.standing(held.RepoId); err != nil {
			return Id{}, err
		} else if standing == gitRepositoryLive {
			return held.RepoId, nil
		}
	}
	// without the newest state a repo that another device made a moment ago looks like one that is gone
	if err := repos.refresh(ctx); err != nil {
		return Id{}, fmt.Errorf("%w: %w", ErrGitRepositoryNetwork, err)
	}
	choice, err := repos.private(ctx, false)
	if err != nil {
		return Id{}, err
	}
	standing := gitRepositoryAbsent
	home, err := changeGoAppFile(ctx, self.parts.store, goAppVaultHomePath, func(home *goAppHome) (bool, error) {
		standing = gitRepositoryAbsent
		if home.RepoId != (Id{}) {
			var err error
			if standing, err = repos.standing(home.RepoId); err != nil {
				return false, err
			}
		}
		if standing == gitRepositoryLive && home.MadeAtMillis != 0 || standing != gitRepositoryDeleted && home.MadeAtMillis == 0 && home.DeviceId == deviceId {
			return false, nil
		}
		// none yet, one that was deleted, or one that another device began and didn't finish
		*home, standing = goAppHome{RepoId: NewEvsRepoId(), DeviceId: deviceId}, gitRepositoryAbsent
		return true, nil
	})
	if err != nil {
		return Id{}, err
	}
	if home.MadeAtMillis != 0 {
		return home.RepoId, nil
	}
	create := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, DisplayName: goAppHomeDisplayName, Private: choice == gitRepositoryMarked, unshown: choice == gitRepositoryNoted, Confirmed: true}
	if standing == gitRepositoryAbsent {
		create.proposedRepoId = &home.RepoId
	} else {
		create.ResumeRepoId = &home.RepoId
	}
	if err := repos.create(ctx, create); err != nil {
		return Id{}, err
	}
	_, err = changeGoAppFile(ctx, self.parts.store, goAppVaultHomePath, func(now *goAppHome) (bool, error) {
		if now.RepoId != home.RepoId {
			// another device began at the same time, and its repo is the one
			return false, goAppRefusal(GoAppRefusedChanged, "another of your devices is making a Go app now", nil)
		}
		now.MadeAtMillis = self.parts.clock.Now().UnixMilli()
		return true, nil
	})
	return home.RepoId, err
}

// Why nothing was made, or not all of it: the same name goes on with it.
func goAppNewRefusal(err error) error {
	var refusal *GoAppRefusal
	if errors.As(err, &refusal) || errors.Is(err, ErrGoAppUnavailable) || errors.Is(err, context.Canceled) {
		return err
	}
	if _, away := EvsHolderOfflineOf(err); away || errors.Is(err, ErrGitRepositoryNetwork) {
		return goAppRefusal(GoAppRefusedOffline, "the network's storage can't be reached now", err)
	}
	if errors.Is(err, ErrEvsReservedPath) {
		return goAppRefusal(GoAppRefusedName, "the storage keeps this name for itself", err)
	}
	if shown := GitRepositoryRefusalOf(err); shown != nil {
		switch shown.Code {
		case GitRepositoryCodeFull:
			return goAppRefusal(GoAppRefusedFull, "the network's storage has no room for it", err)
		case GitRepositoryCodeDirectory:
			return goAppRefusal(GoAppRefusedTeamNotReady, "an admin of the team has to make its first private repository", err)
		}
	}
	return goAppRefusal(GoAppRefusedFailed, err.Error(), err)
}
