//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The files of a running import's container as its daemon writes and reads them: the approved pack, the harness's trust,
// and the settings a seal covers (§43.9). Each name is resolved under the container's root by the kernel's own checks
// (os.Root), so a link a pack planted leads nowhere outside it.
//
//	/work          the workspace, the harness user's
//	/work/pack     the approved pack, root's: the harness runs it and does not change it
//	/home/agent    the harness user's home, where setup finds HOME too, so what it writes there is the harness's
//	/var/lib/ur-import   root's own: the trust as it was approved, which the installer then merges its entries into
package sidecar

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
)

// Where an import's files are in its container, below the root.
const (
	programImportHomeFolder    = "home/agent"
	programImportStateFolder   = "var/lib/ur-import"
	programImportManagedFolder = "etc/claude-code"
	programImportManagedFile   = "managed-settings.json"
	programImportClaudeState   = ".claude.json"
)

// The harness's user, who is not root (§43.11).
type ProgramImportUserSettings struct {
	Name string
	Uid  int
	Gid  int
}

// See EnclaveContainerExec.User.
func (self *ProgramImportUserSettings) exec() string { return fmt.Sprintf("%d:%d", self.Uid, self.Gid) }

// What a sealed configuration covers: each file or folder, below the root, that decides what an import's harness loads
// or runs. A folder is sealed whole, by one digest over its names, modes and contents.
func programImportSealedPaths(workspace string) []string {
	workspace = strings.TrimPrefix(workspace, "/")
	paths := []string{programImportManagedFolder, "etc/codex", programImportStateFolder, programImportProgramFolder}
	// the names the harness is started under
	for _, folder := range []string{programImportFirstCommands, programImportCommands} {
		paths = append(paths, path.Join(folder, "claude"), path.Join(folder, "codex"))
	}
	for _, name := range []string{
		".agents", ".claude/settings.json", ".claude/settings.local.json", ".claude/CLAUDE.md", ".claude/rules", ".claude/plugins",
		".claude/skills", ".claude/commands", ".claude/agents", ".claude/hooks", ".claude/output-styles", ".codex/config.toml",
		".codex/hooks.json", ".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/plugins", ".codex/skills", ".codex/prompts",
		".codex/rules",
	} {
		paths = append(paths, path.Join(programImportHomeFolder, name))
	}
	// Claude Code reads a CLAUDE.local.md beside its CLAUDE.md, and Codex an AGENTS.override.md in its AGENTS.md's place
	for _, name := range []string{"pack", "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENTS.override.md", ".claude", ".codex", ".mcp.json"} {
		paths = append(paths, path.Join(workspace, name))
	}
	return paths
}

// A digest already taken of a file that has not changed since.
type programImportFileDigest struct {
	key    [5]uint64
	digest ProgramSha256
}

// The files of one container's life.
type programImportRoomFiles struct {
	root *os.Root
	// What the container's user 0 is outside, which the daemon owns files as.
	uidBase  int
	settings *ProgramImportRoomSettings

	stateLock sync.Mutex
	digests   map[string]programImportFileDigest
}

// Opens the root of a running container.
func openProgramImportRoomFiles(container ProgramImportRoomContainer, settings *ProgramImportRoomSettings) (*programImportRoomFiles, error) {
	handle, err := container.RootHandle()
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	root, err := os.OpenRoot(programImportRootName(handle))
	if err != nil {
		return nil, err
	}
	return &programImportRoomFiles{root: root, uidBase: int(container.Plan().UidBase), settings: settings, digests: map[string]programImportFileDigest{}}, nil
}

// Closes the root. The files stay.
func (self *programImportRoomFiles) close() { self.root.Close() }

// Gives name to the container's root or, with harness, to the harness's user.
func (self *programImportRoomFiles) own(name string, harness bool) error {
	uid, gid := 0, 0
	if harness {
		uid, gid = self.settings.User.Uid, self.settings.User.Gid
	}
	return programImportLayerChown(self.root, name, self.uidBase+uid, self.uidBase+gid)
}

// Makes folder and what is missing above it.
func (self *programImportRoomFiles) folder(name string, harness bool) error {
	missing := []string{}
	for at := name; at != "."; at = path.Dir(at) {
		if _, err := self.root.Stat(at); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		missing = append(missing, at)
	}
	slices.Reverse(missing)
	for _, at := range missing {
		if err := self.root.Mkdir(at, 0o755); err != nil {
			return err
		}
		if err := self.root.Chmod(at, 0o755); err != nil {
			return err
		}
		if err := self.own(at, harness); err != nil {
			return err
		}
	}
	return nil
}

// Makes folder anew and empty, the container's root's, in place of whatever was there. Every folder above it must be one,
// since a link there would lead it to where the harness's user writes.
func (self *programImportRoomFiles) remake(folder string) error {
	if err := self.root.RemoveAll(folder); err != nil {
		return err
	}
	if err := self.folder(folder, false); err != nil {
		return err
	}
	if at, err := self.follow(folder); err != nil || at != folder {
		return errors.Join(fmt.Errorf("%w: a link leads /%s elsewhere", ErrProgramImportInstallFailed, folder), err)
	}
	return nil
}

// Writes name whole, and the folders above it, in place of whatever was there.
func (self *programImportRoomFiles) write(name string, data []byte, mode fs.FileMode, harness bool) error {
	return self.writeFrom(name, bytes.NewReader(data), mode, harness)
}

// Writes name from in, as write does.
func (self *programImportRoomFiles) writeFrom(name string, in io.Reader, mode fs.FileMode, harness bool) error {
	if !fs.ValidPath(name) {
		return ErrProgramImportTree
	}
	if err := self.folder(path.Dir(name), harness); err != nil {
		return err
	}
	if err := self.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	file, err := self.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, in)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := self.own(name, harness); err != nil {
		return err
	}
	return self.root.Chmod(name, mode)
}

// Reads name whole, nil where it does not exist.
func (self *programImportRoomFiles) read(name string, limit int64) ([]byte, error) {
	file, err := self.root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && limit < int64(len(data)) {
		err = ErrProgramImportSnapshotSize
	}
	return data, err
}

// Writes the approved pack, which arrives as a tar, and leaves it root's.
func (self *programImportRoomFiles) writePack(ctx context.Context, folder string, in io.Reader, limit int64) error {
	if err := self.folder(folder, false); err != nil {
		return err
	}
	return walkProgramImportPackArchive(io.LimitReader(in, limit), func(name string, data []byte, executable bool) error {
		mode := fs.FileMode(0o644)
		if executable {
			mode = 0o755
		}
		return errors.Join(self.write(path.Join(folder, name), data, mode, false), ctx.Err())
	})
}

// Calls each with every file of a tar programImportPackArchive wrote. The reader it reads is bounded by its caller.
func walkProgramImportPackArchive(in io.Reader, each func(name string, data []byte, executable bool) error) error {
	archive := tar.NewReader(in)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil || header.Typeflag != tar.TypeReg || !fs.ValidPath(header.Name) || header.Name == "." {
			return ErrProgramImportTree
		}
		data, err := io.ReadAll(archive)
		if err != nil {
			return ErrProgramImportTree
		}
		if err := each(header.Name, data, header.Mode&0o111 != 0); err != nil {
			return err
		}
	}
}

// A pack as the tar writePack reads, its files in the order of their names.
func programImportPackArchive(pack map[string][]byte, executable []string, out io.Writer) error {
	archive := tar.NewWriter(out)
	names := []string{}
	for name := range pack {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		mode := int64(0o644)
		if slices.Contains(executable, name) {
			mode = 0o755
		}
		if err := archive.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(pack[name])), Format: tar.FormatPAX}); err != nil {
			return err
		}
		if _, err := archive.Write(pack[name]); err != nil {
			return err
		}
	}
	return archive.Close()
}

// Makes the harness's user in the container where the image has none of its number, with its home.
func (self *programImportRoomFiles) makeUser() error {
	for name, line := range map[string]string{
		"etc/passwd": fmt.Sprintf("%s:x:%d:%d::/%s:/bin/sh", self.settings.User.Name, self.settings.User.Uid, self.settings.User.Gid, programImportHomeFolder),
		"etc/group":  fmt.Sprintf("%s:x:%d:", self.settings.User.Name, self.settings.User.Gid),
	} {
		data, err := self.read(name, self.settings.UserFileMaxByteCount)
		if err != nil {
			return err
		}
		id := fmt.Sprint(self.settings.User.Uid)
		if name == "etc/group" {
			id = fmt.Sprint(self.settings.User.Gid)
		}
		if slices.ContainsFunc(strings.Split(string(data), "\n"), func(line string) bool {
			fields := strings.Split(line, ":")
			return 2 < len(fields) && fields[2] == id
		}) {
			continue
		}
		if len(data) != 0 && data[len(data)-1] != '\n' {
			data = append(data, '\n')
		}
		if err := self.write(name, append(data, line+"\n"...), 0o644, false); err != nil {
			return err
		}
	}
	return self.folder(programImportHomeFolder, true)
}

// Every file a seal covers, as the seal reads them: each trust file as it was approved, under its own name; Claude
// Code's state, of which only what loads or runs counts, since it counts its starts there too; and a digest of each
// other file or folder.
func (self *programImportRoomFiles) configuration(ctx context.Context, workspace string) (map[string][]byte, error) {
	files := map[string][]byte{}
	trust := path.Join(programImportStateFolder, "trust")
	err := fs.WalkDir(self.root.FS(), trust, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		data, err := self.read(name, self.settings.TrustFileMaxByteCount)
		files[strings.TrimPrefix(name, trust+"/")] = data
		return err
	})
	if err != nil {
		return nil, err
	}
	state, err := self.read(path.Join(programImportHomeFolder, programImportClaudeState), self.settings.StateFileMaxByteCount)
	if err != nil {
		return nil, err
	}
	if state != nil {
		if files["home/"+programImportClaudeState], err = programImportClaudeSealed(state); err != nil {
			return nil, err
		}
	}
	for _, name := range programImportSealedPaths(workspace) {
		digest, err := self.digest(ctx, name)
		if err != nil {
			return nil, err
		}
		if digest != nil {
			files["sealed/"+name] = digest
		}
	}
	return files, ctx.Err()
}

// What of Claude Code's own state decides what it loads or runs.
func programImportClaudeSealed(state []byte) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(state, &document); err != nil {
		return nil, ErrProgramImportChanged
	}
	sealed := map[string]any{}
	for _, name := range []string{"mcpServers", "env", "hooks", "permissions", "apiKeyHelper", "customApiKeyResponses", "bypassPermissionsModeAccepted"} {
		if document[name] != nil {
			sealed[name] = document[name]
		}
	}
	var projects map[string]map[string]json.RawMessage
	if raw := document["projects"]; raw != nil {
		if err := json.Unmarshal(raw, &projects); err != nil {
			return nil, ErrProgramImportChanged
		}
	}
	for folder, project := range projects {
		kept := map[string]json.RawMessage{}
		for _, name := range []string{"hasTrustDialogAccepted", "mcpServers", "mcpContextUris", "enabledMcpjsonServers", "disabledMcpjsonServers", "allowedTools"} {
			// an empty list or map says the same as none
			if value := string(project[name]); value != "" && value != "[]" && value != "{}" && value != "null" {
				kept[name] = project[name]
			}
		}
		if len(kept) != 0 {
			sealed["project "+folder] = kept
		}
	}
	return programImportCanonicalJson(sealed)
}

// Whether name is folder or lies below it, both below the root.
func programImportBelow(folder, name string) bool {
	return folder == "." || name == folder || strings.HasPrefix(name, folder+"/")
}

// Where name leads once every link in it is followed as the container's own programs follow it, from the container's
// root, which os.Root does not do for a link that starts at the root. Empty where nothing is there.
func (self *programImportRoomFiles) follow(name string) (string, error) {
	at, rest, links := ".", strings.Split(name, "/"), 0
	for len(rest) != 0 {
		part := rest[0]
		rest = rest[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			at = path.Dir(at)
			continue
		}
		next := path.Join(at, part)
		info, err := self.root.Lstat(next)
		if errors.Is(err, fs.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			if len(rest) != 0 && !info.IsDir() {
				return "", nil
			}
			at = next
			continue
		}
		if links++; self.settings.LinkMaxCount < links {
			// no program gets through it either
			return "", nil
		}
		target, err := self.root.Readlink(next)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(target, "/") {
			at = "."
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return at, nil
}

// Refuses a place no seal can cover: one a start makes anew, and one that holds the harness's own home or the workspace,
// whose files a turn changes. A device such as /dev/null has nothing to cover.
func (self *programImportRoomFiles) sealable(name string) error {
	for _, folder := range slices.Concat(self.settings.Transient, []string{"dev", "proc", "sys"}) {
		if !programImportBelow(folder, name) {
			continue
		}
		if info, err := self.root.Lstat(name); err != nil || info.Mode()&fs.ModeDevice == 0 {
			return errors.Join(ErrProgramImportLink, err)
		}
	}
	for _, holds := range []string{programImportHomeFolder, strings.TrimPrefix(programImportWorkspace, "/")} {
		if programImportBelow(name, holds) {
			return ErrProgramImportLink
		}
	}
	return nil
}

// The digest, in hex, of a file, a link or a whole folder, nil where nothing is there. A link counts with all it leads to,
// however many links that takes, since that is what the harness loads through it.
func (self *programImportRoomFiles) digest(ctx context.Context, name string) ([]byte, error) {
	if _, err := self.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	total := sha256.New()
	covered := []string{name}
	for i := 0; i < len(covered); i++ {
		links, err := self.digestTree(ctx, covered[i], total)
		if err != nil {
			return nil, err
		}
		for _, link := range links {
			target, err := self.follow(link)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(total, "%q leads to %q\n", link, target)
			if target == "" || slices.ContainsFunc(covered, func(folder string) bool { return programImportBelow(folder, target) }) {
				continue
			}
			if err := self.sealable(target); err != nil {
				return nil, err
			}
			covered = append(covered, target)
		}
	}
	return []byte(hex.EncodeToString(total.Sum(nil))), nil
}

// Adds a file, a link or a whole folder to total, and answers the links in it.
func (self *programImportRoomFiles) digestTree(ctx context.Context, name string, total hash.Hash) ([]string, error) {
	links := []string{}
	add := func(at string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := self.root.Lstat(at)
		if err != nil {
			return err
		}
		fmt.Fprintf(total, "%q %o ", at, info.Mode())
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			links = append(links, at)
			target, err := self.root.Readlink(at)
			fmt.Fprintf(total, "%q\n", target)
			return err
		case info.Mode().IsRegular():
			return self.digestFile(at, info, total)
		}
		fmt.Fprintln(total)
		return nil
	}
	if info, err := self.root.Lstat(name); err != nil || !info.IsDir() {
		// WalkDir would go through a link of that name
		err = errors.Join(err, add(name))
		return links, err
	}
	err := fs.WalkDir(self.root.FS(), name, func(at string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return add(at)
	})
	return links, err
}

// Adds a file's digest to total, from the last read of it where the disk says that nothing changed it since.
func (self *programImportRoomFiles) digestFile(name string, info fs.FileInfo, total hash.Hash) error {
	key, known := programImportFileKey(info)
	if known {
		self.stateLock.Lock()
		last, ok := self.digests[name]
		self.stateLock.Unlock()
		if ok && last.key == key {
			fmt.Fprintf(total, "%x\n", last.digest)
			return nil
		}
	}
	file, err := self.root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	one := sha256.New()
	if _, err := io.Copy(one, file); err != nil {
		return err
	}
	digest := ProgramSha256(one.Sum(nil))
	// a change within the file system's own clock's step after the read would keep the key, so a fresh file is read again
	if known && (RealClock{}).Now().Sub(info.ModTime()) > self.settings.DigestKeepAge {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.digests[name] = programImportFileDigest{key: key, digest: digest}
	}
	fmt.Fprintf(total, "%x\n", digest)
	return nil
}

// Copies a folder of the container's to another, links as links, for the harness's user.
func (self *programImportRoomFiles) copy(ctx context.Context, from, to string) error {
	return fs.WalkDir(self.root.FS(), from, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		target := path.Join(to, strings.TrimPrefix(strings.TrimPrefix(name, from), "/"))
		info, err := self.root.Lstat(name)
		if err != nil {
			return err
		}
		switch {
		case info.IsDir():
			return self.folder(target, true)
		case info.Mode()&fs.ModeSymlink != 0:
			link, err := self.root.Readlink(name)
			if err != nil {
				return err
			}
			if err := self.root.Symlink(link, target); err != nil {
				return err
			}
			return self.own(target, true)
		case !info.Mode().IsRegular():
			return nil
		}
		file, err := self.root.Open(name)
		if err != nil {
			return err
		}
		defer file.Close()
		out, err := self.root.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, file)
		if err := errors.Join(err, out.Close()); err != nil {
			return err
		}
		if err := self.own(target, true); err != nil {
			return err
		}
		return self.root.Chmod(target, info.Mode().Perm())
	})
}

// The one file a fetch left in folder, and its digest.
func (self *programImportRoomFiles) only(folder string) (string, ProgramSha256, error) {
	entries, err := fs.ReadDir(self.root.FS(), folder)
	if err != nil {
		return "", ProgramSha256{}, err
	}
	if len(entries) != 1 || !entries[0].Type().IsRegular() {
		return "", ProgramSha256{}, errFeaturedInvalid
	}
	file, err := self.root.Open(path.Join(folder, entries[0].Name()))
	if err != nil {
		return "", ProgramSha256{}, err
	}
	defer file.Close()
	one := sha256.New()
	_, err = io.Copy(one, file)
	return entries[0].Name(), ProgramSha256(one.Sum(nil)), err
}
