//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// How Claude Code or Codex comes into an import's room (DESIGN-COMPUTE §43.9, §43.19). The enclave's daemon fetches the
// package that the review named, before anything of the pack runs, to its own disk outside every container, and goes on
// only with exactly the bytes whose digest the release pins. It is laid down once the setup's container has ended, as the
// container's root's, in place of whatever the setup left at its names, so neither the pack nor the harness's own user
// writes to it. The seal covers it (programImportSealedPaths), and the snapshot holds it, so a later start fetches
// nothing.
package sidecar

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

// Where the harness's program lies in its container, below the root, and the folders its commands are found in, the
// first of them first (EnclaveContainerSettings.ExecSearchPath).
const (
	programImportProgramFolder = "usr/local/lib/ur-harness"
	programImportFirstCommands = "usr/local/sbin"
	programImportCommands      = "usr/local/bin"
)

// The bounds of a harness's package.
type ProgramImportPackageSettings struct {
	// The most a package holds as it is fetched, and unpacked, and its most files.
	MaxByteCount         int64
	UnpackedMaxByteCount int64
	EntryMaxCount        int
	// The most a host's answer holds before its content.
	HeaderMaxByteCount int64
}

// The defaults.
func DefaultProgramImportPackageSettings() *ProgramImportPackageSettings {
	return &ProgramImportPackageSettings{
		MaxByteCount: 512 * 1024 * 1024, UnpackedMaxByteCount: 2 * 1024 * 1024 * 1024, EntryMaxCount: 10_000, HeaderMaxByteCount: 64 * 1024,
	}
}

// Fetches the package to a new file of the room's scratch folder, whose bytes have the pinned digest. No redirect is
// followed, and only an address that check allows is dialed.
func (self *ProgramImportRoom) fetchPackage(ctx context.Context, row *programImportPackage, check *EgressAddressCheck) (_ *programImportRoomBody, err error) {
	if !row.valid(self.settings.Package.MaxByteCount) {
		return nil, ErrProgramImportTree
	}
	digest, err := row.sha512()
	if err != nil {
		return nil, err
	}
	addresses, err := self.args.Exits.PublicAddresses(ctx, programImportPackageHost)
	if err == nil {
		addresses, err = check.CheckAll(addresses)
	}
	if err != nil {
		return nil, programImportPackageError(ctx, err)
	}
	file, err := self.scratch()
	if err != nil {
		return nil, err
	}
	body := &programImportRoomBody{file: file}
	defer func() {
		if err != nil {
			body.close()
		}
	}()
	transport := programImportTransport(programImportPackageHost, addresses, self.args.Exits.DialPublic, self.args.packageRoots, self.settings.Package.HeaderMaxByteCount)
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, row.Address, nil)
	if err != nil {
		return nil, ErrProgramImportTree
	}
	request.Header.Set("Accept-Encoding", "identity")
	request.Close = true
	response, err := programImportExchange(transport, request, row.ByteCount)
	if err != nil {
		return nil, programImportPackageError(ctx, err)
	}
	defer response.Body.Close()
	hashed := sha512.New()
	// one byte more than the package holds tells a longer answer
	count, err := io.Copy(io.MultiWriter(file, hashed), io.LimitReader(response.Body, row.ByteCount+1))
	if err != nil {
		return nil, programImportPackageError(ctx, err)
	}
	if count != row.ByteCount || [sha512.Size]byte(hashed.Sum(nil)) != digest {
		return nil, ErrProgramImportPackage
	}
	return body, ctx.Err()
}

// A fetch's failure: ctx's own end where that is why.
func programImportPackageError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("%w: %w", ErrProgramImportPackage, err)
}

// Lays the fetched package down in the agents' container, and its program where its commands are looked for first.
func (self *programImportRoomFiles) placePackage(ctx context.Context, row *programImportPackage, body *programImportRoomBody) error {
	// The setup ran as the container's root, so a folder on the way may be a link of its own or the harness's to write.
	for _, folder := range []string{"usr", "usr/local", "usr/local/lib", programImportFirstCommands, programImportCommands} {
		if err := self.keepRoots(folder); err != nil {
			return err
		}
	}
	if err := self.remake(programImportProgramFolder); err != nil {
		return err
	}
	for _, folder := range []string{programImportFirstCommands, programImportCommands} {
		if err := self.root.RemoveAll(path.Join(folder, row.Harness)); err != nil {
			return err
		}
	}
	if _, err := body.file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	packed, err := gzip.NewReader(body.file)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProgramImportPackage, err)
	}
	program := path.Join(programImportProgramFolder, row.Program)
	placed, left := false, self.settings.Package.UnpackedMaxByteCount
	archive := tar.NewReader(packed)
	for count := 0; ; count++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || self.settings.Package.EntryMaxCount <= count {
			return errors.Join(ErrProgramImportPackage, err)
		}
		name, inside := strings.CutPrefix(header.Name, row.Folder+"/")
		if !inside || header.Typeflag == tar.TypeDir {
			continue
		}
		// a published package holds files alone, so a link is no part of the one that was pinned
		if header.Typeflag != tar.TypeReg || !fs.ValidPath(name) || name == "." || header.Size < 0 || left < header.Size {
			return ErrProgramImportPackage
		}
		left -= header.Size
		mode, at := fs.FileMode(0o644), path.Join(programImportProgramFolder, name)
		if at == program || header.Mode&0o111 != 0 {
			mode = 0o755
		}
		if err := self.writeFrom(at, archive, mode, false); err != nil {
			return err
		}
		placed = placed || at == program
	}
	if !placed {
		return ErrProgramImportPackage
	}
	link := path.Join(programImportCommands, row.Harness)
	if err := self.root.Symlink("/"+program, link); err != nil {
		return err
	}
	return self.own(link, false)
}

// Makes folder the container's root's alone to change, and refuses one that is a link.
func (self *programImportRoomFiles) keepRoots(folder string) error {
	if err := self.folder(folder, false); err != nil {
		return err
	}
	if info, err := self.root.Lstat(folder); err != nil || !info.IsDir() {
		return errors.Join(fmt.Errorf("%w: /%s is no folder", ErrProgramImportInstallFailed, folder), err)
	}
	if err := self.own(folder, false); err != nil {
		return err
	}
	return self.root.Chmod(folder, 0o755)
}

// Takes the package that setup fetched for harness, which is the caller's to close from now on.
func (self *ProgramImportRoom) takePackage(harness string) (*programImportPackage, *programImportRoomBody, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	row, body := self.packaged, self.packageBody
	if body == nil || row.Harness != harness {
		return nil, nil, ErrProgramImportChanged
	}
	self.packaged, self.packageBody = nil, nil
	return row, body, nil
}

// Keeps the package that setup fetched until the install takes it. A room that closed meanwhile keeps nothing.
func (self *ProgramImportRoom) keepPackage(row *programImportPackage, body *programImportRoomBody) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		body.close()
		return ErrProgramImportChanged
	}
	self.packaged, self.packageBody = row, body
	return nil
}

// Drops a package that no install will take.
func (self *ProgramImportRoom) dropPackage() {
	body := func() *programImportRoomBody {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		body := self.packageBody
		self.packaged, self.packageBody = nil, nil
		return body
	}()
	if body != nil {
		body.close()
	}
}

// Refuses a disk that something wrote to before this room: its daemon began again in the middle of a setup, whose
// container may have left anything there. Such an enclave takes no further step, and its owner's device ends it.
func (self *ProgramImportRoom) fresh() error {
	entries, err := os.ReadDir(self.args.LayerPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(entries) != 0 {
		return ErrProgramImportChanged
	}
	return nil
}
