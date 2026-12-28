//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The worktree end of QD-2070. Only the measured Linux entry point
// opens a directory. The worker receives no daemon or network handle.
package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"time"
)

// State belongs to one pipe, and never survives its closure.
type gitPipeWorker struct {
	files GitFileSystem
	// The container's stores by name, made where create is set; nil for a worker with none.
	stores func(name string, create bool) (gitStoreHost, func() error, error)
	// The store the call opened, nil before.
	store      gitStoreHost
	closeStore func() error
	handles    map[uint64]io.Closer
	sequence   uint64
	out        io.Writer
}

// The daemon sees only the portable part of a stat result.
func gitPipeStat(name string, info fs.FileInfo) *gitPipeInfo {
	return &gitPipeInfo{Base: path.Base(name), Bits: info.Mode(), Bytes: info.Size(), TimeNs: info.ModTime().UnixNano()}
}

// Finish explicitly. Any other end of stream, including a caller that
// has gone away with files open, abandons this particular worker.
func serveGitPipe(files GitFileSystem, stores func(name string, create bool) (gitStoreHost, func() error, error), in io.Reader, out io.Writer) error {
	worker := &gitPipeWorker{files: files, stores: stores, out: out, handles: map[uint64]io.Closer{}}
	defer func() {
		for _, handle := range worker.handles {
			handle.Close()
		}
		if worker.closeStore != nil {
			worker.closeStore()
		}
	}()
	for {
		request, err := readGitPipe(in)
		if err != nil || !request.valid() {
			return errGitPipe
		}
		reply := &gitPipeFrame{Op: request.Op, Code: "ok"}
		err = worker.apply(request, reply)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			reply.Code = "absent"
		case errors.Is(err, fs.ErrExist):
			reply.Code = "exists"
		case gitOsDiskFull(err):
			reply.Code = "full"
		case err == io.EOF:
			reply.Code = "eof"
		case err == errGitPipeHeld:
			reply.Code = "held"
		case err != nil:
			reply.Code = "failure"
		}
		if writeGitPipe(out, reply) != nil {
			return errGitPipe
		}
		if request.Op == "finish" {
			return err
		}
	}
}

// A request can touch only this worktree, the call's one store and its own open files. A
// failed operation never exports an underlying OS error or host path.
func (self *gitPipeWorker) apply(request, reply *gitPipeFrame) error {
	name := request.Name
	file := self.handles[request.Handle]
	files := self.files
	if request.Store {
		if self.store == nil {
			return errGitPipe
		}
		files = self.store
	}
	switch request.Op {
	case "store":
		return self.openStore(name, request.Exclusive)
	case "syncdir", "settime":
		if !request.Store {
			return errGitPipe
		}
		if request.Op == "settime" {
			return self.store.setModTime(name, time.Unix(0, request.Offset))
		}
		self.store.syncDirectory(name)
		return nil
	case "lock":
		held, ok := file.(GitFile)
		if !ok || self.store == nil {
			return errGitPipe
		}
		locked, err := self.store.lockFile(held, request.Exclusive)
		if err == nil && !locked {
			return errGitPipeHeld
		}
		return err
	case "statfile":
		held, ok := file.(gitPackFile)
		if !ok {
			return errGitPipe
		}
		info, err := held.Stat()
		if err != nil {
			return err
		}
		reply.Info = gitPipeStat(name, info)
		return nil
	case "readat":
		reader, ok := file.(io.ReaderAt)
		if !ok {
			return errGitPipe
		}
		data := make([]byte, request.Count)
		n, err := reader.ReadAt(data, request.Offset)
		if n == 0 && err != nil {
			return err
		}
		reply.Data = data[:n]
		return nil
	case "writeat", "truncate":
		spool, ok := file.(gitSpoolFile)
		if !ok {
			return errGitPipe
		}
		if request.Op == "truncate" {
			return spool.Truncate(request.Offset)
		}
		_, err := spool.WriteAt(request.Data, request.Offset)
		return err
	case "stat":
		info, err := files.Lstat(name)
		if err != nil {
			return err
		}
		reply.Info = gitPipeStat(name, info)
		return nil
	case "list":
		entries, err := files.ReadDir(name)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if !gitPipePath(entry.Name()) {
				return errGitPipe
			}
			if err := writeGitPipe(self.out, &gitPipeFrame{Op: request.Op, Code: "ok", Info: gitPipeStat(entry.Name(), info)}); err != nil {
				return err
			}
		}
		return nil
	case "open", "create":
		var err error
		if request.Op == "open" {
			file, err = files.Open(name)
		} else {
			file, err = files.Create(name, request.Perm, request.Exclusive)
		}
		if err != nil {
			return err
		}
		self.sequence++
		self.handles[self.sequence] = file
		reply.Handle = self.sequence
		return nil
	case "read":
		reader, ok := file.(io.Reader)
		if !ok {
			return errGitPipe
		}
		data := make([]byte, request.Count)
		n, err := reader.Read(data)
		if err != nil && (err != io.EOF || n == 0) {
			return err
		}
		if n == 0 {
			return errGitPipe
		}
		reply.Data = data[:n]
		return nil
	case "write", "sync":
		writer, ok := file.(GitFile)
		if !ok {
			return errGitPipe
		}
		if request.Op == "sync" {
			return writer.Sync()
		}
		n, err := writer.Write(request.Data)
		if err == nil && n != len(request.Data) {
			return io.ErrShortWrite
		}
		return err
	case "close":
		if file == nil {
			return errGitPipe
		}
		delete(self.handles, request.Handle)
		return file.Close()
	case "remove":
		return files.Remove(name)
	case "mkdir":
		return files.MkdirAll(name, request.Perm)
	case "rename":
		return files.Rename(name, request.Other)
	case "chmod":
		return files.Chmod(name, request.Perm)
	case "readlink":
		target, err := files.Readlink(name)
		if err != nil {
			return err
		}
		if !gitPipeLink(target) {
			return errGitPipe
		}
		reply.Other = target
		return nil
	case "symlink":
		return files.Symlink(request.Other, name)
	case "finish":
		if len(self.handles) == 0 {
			return nil
		}
	}
	return errGitPipe
}

// Opens the call's one store. Asked only whether it stands, a store that does not is absent and none is made.
func (self *gitPipeWorker) openStore(name string, create bool) error {
	if self.store != nil {
		return nil
	}
	if _, err := ParseId(name); err != nil || self.stores == nil {
		return errGitPipe
	}
	store, closeStore, err := self.stores(name, create)
	if err != nil {
		return err
	}
	self.store, self.closeStore = store, closeStore
	return nil
}

// The stores beneath root, a directory of the container.
func gitContainerStores(root string) func(name string, create bool) (gitStoreHost, func() error, error) {
	return func(name string, create bool) (gitStoreHost, func() error, error) {
		directory := filepath.Join(root, name+evsLocalBareRepoExtension)
		if create {
			if err := os.MkdirAll(directory, 0o700); err != nil {
				return nil, nil, err
			}
		} else if stands, err := (&gitStoreOsPlace{directory: directory}).stands(); err != nil || !stands {
			return nil, nil, errors.Join(err, fs.ErrNotExist)
		}
		files, closeFiles, err := NewGitOsFileSystem(directory, nil)
		if err != nil {
			return nil, nil, err
		}
		return &gitStoreOsHost{GitFileSystem: files, directory: directory}, closeFiles, nil
	}
}

// Serves one worktree of the container whose root is root, "/" in the container itself, to the daemon's Git porcelain. A
// clone's folder is made first.
func serveGitContainerFolder(root string, dir string, create string, in io.Reader, out io.Writer) error {
	return serveGitContainerFolderWith(root, filepath.Join(root, gitContainerStoreRoot), dir, create, in, out)
}

// serveGitContainerFolder with the stores that the container keeps in the folder stores.
func serveGitContainerFolderWith(root string, stores string, dir string, create string, in io.Reader, out io.Writer) error {
	dir, err := gitContainerDir(dir, &GitParsedArgs{})
	if err != nil {
		return errGitPipe
	}
	made, err := strconv.ParseBool(create)
	if err != nil {
		return errGitPipe
	}
	folder := filepath.Join(root, dir)
	if made {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			return errGitPipe
		}
	}
	files, closeFiles, err := NewGitOsFileSystem(folder, nil)
	if err != nil {
		return errGitPipe
	}
	defer closeFiles()
	return serveGitPipe(files, gitContainerStores(stores), in, out)
}
