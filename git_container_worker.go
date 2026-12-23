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
)

// State belongs to one pipe, and never survives its closure.
type gitPipeWorker struct {
	files    GitFileSystem
	handles  map[uint64]io.Closer
	sequence uint64
	out      io.Writer
}

// The daemon sees only the portable part of a stat result.
func gitPipeStat(name string, info fs.FileInfo) *gitPipeInfo {
	return &gitPipeInfo{Base: path.Base(name), Bits: info.Mode(), Bytes: info.Size(), TimeNs: info.ModTime().UnixNano()}
}

// Finish explicitly. Any other end of stream, including a caller that
// has gone away with files open, abandons this particular worker.
func serveGitPipe(files GitFileSystem, in io.Reader, out io.Writer) error {
	worker := &gitPipeWorker{files: files, out: out, handles: map[uint64]io.Closer{}}
	defer func() {
		for _, handle := range worker.handles {
			handle.Close()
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
		case err == io.EOF:
			reply.Code = "eof"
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

// A request can touch only this worktree and its own open files. A
// failed operation never exports an underlying OS error or host path.
func (self *gitPipeWorker) apply(request, reply *gitPipeFrame) error {
	name := request.Name
	file := self.handles[request.Handle]
	switch request.Op {
	case "stat":
		info, err := self.files.Lstat(name)
		if err != nil {
			return err
		}
		reply.Info = gitPipeStat(name, info)
		return nil
	case "list":
		entries, err := self.files.ReadDir(name)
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
			file, err = self.files.Open(name)
		} else {
			file, err = self.files.Create(name, request.Perm, request.Exclusive)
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
		return self.files.Remove(name)
	case "mkdir":
		return self.files.MkdirAll(name, request.Perm)
	case "rename":
		return self.files.Rename(name, request.Other)
	case "chmod":
		return self.files.Chmod(name, request.Perm)
	case "readlink":
		target, err := self.files.Readlink(name)
		if err != nil {
			return err
		}
		if !gitPipeLink(target) {
			return errGitPipe
		}
		reply.Other = target
		return nil
	case "symlink":
		return self.files.Symlink(request.Other, name)
	case "finish":
		if len(self.handles) == 0 {
			return nil
		}
	}
	return errGitPipe
}

// Serves one worktree of the container whose root is root, "/" in the container itself, to the daemon's Git porcelain. A
// clone's folder is made first.
func serveGitContainerFolder(root string, dir string, create string, in io.Reader, out io.Writer) error {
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
	return serveGitPipe(files, in, out)
}
