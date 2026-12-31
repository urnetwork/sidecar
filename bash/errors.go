package bash

import (
	"context"
	"errors"
	"io/fs"
	"syscall"
)

// What Files answers beside io/fs's errors.
var (
	ErrIsDirectory  = errors.New("Is a directory")
	ErrNotDirectory = errors.New("Not a directory")
	ErrNotEmpty     = errors.New("Directory not empty")
	ErrCrossDevice  = errors.New("Invalid cross-device link")
	ErrLinkLoop     = errors.New("Too many levels of symbolic links")
	ErrReadOnly     = errors.New("Read-only file system")
	ErrNameTooLong  = errors.New("File name too long")
	// What a script may not do though it sees the file, as with a folder that isn't its own.
	ErrNotPermitted = error(notPermitted{})
	// The files have no such thing, as EVS has no owners.
	ErrUnsupported = errors.New("Operation not supported")
	// Someone else changed the file after this script read it.
	ErrChanged = errors.New("the file changed since it was read")
	// More than Settings.HoldByteCount at once.
	errHoldLimit = errors.New("too large to hold in memory")
	errLineLimit = errors.New("a line is too long")
	errNoCommand = errors.New("No such file or directory")
	// Bytes that are no characters of the script's locale.
	errMultibyte = errors.New("Invalid or incomplete multibyte or wide character")
	errOwnOutput = errors.New("input file is output file")
	// A script that names a program which isn't there.
	errNoInterpreter = errors.New("cannot execute: required file not found")
)

type notPermitted struct{}

func (notPermitted) Error() string        { return "Operation not permitted" }
func (notPermitted) Is(target error) bool { return target == fs.ErrPermission }

// A refusal in words of its own, which tell the person what else to do. To whoever asks it is fs.ErrPermission.
type Refusal struct {
	Text string
}

func (self *Refusal) Error() string   { return self.Text }
func (*Refusal) Is(target error) bool { return target == fs.ErrPermission }

// Why a command's context is over where the command alone was ended, as a signal ends a program: nobody reads its output
// any more, or its time was up. What it wrote to files stands.
var ErrCommandEnded = errors.New("the command was ended")

// An error in the words GNU's commands use for it, without the path io/fs puts before it.
func errorText(err error) string {
	if refusal := (*Refusal)(nil); errors.As(err, &refusal) {
		return refusal.Text
	}
	named := []error{ErrIsDirectory, ErrNotDirectory, ErrNotEmpty, ErrCrossDevice, ErrLinkLoop, ErrReadOnly, ErrNameTooLong, ErrNotPermitted, ErrUnsupported, ErrChanged}
	for _, known := range named {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, fs.ErrExist):
		return "File exists"
	case errors.Is(err, fs.ErrPermission):
		return "Permission denied"
	case errors.Is(err, fs.ErrInvalid):
		return "Invalid argument"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "Interrupted"
	}
	if pathError := (*fs.PathError)(nil); errors.As(err, &pathError) {
		return pathError.Err.Error()
	}
	return err.Error()
}

// An error without the path io/fs put before it.
func systemCause(err error) error {
	if inner := (*fs.PathError)(nil); errors.As(err, &inner) {
		return inner.Err
	}
	return err
}

// The errors that errors.Join put together, one alone as itself.
func separateErrors(err error) []error {
	if err == nil {
		return nil
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return joined.Unwrap()
	}
	return []error{err}
}

// A system's error as one of this package's, for files that are on a disk.
func systemError(err error) error {
	for _, pair := range []struct {
		number syscall.Errno
		known  error
	}{
		{number: syscall.EISDIR, known: ErrIsDirectory},
		{number: syscall.ENOTDIR, known: ErrNotDirectory},
		{number: syscall.ENOTEMPTY, known: ErrNotEmpty},
		{number: syscall.EXDEV, known: ErrCrossDevice},
		{number: syscall.ELOOP, known: ErrLinkLoop},
		{number: syscall.EROFS, known: ErrReadOnly},
		{number: syscall.ENAMETOOLONG, known: ErrNameTooLong},
		{number: syscall.EPERM, known: ErrNotPermitted},
	} {
		if errors.Is(err, pair.number) {
			return &fs.PathError{Op: "open", Path: "", Err: pair.known}
		}
	}
	return err
}

// ErrorLines has a line for each of the errors that errors.Join put together, under its file's name as a command says it.
func ErrorLines(err error) []string {
	lines := []string{}
	for _, one := range separateErrors(err) {
		line := errorText(one)
		if file := (*fs.PathError)(nil); errors.As(one, &file) {
			line = ShownName(file.Path) + ": " + line
		}
		lines = append(lines, line)
	}
	return lines
}
