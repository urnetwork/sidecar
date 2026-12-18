//go:build windows && !ios_extension && !sidecar_http

// Restrict a temporary plaintext edit to its Windows
// user. The CLI and the daemon use the same checks before writing bytes.
package sidecar

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The configured temp location cannot hold the plaintext privately.
var ErrFileEditorWindowsPrivacy = errors.New("the Windows temp location cannot protect the editor copy for the current user")

// Creates the edit directory with an inheritable DACL for the current user.
// The protected DACL keeps a shared temp directory's grants off the edit.
func CreateFileEditorDirectory(basename string) (string, error) {
	if basename == "." || !filepath.IsLocal(basename) || basename != filepath.Base(basename) {
		return "", ErrFileEditorWindowsPrivacy
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := user.User.Sid.String()
	attributes, err := fileEditorWindowsAttributes("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return "", err
	}
	dir := filepath.Join(os.TempDir(), basename)
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return "", err
	}
	if err := windows.CreateDirectory(name, attributes); err != nil {
		return "", err
	}
	return dir, nil
}

// Holds the actual directory against replacement until the editor finishes.
// Checks both the directory and its new, empty file before sending plaintext
// through the same file handle that passed the checks.
func CreateFileEditorCopy(path string, text []byte) (func(), error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid
	dirName, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	dir, err := windows.CreateFile(dirName, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	release := func() { windows.CloseHandle(dir) }
	ready := false
	defer func() {
		if !ready {
			release()
		}
	}()
	if err := fileEditorVerifyWindowsHandle(dir, sid, true); err != nil {
		return nil, err
	}
	fileName, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Set the owner explicitly. The DACL is inherited from the held directory.
	attributes, err := fileEditorWindowsAttributes("O:" + sid.String())
	if err != nil {
		return nil, err
	}
	file, err := windows.CreateFile(fileName, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		0, attributes, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(file)
	if err := fileEditorVerifyWindowsHandle(file, sid, false); err != nil {
		return nil, err
	}
	var written uint32
	if err := windows.WriteFile(file, text, &written, nil); err != nil {
		return nil, err
	}
	if written != uint32(len(text)) {
		return nil, io.ErrShortWrite
	}
	ready = true
	return release, nil
}

// Packs an owner and, where supplied, a DACL for a Windows creation call.
func fileEditorWindowsAttributes(sddl string) (*windows.SecurityAttributes, error) {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, err
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	return attributes, nil
}

// Verifies the kind, filesystem and security descriptor of the opened object.
func fileEditorVerifyWindowsHandle(handle windows.Handle, sid *windows.SID, directory bool) error {
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(handle, nil, 0, nil, nil, &flags, nil, 0); err != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return ErrFileEditorWindowsPrivacy
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		(!directory && (info.FileSizeHigh != 0 || info.FileSizeLow != 0)) {
		return ErrFileEditorWindowsPrivacy
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil || !FileEditorOwnerOnly(descriptor, sid, directory) {
		return ErrFileEditorWindowsPrivacy
	}
	return nil
}

// Requires a single direct, inheritable full-access grant for the directory or
// its effective inherited grant on the file, both owned by the current SID.
func FileEditorOwnerOnly(descriptor *windows.SECURITY_DESCRIPTOR, sid *windows.SID, directory bool) bool {
	if descriptor == nil {
		return false
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return false
	}
	control, _, err := descriptor.Control()
	if err != nil || (control&windows.SE_DACL_PROTECTED != 0) != directory {
		return false
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return false
	}
	var allow *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &allow); err != nil || allow == nil || allow.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false
	}
	flags := uint8(windows.INHERITED_ACE)
	if directory {
		flags = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	}
	// FILE_ALL_ACCESS is the SDDL FA mask for a file or directory.
	const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	allowedSid := (*windows.SID)(unsafe.Pointer(&allow.SidStart))
	return allow.Header.AceFlags == flags && allow.Mask == fileAllAccess && allowedSid.IsValid() && allowedSid.Equals(sid)
}

// Inspect the directory through the same handle that blocks replacement.
// Release it before removing the empty directory.
func fileEditorPinDirectory(path string) (uint64, uint64, func(), error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 0, 0, nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, nil, err
	}
	handle, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, 0, nil, err
	}
	if err := fileEditorVerifyWindowsHandle(handle, user.User.Sid, true); err != nil {
		windows.CloseHandle(handle)
		return 0, 0, nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		windows.CloseHandle(handle)
		return 0, 0, nil, err
	}
	release := func() { windows.CloseHandle(handle) }
	return uint64(info.VolumeSerialNumber), uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow), release, nil
}
