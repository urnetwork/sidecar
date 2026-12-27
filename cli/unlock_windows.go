//go:build windows

// Windows' unlock (unlock.go): CredUIPromptForWindowsCredentials for this account alone, which offers whatever the
// account signs in with, Windows Hello's face, finger or PIN and the password, and shows the prompt's text. The dialog
// only collects: LsaLogonUser then has Windows judge the credential, and the account it signs in must be this
// process's own. The sign-in's token is closed at once and nothing runs under it.
//
// A service's session, a window station nobody sees and a locked screen are refused before a dialog opens. An account
// without a password has nothing to unlock with, so an empty password is refused although Windows would take it, which
// Windows is asked for too: only then does the account have none.

package cli

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
)

const (
	// CREDUIWIN_ENUMERATE_CURRENT_USER: only the account that is signed in.
	windowsCredUiCurrentUser = 0x200
	// CRED_PACK_PROTECTED_CREDENTIALS
	windowsCredPackProtected = 0x1
	// SECURITY_LOGON_TYPE's Interactive
	windowsLogonInteractive = 2
	// GetUserObjectInformation's UOI_FLAGS, and WSF_VISIBLE in its answer
	windowsUserObjectFlags    = 1
	windowsStationVisible     = 0x1
	windowsDesktopReadObjects = 0x1
	// CREDUI_MAX_USERNAME_LENGTH, CREDUI_MAX_DOMAIN_TARGET_LENGTH and CREDUI_MAX_PASSWORD_LENGTH, each with its end
	windowsCredUserCount     = 513 + 1
	windowsCredDomainCount   = 337 + 1
	windowsCredPasswordCount = 256 + 1
)

var (
	windowsCredUi  = windows.NewLazySystemDLL("credui.dll")
	windowsSecur32 = windows.NewLazySystemDLL("secur32.dll")
	windowsUser32  = windows.NewLazySystemDLL("user32.dll")
	windowsAdvapi  = windows.NewLazySystemDLL("advapi32.dll")

	procCredUiPrompt             = windowsCredUi.NewProc("CredUIPromptForWindowsCredentialsW")
	procCredUnpack               = windowsCredUi.NewProc("CredUnPackAuthenticationBufferW")
	procLsaConnectUntrusted      = windowsSecur32.NewProc("LsaConnectUntrusted")
	procLsaDeregister            = windowsSecur32.NewProc("LsaDeregisterLogonProcess")
	procLsaLogonUser             = windowsSecur32.NewProc("LsaLogonUser")
	procLsaFreeReturnBuffer      = windowsSecur32.NewProc("LsaFreeReturnBuffer")
	procGetProcessWindowStation  = windowsUser32.NewProc("GetProcessWindowStation")
	procGetUserObjectInformation = windowsUser32.NewProc("GetUserObjectInformationW")
	procOpenInputDesktop         = windowsUser32.NewProc("OpenInputDesktop")
	procCloseDesktop             = windowsUser32.NewProc("CloseDesktop")
	procAllocateLuid             = windowsAdvapi.NewProc("AllocateLocallyUniqueId")
)

// CREDUI_INFOW.
type windowsCredUiInfo struct {
	size    uint32
	parent  uintptr
	message *uint16
	caption *uint16
	banner  uintptr
}

// USEROBJECTFLAGS.
type windowsUserObjectFlagsInfo struct {
	inherit  int32
	reserved int32
	flags    uint32
}

// TOKEN_SOURCE.
type windowsTokenSource struct {
	name       [8]byte
	identifier windows.LUID
}

// QUOTA_LIMITS.
type windowsQuotaLimits struct {
	limits    [5]uintptr
	timeLimit int64
}

// urCredentialCalls through the system's libraries.
type windowsCredentialCalls struct{}

// This system's unlock, nil where its libraries lack a call.
func urPlatformPersonUnlock(log sidecar.Logger) sidecar.PersonUnlock {
	for _, proc := range []*windows.LazyProc{
		procCredUiPrompt, procCredUnpack, procLsaConnectUntrusted, procLsaDeregister, procLsaLogonUser, procLsaFreeReturnBuffer,
		procGetProcessWindowStation, procGetUserObjectInformation, procOpenInputDesktop, procCloseDesktop, procAllocateLuid,
	} {
		if err := proc.Find(); err != nil {
			log.Warningf("[unlock]no credential dialog: %s", err)
			return nil
		}
	}
	return &urCredentialUnlock{calls: windowsCredentialCalls{}}
}

// See urCredentialCalls: outside the services' session, on a visible window station. Its desktop takes input, which a
// locked screen's does not for this process.
func (self windowsCredentialCalls) onScreen() (on bool, locked bool) {
	var sessionId uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sessionId); err != nil || sessionId == 0 {
		return false, false
	}
	station, _, _ := procGetProcessWindowStation.Call()
	info := &windowsUserObjectFlagsInfo{}
	var needed uint32
	if ok, _, _ := procGetUserObjectInformation.Call(station, windowsUserObjectFlags, uintptr(unsafe.Pointer(info)),
		unsafe.Sizeof(*info), uintptr(unsafe.Pointer(&needed))); ok == 0 || info.flags&windowsStationVisible == 0 {
		return false, false
	}
	desktop, _, _ := procOpenInputDesktop.Call(0, 0, windowsDesktopReadObjects)
	if desktop == 0 {
		return true, true
	}
	procCloseDesktop.Call(desktop)
	return true, false
}

// See urCredentialCalls: the SID of this process's token.
func (self windowsCredentialCalls) ownAccount() (string, error) {
	return windowsTokenAccount(windows.GetCurrentProcessToken())
}

// The SID of token's user.
func windowsTokenAccount(token windows.Token) (string, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// See urCredentialCalls. The dialog is the system's own process's.
func (self windowsCredentialCalls) ask(caption string, message string, again bool) (*urCredential, error) {
	captionText, err := windows.UTF16PtrFromString(caption)
	if err != nil {
		return nil, err
	}
	messageText, err := windows.UTF16PtrFromString(message)
	if err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	info := &windowsCredUiInfo{parent: uintptr(urPromptWindow()), message: messageText, caption: captionText}
	info.size = uint32(unsafe.Sizeof(*info))
	var lastError uintptr
	if again {
		// the dialog then says that the last one was wrong
		lastError = uintptr(windows.ERROR_LOGON_FAILURE)
	}
	var authenticationPackage, byteCount uint32
	var buffer *byte
	status, _, _ := procCredUiPrompt.Call(uintptr(unsafe.Pointer(info)), lastError, uintptr(unsafe.Pointer(&authenticationPackage)),
		0, 0, uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&byteCount)), 0, windowsCredUiCurrentUser)
	switch windows.Errno(status) {
	case windows.ERROR_SUCCESS:
	case windows.ERROR_CANCELLED:
		return nil, errUrCredentialCancelled
	default:
		return nil, fmt.Errorf("the credential dialog: %w", windows.Errno(status))
	}
	if buffer == nil || byteCount == 0 {
		return nil, errors.New("the credential dialog answered nothing")
	}
	return &urCredential{
		authenticationPackage: authenticationPackage,
		buffer:                unsafe.Slice(buffer, byteCount),
		free:                  func() { windows.CoTaskMemFree(unsafe.Pointer(buffer)) },
	}, nil
}

// See urCredentialCalls. A PIN's or a face's credential holds no password to unpack, and is not empty.
func (self windowsCredentialCalls) isEmptyPassword(credential *urCredential) bool {
	user := make([]uint16, windowsCredUserCount)
	domain := make([]uint16, windowsCredDomainCount)
	password := make([]uint16, windowsCredPasswordCount)
	defer clear(password)
	userCount, domainCount, passwordCount := uint32(len(user)), uint32(len(domain)), uint32(len(password))
	ok, _, _ := procCredUnpack.Call(windowsCredPackProtected, uintptr(unsafe.Pointer(&credential.buffer[0])), uintptr(len(credential.buffer)),
		uintptr(unsafe.Pointer(&user[0])), uintptr(unsafe.Pointer(&userCount)),
		uintptr(unsafe.Pointer(&domain[0])), uintptr(unsafe.Pointer(&domainCount)),
		uintptr(unsafe.Pointer(&password[0])), uintptr(unsafe.Pointer(&passwordCount)))
	return ok != 0 && password[0] == 0
}

// See urCredentialCalls.
func (self windowsCredentialCalls) account(credential *urCredential) (string, error) {
	var lsa windows.Handle
	if status, _, _ := procLsaConnectUntrusted.Call(uintptr(unsafe.Pointer(&lsa))); windows.NTStatus(status) != windows.STATUS_SUCCESS {
		return "", fmt.Errorf("the connection to LSA: %w", windows.NTStatus(status))
	}
	defer procLsaDeregister.Call(uintptr(lsa))
	name := []byte("ur\x00")
	origin := &windows.NTString{Length: uint16(len(name) - 1), MaximumLength: uint16(len(name)), Buffer: &name[0]}
	source := &windowsTokenSource{}
	copy(source.name[:], "ur")
	if ok, _, err := procAllocateLuid.Call(uintptr(unsafe.Pointer(&source.identifier))); ok == 0 {
		return "", err
	}
	var profile uintptr
	var profileByteCount uint32
	var logonId windows.LUID
	var token windows.Token
	quotas := &windowsQuotaLimits{}
	var subStatus uint32
	status, _, _ := procLsaLogonUser.Call(uintptr(lsa), uintptr(unsafe.Pointer(origin)), windowsLogonInteractive,
		uintptr(credential.authenticationPackage), uintptr(unsafe.Pointer(&credential.buffer[0])), uintptr(len(credential.buffer)),
		0, uintptr(unsafe.Pointer(source)), uintptr(unsafe.Pointer(&profile)), uintptr(unsafe.Pointer(&profileByteCount)),
		uintptr(unsafe.Pointer(&logonId)), uintptr(unsafe.Pointer(&token)), uintptr(unsafe.Pointer(quotas)), uintptr(unsafe.Pointer(&subStatus)))
	runtime.KeepAlive(name)
	if profile != 0 {
		defer procLsaFreeReturnBuffer.Call(profile)
	}
	switch windows.NTStatus(status) {
	case windows.STATUS_SUCCESS:
	case windows.STATUS_LOGON_FAILURE, windows.STATUS_WRONG_PASSWORD, windows.STATUS_NO_SUCH_USER:
		return "", errUrCredentialWrong
	case windows.STATUS_ACCOUNT_RESTRICTION:
		// the credential is right, and the computer signs nobody in with it here: an empty password away from its console
		return "", errUrCredentialRestricted
	default:
		return "", fmt.Errorf("the sign-in: %w", windows.NTStatus(status))
	}
	defer token.Close()
	return windowsTokenAccount(token)
}
