//go:build windows

// Windows Hello as ur daemon's presence provider (MCP-M3-09; owner decision 1272): webauthn.dll's calls for
// presence_webauthn.go, with rp ur.io, user verification required and the computer's own authenticator alone.
//
// The library takes the client data and the rp id from its caller and checks neither, so any program of the person can
// have a prompt opened that names ur.io. What a key approves is therefore asked about before it, by the computer's
// unlock with words of ours (approvals_unlock.go).
//
// The structs are webauthn.h's at the versions that every Windows with the library reads (API version 1).

package cli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/urnetwork/sidecar"
)

const (
	windowsWebauthnStructVersion        uint32 = 1
	windowsWebauthnMakeOptionsVersion   uint32 = 2
	windowsWebauthnAssertOptionsVersion uint32 = 3
	windowsWebauthnPlatform             uint32 = 1
	windowsWebauthnUserVerification     uint32 = 1
	windowsWebauthnNoAttestation        uint32 = 1
	windowsWebauthnPublicKey                   = "public-key"
	windowsWebauthnSha256                      = "SHA-256"

	// How long a prompt waits for the person where the caller sets no earlier end.
	windowsWebauthnPromptTimeout = urPresencePromptTimeout
	// A cancellation that comes before the prompt stands ends nothing, so it is repeated until the call returns.
	windowsWebauthnCancelInterval = 500 * time.Millisecond
)

var (
	windowsWebauthn = windows.NewLazySystemDLL("webauthn.dll")

	procWebauthnIsSetUp         = windowsWebauthn.NewProc("WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable")
	procWebauthnMakeCredential  = windowsWebauthn.NewProc("WebAuthNAuthenticatorMakeCredential")
	procWebauthnGetAssertion    = windowsWebauthn.NewProc("WebAuthNAuthenticatorGetAssertion")
	procWebauthnFreeAttestation = windowsWebauthn.NewProc("WebAuthNFreeCredentialAttestation")
	procWebauthnFreeAssertion   = windowsWebauthn.NewProc("WebAuthNFreeAssertion")
	procWebauthnCancellationId  = windowsWebauthn.NewProc("WebAuthNGetCancellationId")
	procWebauthnCancel          = windowsWebauthn.NewProc("WebAuthNCancelCurrentOperation")
	// since API version 4
	procWebauthnDelete = windowsWebauthn.NewProc("WebAuthNDeletePlatformCredential")

	procGetForegroundWindow = windowsUser32.NewProc("GetForegroundWindow")
	procGetDesktopWindow    = windowsUser32.NewProc("GetDesktopWindow")
)

var errWindowsWebauthnNoDisplay = errors.New("no screen of the person's to ask on")

// WEBAUTHN_RP_ENTITY_INFORMATION.
type windowsWebauthnRp struct {
	version uint32
	id      *uint16
	name    *uint16
	icon    *uint16
}

// WEBAUTHN_USER_ENTITY_INFORMATION.
type windowsWebauthnUser struct {
	version     uint32
	idByteCount uint32
	id          *byte
	name        *uint16
	icon        *uint16
	displayName *uint16
}

// WEBAUTHN_CLIENT_DATA.
type windowsWebauthnClientData struct {
	version       uint32
	jsonByteCount uint32
	json          *byte
	hashAlgorithm *uint16
}

// WEBAUTHN_COSE_CREDENTIAL_PARAMETER.
type windowsWebauthnCoseParameter struct {
	version        uint32
	credentialType *uint16
	coseAlg        int32
}

// WEBAUTHN_COSE_CREDENTIAL_PARAMETERS.
type windowsWebauthnCoseParameters struct {
	count      uint32
	parameters *windowsWebauthnCoseParameter
}

// WEBAUTHN_CREDENTIAL.
type windowsWebauthnCredential struct {
	version        uint32
	idByteCount    uint32
	id             *byte
	credentialType *uint16
}

// WEBAUTHN_CREDENTIALS.
type windowsWebauthnCredentials struct {
	count       uint32
	credentials *windowsWebauthnCredential
}

// WEBAUTHN_EXTENSIONS.
type windowsWebauthnExtensions struct {
	count      uint32
	extensions uintptr
}

// WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, version 2.
type windowsWebauthnMakeOptions struct {
	version               uint32
	timeoutMillis         uint32
	excluded              windowsWebauthnCredentials
	extensions            windowsWebauthnExtensions
	attachment            uint32
	isResidentRequired    int32
	userVerification      uint32
	attestationConveyance uint32
	flags                 uint32
	cancellationId        *windows.GUID
}

// WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, version 3.
type windowsWebauthnAssertOptions struct {
	version          uint32
	timeoutMillis    uint32
	allowed          windowsWebauthnCredentials
	extensions       windowsWebauthnExtensions
	attachment       uint32
	userVerification uint32
	flags            uint32
	u2fAppId         *uint16
	isU2fAppIdUsed   *int32
	cancellationId   *windows.GUID
}

// WEBAUTHN_CREDENTIAL_ATTESTATION's start, which every version has.
type windowsWebauthnAttestation struct {
	version                    uint32
	format                     *uint16
	authenticatorDataByteCount uint32
	authenticatorData          *byte
}

// WEBAUTHN_ASSERTION's start, which every version has.
type windowsWebauthnAssertion struct {
	version                    uint32
	authenticatorDataByteCount uint32
	authenticatorData          *byte
	signatureByteCount         uint32
	signature                  *byte
}

// urWebauthnCalls through webauthn.dll.
type windowsWebauthnCalls struct{}

// The provider over Windows Hello, its credentials under <state>/presence, or nil on a Windows without webauthn.dll.
func urPlatformPresenceProvider(stateDirectory string, ingest *sidecar.SidecarIngestSettings, log sidecar.Logger) sidecar.PresenceProvider {
	for _, proc := range []*windows.LazyProc{
		procWebauthnIsSetUp, procWebauthnMakeCredential, procWebauthnGetAssertion, procWebauthnFreeAttestation,
		procWebauthnFreeAssertion, procWebauthnCancellationId, procWebauthnCancel,
	} {
		if err := proc.Find(); err != nil {
			log.Warningf("[presence]no Windows Hello for a key: %s", err)
			return nil
		}
	}
	return newUrWebauthnProvider(filepath.Join(stateDirectory, "presence"), windowsWebauthnCalls{}, defaultUrFidoSettings(), log)
}

func windowsWebauthnErr(result uintptr) error {
	if code := uint32(result); code != 0 {
		return &urWebauthnError{code: code}
	}
	return nil
}

// See urWebauthnCalls.
func (self windowsWebauthnCalls) isSetUp() (bool, error) {
	var isAvailable int32
	result, _, _ := procWebauthnIsSetUp.Call(uintptr(unsafe.Pointer(&isAvailable)))
	return isAvailable != 0, windowsWebauthnErr(result)
}

// The window the prompt stands over: the app's, or for a daemon beside it whatever the person has in front.
func windowsWebauthnWindow() uintptr {
	if window := urPromptWindow(); window != 0 {
		return uintptr(window)
	}
	if window, _, _ := procGetForegroundWindow.Call(); window != 0 {
		return window
	}
	window, _, _ := procGetDesktopWindow.Call()
	return window
}

// Runs prompt, which asks the person, and takes it back when ctx ends. prompt gets the milliseconds it may wait.
func windowsWebauthnPrompt(ctx context.Context, prompt func(cancellationId *windows.GUID, timeoutMillis uint32) uintptr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if on, locked := (windowsCredentialCalls{}).onScreen(); !on || locked {
		return errWindowsWebauthnNoDisplay
	}
	cancellationId := &windows.GUID{}
	result, _, _ := procWebauthnCancellationId.Call(uintptr(unsafe.Pointer(cancellationId)))
	if err := windowsWebauthnErr(result); err != nil {
		return err
	}
	timeout := windowsWebauthnPromptTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(deadline))
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-done:
			return
		case <-ctx.Done():
		}
		for {
			procWebauthnCancel.Call(uintptr(unsafe.Pointer(cancellationId)))
			select {
			case <-done:
				return
			case <-time.After(windowsWebauthnCancelInterval):
			}
		}
	}()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	err := windowsWebauthnErr(prompt(cancellationId, uint32(max(timeout, time.Second).Milliseconds())))
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func windowsWebauthnClientDataOf(clientData []byte) (*windowsWebauthnClientData, error) {
	hashAlgorithm, err := windows.UTF16PtrFromString(windowsWebauthnSha256)
	if err != nil {
		return nil, err
	}
	return &windowsWebauthnClientData{
		version:       windowsWebauthnStructVersion,
		jsonByteCount: uint32(len(clientData)),
		json:          unsafe.SliceData(clientData),
		hashAlgorithm: hashAlgorithm,
	}, nil
}

// See urWebauthnCalls. The names are what the system's own list of keys shows for this one.
func (self windowsWebauthnCalls) makeCredential(ctx context.Context, clientData []byte, userId []byte, coseAlgs []int64) ([]byte, error) {
	rpId, err := windows.UTF16PtrFromString(urPresenceRpId)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString("URnetwork")
	if err != nil {
		return nil, err
	}
	credentialType, err := windows.UTF16PtrFromString(windowsWebauthnPublicKey)
	if err != nil {
		return nil, err
	}
	data, err := windowsWebauthnClientDataOf(clientData)
	if err != nil {
		return nil, err
	}
	parameters := []windowsWebauthnCoseParameter{}
	for _, coseAlg := range coseAlgs {
		parameters = append(parameters, windowsWebauthnCoseParameter{
			version: windowsWebauthnStructVersion, credentialType: credentialType, coseAlg: int32(coseAlg),
		})
	}
	rp := &windowsWebauthnRp{version: windowsWebauthnStructVersion, id: rpId, name: name}
	user := &windowsWebauthnUser{
		version: windowsWebauthnStructVersion, idByteCount: uint32(len(userId)), id: unsafe.SliceData(userId), name: name, displayName: name,
	}
	coseParameters := &windowsWebauthnCoseParameters{count: uint32(len(parameters)), parameters: unsafe.SliceData(parameters)}
	var attestation *windowsWebauthnAttestation
	err = windowsWebauthnPrompt(ctx, func(cancellationId *windows.GUID, timeoutMillis uint32) uintptr {
		options := &windowsWebauthnMakeOptions{
			version:               windowsWebauthnMakeOptionsVersion,
			timeoutMillis:         timeoutMillis,
			attachment:            windowsWebauthnPlatform,
			userVerification:      windowsWebauthnUserVerification,
			attestationConveyance: windowsWebauthnNoAttestation,
			cancellationId:        cancellationId,
		}
		result, _, _ := procWebauthnMakeCredential.Call(windowsWebauthnWindow(), uintptr(unsafe.Pointer(rp)), uintptr(unsafe.Pointer(user)),
			uintptr(unsafe.Pointer(coseParameters)), uintptr(unsafe.Pointer(data)), uintptr(unsafe.Pointer(options)), uintptr(unsafe.Pointer(&attestation)))
		return result
	})
	if err != nil {
		return nil, err
	}
	if attestation == nil {
		return nil, fmt.Errorf("%w: no attestation", errUrFido)
	}
	defer procWebauthnFreeAttestation.Call(uintptr(unsafe.Pointer(attestation)))
	return windowsMemory(attestation.authenticatorData, attestation.authenticatorDataByteCount), nil
}

// See urWebauthnCalls.
func (self windowsWebauthnCalls) getAssertion(ctx context.Context, clientData []byte, credentialId []byte) ([]byte, []byte, error) {
	rpId, err := windows.UTF16PtrFromString(urPresenceRpId)
	if err != nil {
		return nil, nil, err
	}
	credentialType, err := windows.UTF16PtrFromString(windowsWebauthnPublicKey)
	if err != nil {
		return nil, nil, err
	}
	data, err := windowsWebauthnClientDataOf(clientData)
	if err != nil {
		return nil, nil, err
	}
	credential := &windowsWebauthnCredential{
		version: windowsWebauthnStructVersion, idByteCount: uint32(len(credentialId)), id: unsafe.SliceData(credentialId), credentialType: credentialType,
	}
	var assertion *windowsWebauthnAssertion
	err = windowsWebauthnPrompt(ctx, func(cancellationId *windows.GUID, timeoutMillis uint32) uintptr {
		options := &windowsWebauthnAssertOptions{
			version:          windowsWebauthnAssertOptionsVersion,
			timeoutMillis:    timeoutMillis,
			allowed:          windowsWebauthnCredentials{count: 1, credentials: credential},
			attachment:       windowsWebauthnPlatform,
			userVerification: windowsWebauthnUserVerification,
			cancellationId:   cancellationId,
		}
		result, _, _ := procWebauthnGetAssertion.Call(windowsWebauthnWindow(), uintptr(unsafe.Pointer(rpId)), uintptr(unsafe.Pointer(data)),
			uintptr(unsafe.Pointer(options)), uintptr(unsafe.Pointer(&assertion)))
		return result
	})
	if err != nil {
		return nil, nil, err
	}
	if assertion == nil {
		return nil, nil, fmt.Errorf("%w: no assertion", errUrFido)
	}
	defer procWebauthnFreeAssertion.Call(uintptr(unsafe.Pointer(assertion)))
	return windowsMemory(assertion.authenticatorData, assertion.authenticatorDataByteCount),
		windowsMemory(assertion.signature, assertion.signatureByteCount), nil
}

// See urWebauthnCalls. Before API version 4 the person takes a key out in the system's settings alone.
func (self windowsWebauthnCalls) deleteCredential(credentialId []byte) error {
	if procWebauthnDelete.Find() != nil {
		return nil
	}
	result, _, _ := procWebauthnDelete.Call(uintptr(len(credentialId)), uintptr(unsafe.Pointer(unsafe.SliceData(credentialId))))
	if uint32(result) == urWebauthnKeyNotFound {
		return nil
	}
	return windowsWebauthnErr(result)
}

// A copy of what the system's memory holds.
func windowsMemory(start *byte, byteCount uint32) []byte {
	return append([]byte{}, unsafe.Slice(start, byteCount)...)
}
