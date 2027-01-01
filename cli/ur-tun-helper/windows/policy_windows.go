// A dynamic Windows Filtering Platform session for the lifetime of
// default traffic. The engine removes the entire sublayer on close or
// service death. The only application exception comes from the kernel's
// report of the local pipe client. No message names a program or a path.

package main

import (
	"encoding/binary"
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Entry points from fwpmu.h and the connect layer's field keys.
var (
	wfpLibrary       = windows.NewLazySystemDLL("fwpuclnt.dll")
	wfpOpen          = wfpLibrary.NewProc("FwpmEngineOpen0")
	wfpClose         = wfpLibrary.NewProc("FwpmEngineClose0")
	wfpBegin         = wfpLibrary.NewProc("FwpmTransactionBegin0")
	wfpCommit        = wfpLibrary.NewProc("FwpmTransactionCommit0")
	wfpAbort         = wfpLibrary.NewProc("FwpmTransactionAbort0")
	wfpAddSublayer   = wfpLibrary.NewProc("FwpmSubLayerAdd0")
	wfpAddFilter     = wfpLibrary.NewProc("FwpmFilterAdd0")
	wfpApplication   = wfpLibrary.NewProc("FwpmGetAppIdFromFileName0")
	wfpFree          = wfpLibrary.NewProc("FwpmFreeMemory0")
	wfpAppId         = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x9, 0xec, 0xef, 0xc9, 0x71}}  //  FWPM_CONDITION_ALE_APP_ID
	wfpFlags         = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x3, 0x68, 0x4a, 0xa8, 0xc}}   //  FWPM_CONDITION_FLAGS
	wfpInterfaceId   = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}} //  FWPM_CONDITION_IP_LOCAL_INTERFACE
	wfpProtocol      = windows.GUID{Data1: 0x3971ef2b, Data2: 0x623e, Data3: 0x4f9a, Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x6, 0xb9, 0xa7}}  //  FWPM_CONDITION_IP_PROTOCOL
	wfpRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x9, 0x50, 0x45}}  //  FWPM_CONDITION_IP_REMOTE_ADDRESS
	wfpRemotePort    = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}} //  FWPM_CONDITION_IP_REMOTE_PORT
	wfpConnect4      = windows.GUID{Data1: 0xc38d57d1, Data2: 0x5a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0xe, 0x82}}   //  FWPM_LAYER_ALE_AUTH_CONNECT_V4
	wfpConnect6      = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}} //  FWPM_LAYER_ALE_AUTH_CONNECT_V6
)

// Native layouts from fwpmtypes.h and fwptypes.h. The service ships
// on amd64 and arm64. Check the sizes before the first system call.
type wfpDisplay struct {
	name        *uint16
	description *uint16
}

// A dynamic session owns the filters until the engine closes.
type wfpSession struct {
	key        windows.GUID
	display    wfpDisplay
	flags      uint32
	timeoutMs  uint32
	processId  uint32
	sid        *windows.SID
	user       *uint16
	kernelMode int32
}

// Counted bytes returned by the application identity call.
type wfpBlob struct {
	size uint32
	data *byte
}

// The private group in which the connection rules are ordered.
type wfpSublayer struct {
	key      windows.GUID
	display  wfpDisplay
	flags    uint32
	provider *windows.GUID
	data     wfpBlob
	weight   uint16
}

// The union holds a scalar through 32 bits, otherwise a pointer.
type wfpValue struct {
	kind uint32
	data uintptr
}

// A field, a comparison and its typed operand.
type wfpCondition struct {
	field windows.GUID
	match uint32
	value wfpValue
}

// A permit or block decision with room for a callout identifier.
type wfpAction struct {
	kind uint32
	key  windows.GUID
}

// One native rule. The context union occupies sixteen aligned bytes.
type wfpFilter struct {
	key             windows.GUID
	display         wfpDisplay
	flags           uint32
	provider        *windows.GUID
	data            wfpBlob
	layer           windows.GUID
	sublayer        windows.GUID
	weight          wfpValue
	count           uint32
	conditions      *wfpCondition
	action          wfpAction
	context         [2]uint64
	reserved        *windows.GUID
	id              uint64
	effectiveWeight wfpValue
}

// A Windows Filtering Platform application id for the executable that opened this
// local pipe. Reject network paths. The platform owns the returned memory.
func callerApplication(caller connection) (*wfpBlob, error) {
	file, ok := caller.(*os.File)
	if !ok {
		return nil, windows.ERROR_INVALID_HANDLE
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return nil, err
	}
	var pid uint32
	var getErr error
	if err := conn.Control(func(fd uintptr) { getErr = windows.GetNamedPipeClientProcessId(windows.Handle(fd), &pid) }); err != nil {
		return nil, err
	}
	if getErr != nil {
		return nil, getErr
	}
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(proc)
	name := make([]uint16, 32768)
	count := uint32(len(name))
	if err := windows.QueryFullProcessImageName(proc, 0, &name[0], &count); err != nil {
		return nil, err
	}
	if count <= 3 || count >= uint32(len(name)) || name[1] != ':' || name[2] != '\\' {
		return nil, windows.ERROR_INVALID_NAME
	}
	root := [4]uint16{name[0], ':', '\\', 0}
	if windows.GetDriveType(&root[0]) != windows.DRIVE_FIXED {
		return nil, windows.ERROR_INVALID_DRIVE
	}
	var application *wfpBlob
	if code, _, _ := wfpApplication.Call(uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&application))); code != 0 {
		return nil, syscall.Errno(code)
	}
	if application == nil {
		return nil, windows.ERROR_INVALID_DATA
	}
	return application, nil
}

// Install all rules in one transaction. Permits apply only in this
// sublayer and cannot turn off someone else's firewall.
func (self *windowsSystem) guard(caller connection, luid uint64) (func() error, error) {
	if unsafe.Sizeof(wfpSession{}) != 72 || unsafe.Sizeof(wfpSublayer{}) != 72 || unsafe.Sizeof(wfpFilter{}) != 200 || unsafe.Sizeof(wfpCondition{}) != 40 {
		return nil, errors.New("unsupported Windows filter layout")
	}
	app, err := callerApplication(caller)
	if err != nil {
		return nil, err
	}
	defer func() { wfpFree.Call(uintptr(unsafe.Pointer(&app))) }()
	display := wfpDisplay{name: windows.StringToUTF16Ptr("URnetwork tunnel")}
	const dynamicSession = 1
	const defaultAuth = 0xffffffff
	session := wfpSession{display: display, flags: dynamicSession}
	var engine windows.Handle
	if code, _, _ := wfpOpen.Call(0, defaultAuth, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine))); code != 0 {
		return nil, syscall.Errno(code)
	}
	closeEngine := func() error {
		if code, _, _ := wfpClose.Call(uintptr(engine)); code != 0 {
			return syscall.Errno(code)
		}
		return nil
	}
	committed := false
	defer func() {
		if !committed {
			wfpAbort.Call(uintptr(engine))
			closeEngine()
		}
	}()
	sublayer := wfpSublayer{display: display, weight: 0x4000}
	sublayer.key, err = windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	if code, _, _ := wfpBegin.Call(uintptr(engine), 0); code != 0 {
		return nil, syscall.Errno(code)
	}
	if code, _, _ := wfpAddSublayer.Call(uintptr(engine), uintptr(unsafe.Pointer(&sublayer)), 0); code != 0 {
		return nil, syscall.Errno(code)
	}
	for _, ipv6 := range []bool{false, true} {
		rules := connectionRules(ipv6)
		for i, rule := range rules {
			if err := rule.add(engine, &sublayer, ipv6, luid, app, uint64(len(rules)-i)); err != nil {
				return nil, err
			}
		}
	}
	if code, _, _ := wfpCommit.Call(uintptr(engine)); code != 0 {
		return nil, syscall.Errno(code)
	}
	committed = true
	return closeEngine, nil
}

// Add one line. Keep the memory referenced by native unions in place
// until the engine has copied it, including the explicit line weight.
func (self connectionRule) add(engine windows.Handle, sub *wfpSublayer, ipv6 bool, luid uint64, app *wfpBlob, weight uint64) error {
	const (
		scalar8   = 1
		scalar16  = 2
		scalar32  = 3
		pointer64 = 4
		byteBlob  = 12
		prefix4   = 256
		prefix6   = 257
		allFlags  = 6
		loopback  = 1
		block     = 4097
		permit    = 4098
	)
	values := &struct {
		weight uint64
		luid   uint64
		ipv4   [2]uint32
		ipv6   [17]byte
	}{weight: weight, luid: luid}
	var pin runtime.Pinner
	pin.Pin(values)
	defer pin.Unpin()
	filter := wfpFilter{display: sub.display, sublayer: sub.key, layer: wfpConnect4,
		action: wfpAction{kind: block}, weight: wfpValue{kind: pointer64, data: uintptr(unsafe.Pointer(&values.weight))}}
	if ipv6 {
		filter.layer = wfpConnect6
	}
	if self.permit {
		filter.action.kind = permit
	}
	var conditions []wfpCondition
	equal := func(key windows.GUID, kind uint32, value uintptr) {
		conditions = append(conditions, wfpCondition{field: key, value: wfpValue{kind: kind, data: value}})
	}
	if self.loopback {
		conditions = append(conditions, wfpCondition{field: wfpFlags, match: allFlags, value: wfpValue{kind: scalar32, data: loopback}})
	}
	if self.tunnel {
		equal(wfpInterfaceId, pointer64, uintptr(unsafe.Pointer(&values.luid)))
	}
	if self.caller {
		equal(wfpAppId, byteBlob, uintptr(unsafe.Pointer(app)))
	}
	if self.address.IsValid() {
		if ipv6 {
			addr := self.address.Addr().As16()
			copy(values.ipv6[:], addr[:])
			values.ipv6[16] = byte(self.address.Bits())
			equal(wfpRemoteAddress, prefix6, uintptr(unsafe.Pointer(&values.ipv6)))
		} else {
			addr := self.address.Addr().As4()
			values.ipv4 = [2]uint32{binary.BigEndian.Uint32(addr[:]), ^uint32(0) << (32 - self.address.Bits())}
			equal(wfpRemoteAddress, prefix4, uintptr(unsafe.Pointer(&values.ipv4)))
		}
	}
	if self.protocol != 0 {
		equal(wfpProtocol, scalar8, uintptr(self.protocol))
	}
	if self.port != 0 {
		equal(wfpRemotePort, scalar16, uintptr(self.port))
	}
	filter.count = uint32(len(conditions))
	filter.conditions = unsafe.SliceData(conditions)
	if code, _, _ := wfpAddFilter.Call(uintptr(engine), uintptr(unsafe.Pointer(&filter)), 0, 0); code != 0 {
		return syscall.Errno(code)
	}
	return nil
}
