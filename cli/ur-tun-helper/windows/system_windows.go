// The calls that ask Windows: Wintun for the adapter and its packets, IP Helper for addresses and routes, and the
// registry for names and for what a crash would leave. The structures are x/sys/windows', as netioapi.h has them.

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wintun"

	"github.com/urnetwork/sidecar/tunhelper"
)

const (
	adapterName = "ur tun"
	// Wintun's word for the kind of tunnel, which Windows shows as the adapter's description.
	adapterKind = "URnetwork"
	// The packets that wait for this program in each direction, a power of two: as our app has it.
	ringByteCount = 4 * 1024 * 1024
	// the DNS client's own rules for names, and the group policy's, which stand in their place where there are any
	namesPath       = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	namesPolicyPath = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	// where the service keeps what a crash would leave: below its own key, which goes with it
	servicesPath = `SYSTEM\CurrentControlSet\Services\`
)

// The calls x/sys/windows doesn't have.
var (
	iphlpapi          = windows.NewLazySystemDLL("iphlpapi.dll")
	initializeAddress = iphlpapi.NewProc("InitializeUnicastIpAddressEntry")
	createAddress     = iphlpapi.NewProc("CreateUnicastIpAddressEntry")
	deleteAddress     = iphlpapi.NewProc("DeleteUnicastIpAddressEntry")
	initializeRoute   = iphlpapi.NewProc("InitializeIpForwardEntry")
	createRoute       = iphlpapi.NewProc("CreateIpForwardEntry2")
	deleteRoute       = iphlpapi.NewProc("DeleteIpForwardEntry2")
	setInterface      = iphlpapi.NewProc("SetIpInterfaceEntry")
	advapi32          = windows.NewLazySystemDLL("advapi32.dll")
	createKey         = advapi32.NewProc("RegCreateKeyExW")
	createKeyIn       = advapi32.NewProc("RegCreateKeyTransactedW")
	ktmw32            = windows.NewLazySystemDLL("ktmw32.dll")
	createTransaction = ktmw32.NewProc("CreateTransaction")
	commit            = ktmw32.NewProc("CommitTransaction")
)

var errAdapterClosed = errors.New("the adapter is closed")

// One person's part of Windows.
type windowsSystem struct {
	sid string
}

// Compete on creation of a single global object. Its lifetime follows the handle, independent of thread scheduling.
func (self *windowsSystem) claimDefault() (func(), error) {
	name, err := windows.UTF16PtrFromString("Global\\URnetwork-ur-tun-default")
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		if handle != 0 {
			windows.CloseHandle(handle)
		}
		return nil, err
	}
	return func() { windows.CloseHandle(handle) }, nil
}

// The GUID under which this person's tunnel of a number has its adapter and its rule for names. The same each time, so
// that Windows keeps one network for it, and the next start finds the rule.
func (self *windowsSystem) guid(number int) windows.GUID {
	digest := sha256.Sum256(fmt.Appendf(nil, "urnetwork-sidecar-v1/tun-helper/%s/%d", self.sid, number))
	return windows.GUID{
		Data1: binary.LittleEndian.Uint32(digest[0:]), Data2: binary.LittleEndian.Uint16(digest[4:]),
		Data3: binary.LittleEndian.Uint16(digest[6:]), Data4: [8]byte(digest[8:16]),
	}
}

// Opens a Wintun adapter. It goes with this process, however that ends.
func (self *windowsSystem) open(number int) (adapter, error) {
	guid := self.guid(number)
	created, err := wintun.CreateAdapter(adapterName, adapterKind, &guid)
	if err != nil {
		return nil, fmt.Errorf("Windows made no adapter: %w", err)
	}
	opened := &wintunAdapter{adapter: created, number: created.LUID()}
	err = func() error {
		if opened.closing, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
			return err
		}
		// a new adapter's device comes a moment after the adapter
		if err := await(func() (err error) {
			opened.session, err = created.StartSession(ringByteCount)
			return err
		}); err != nil {
			return fmt.Errorf("the adapter didn't start: %w", err)
		}
		if opened.alias, err = aliasOf(opened.number); err != nil {
			return fmt.Errorf("the adapter has no name: %w", err)
		}
		// the two halves of IP come to a new adapter one after the other. A Windows with IPv6 turned off has one
		if err := setUp(opened.number, windows.AF_INET); err != nil {
			return fmt.Errorf("the adapter's IPv4 didn't set: %w", err)
		}
		if _, err := opened.ipv6(); err != nil {
			return fmt.Errorf("the adapter's IPv6 didn't set: %w", err)
		}
		return nil
	}()
	if err != nil {
		opened.close()
		return nil, err
	}
	return opened, nil
}

// Budget for creation of a device and each ip interface.
type adapterSettings struct {
	// Give a new row five seconds to appear. Zero allows just the first probe.
	timeout time.Duration
	// Poll every twenty milliseconds during setup. Nonpositive means no pause.
	interval time.Duration
}

// A new budget for each setup step.
func defaultAdapterSettings() *adapterSettings {
	return &adapterSettings{timeout: 5 * time.Second, interval: 20 * time.Millisecond}
}

// Tries what a new adapter doesn't have in its first moments, until it is there.
func await(try func() error) error {
	settings := defaultAdapterSettings()
	for deadline := time.Now().Add(settings.timeout); ; time.Sleep(settings.interval) {
		err := try()
		if !errors.Is(err, windows.ERROR_NOT_FOUND) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || deadline.Before(time.Now()) {
			return err
		}
	}
}

// Sets the MTU of the interface's half of a family, and has it take nothing from the tunnel: no router's word for its
// addresses, routes and name servers, whatever ur writes into it, and no search for a second holder of an address that
// is this tunnel's alone.
func setUp(luid uint64, family uint16) error {
	row := &windows.MibIpInterfaceRow{Family: family, InterfaceLuid: luid}
	if err := await(func() error { return windows.GetIpInterfaceEntry(row) }); err != nil {
		return err
	}
	row.NlMtu = tunhelper.Mtu
	row.RouterDiscoveryBehavior, row.ManagedAddressConfigurationSupported, row.OtherStatefulConfigurationSupported = 0, 0, 0
	row.DadTransmits = 0
	if family == windows.AF_INET {
		// Windows gives it for IPv4 too, and takes it for IPv6 alone
		row.SitePrefixLength = 0
	}
	return call(setInterface, unsafe.Pointer(row))
}

// An empty interface list during adapter creation is inconclusive. Only an explicit
// system-wide disable and no non-loopback rows permit operation without the family.
func ipv6Disabled() (bool, error) {
	var table *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(windows.AF_INET6, &table); err != nil {
		return false, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	for _, row := range unsafe.Slice(&table.Table[0], table.NumEntries) {
		if row.InterfaceLuid>>48 != windows.IF_TYPE_SOFTWARE_LOOPBACK {
			return false, nil
		}
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters", registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer key.Close()
	value, kind, err := key.GetIntegerValue("DisabledComponents")
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	return kind == registry.DWORD && value == 0xff, err
}

// Retry a previously disabled family before letting any Set use the adapter.
func (self *wintunAdapter) ipv6() (bool, error) {
	if self.ipv6Ready {
		return true, nil
	}
	ready, err := prepareIpv6(ipv6Disabled, func() error { return setUp(self.number, windows.AF_INET6) })
	self.ipv6Ready = ready
	return ready, err
}

func aliasOf(luid uint64) (string, error) {
	row := &windows.MibIfRow2{InterfaceLuid: luid}
	err := windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, row)
	return windows.UTF16ToString(row.Alias[:]), err
}

// Calls proc with row: its answer is an error number.
func call(proc *windows.LazyProc, row unsafe.Pointer) error {
	if err := proc.Find(); err != nil {
		return err
	}
	if status, _, _ := proc.Call(uintptr(row)); status != 0 {
		return windows.Errno(status)
	}
	return nil
}

func putAddress(raw *windows.RawSockaddrInet, address netip.Addr) {
	if address.Is4() {
		*(*windows.RawSockaddrInet4)(unsafe.Pointer(raw)) = windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: address.As4()}
		return
	}
	*(*windows.RawSockaddrInet6)(unsafe.Pointer(raw)) = windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: address.As16()}
}

func addressOf(raw *windows.RawSockaddrInet) netip.Addr {
	switch raw.Family {
	case windows.AF_INET:
		return netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(raw)).Addr)
	case windows.AF_INET6:
		return netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(raw)).Addr)
	}
	return netip.Addr{}
}

func (self *windowsSystem) address(luid uint64, address netip.Addr, on bool) error {
	row := &windows.MibUnicastIpAddressRow{}
	initializeAddress.Call(uintptr(unsafe.Pointer(row)))
	row.InterfaceLuid = luid
	putAddress((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address)), address)
	row.OnLinkPrefixLength = uint8(address.BitLen())
	row.DadState = windows.IpDadStatePreferred
	if !on {
		err := call(deleteAddress, unsafe.Pointer(row))
		if errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			// Windows 11 says the second of an address that isn't there, against its page
			return errGone
		}
		return err
	}
	if err := call(createAddress, unsafe.Pointer(row)); !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	return nil
}

func (self *windowsSystem) route(route route, on bool) error {
	row := &windows.MibIpForwardRow2{}
	initializeRoute.Call(uintptr(unsafe.Pointer(row)))
	row.InterfaceLuid = route.Luid
	putAddress(&row.DestinationPrefix.Prefix, route.To.Addr())
	row.DestinationPrefix.PrefixLength = uint8(route.To.Bits())
	switch {
	case route.Gateway.IsValid():
		putAddress(&row.NextHop, route.Gateway)
	case route.To.Addr().Is4():
		putAddress(&row.NextHop, netip.IPv4Unspecified())
	default:
		putAddress(&row.NextHop, netip.IPv6Unspecified())
	}
	row.Metric = 0
	row.Protocol = windows.MIB_IPPROTO_NETMGMT
	if !on {
		if err := call(deleteRoute, unsafe.Pointer(row)); !errors.Is(err, windows.ERROR_NOT_FOUND) {
			return err
		}
		return errGone
	}
	if err := call(createRoute, unsafe.Pointer(row)); !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	return errThere
}

func (self *windowsSystem) table() ([]heldRoute, error) {
	type half struct {
		luid   uint64
		family uint16
	}
	halves := map[half]*windows.MibIpInterfaceRow{}
	var interfaces *windows.MibIpInterfaceTable
	if err := windows.GetIpInterfaceTable(windows.AF_UNSPEC, &interfaces); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(interfaces))
	rows := unsafe.Slice(&interfaces.Table[0], interfaces.NumEntries)
	for i := range rows {
		halves[half{luid: rows[i].InterfaceLuid, family: rows[i].Family}] = &rows[i]
	}
	var routes *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(windows.AF_UNSPEC, &routes); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(routes))
	var addresses *windows.MibUnicastIpAddressTable
	if err := windows.GetUnicastIpAddressTable(windows.AF_UNSPEC, &addresses); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(addresses))
	own := map[uint64][]netip.Addr{}
	for _, row := range unsafe.Slice(&addresses.Table[0], addresses.NumEntries) {
		own[row.InterfaceLuid] = append(own[row.InterfaceLuid], addressOf((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address))))
	}
	held := []heldRoute{}
	for _, row := range routes.Rows() {
		to, err := addressOf(&row.DestinationPrefix.Prefix).Prefix(int(row.DestinationPrefix.PrefixLength))
		if err != nil || row.Loopback != 0 {
			continue
		}
		read := heldRoute{route: route{To: to, Luid: row.InterfaceLuid}, metric: row.Metric, foreign: row.Metric != 0 || row.Protocol != windows.MIB_IPPROTO_NETMGMT, interfaceType: typeOf(row.InterfaceLuid)}
		if gateway := addressOf(&row.NextHop); !gateway.IsUnspecified() {
			read.Gateway = gateway
		}
		read.joined = tunhelper.NewCardRoute(read.Luid, to, read.Gateway, own[row.InterfaceLuid]...).Joined
		if of := halves[half{luid: row.InterfaceLuid, family: row.DestinationPrefix.Prefix.Family}]; of != nil {
			read.metric += of.Metric
			read.connected = of.Connected != 0
		}
		held = append(held, read)
	}
	return held, nil
}

// An interface's type, which is in the highest 16 bits of its number.
func typeOf(luid uint64) uint32 {
	return uint32(luid >> 48)
}

// Opens or makes a key that is gone after a restart, however this program ends. In a transaction, 0 for none, nobody else
// sees anything of it before that is committed.
func openVolatileKey(path string, transaction uintptr) (registry.Key, error) {
	const volatile = 1
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var key registry.Key
	const access = registry.QUERY_VALUE | registry.SET_VALUE
	var status uintptr
	if transaction != 0 {
		status, _, _ = createKeyIn.Call(uintptr(registry.LOCAL_MACHINE), uintptr(unsafe.Pointer(name)), 0, 0, volatile, access, 0, uintptr(unsafe.Pointer(&key)), 0, transaction, 0)
	} else {
		status, _, _ = createKey.Call(uintptr(registry.LOCAL_MACHINE), uintptr(unsafe.Pointer(name)), 0, 0, volatile, access, 0, uintptr(unsafe.Pointer(&key)), 0)
	}
	if status != 0 {
		return 0, windows.Errno(status)
	}
	return key, nil
}

// Writes or removes the tunnel's rule in the Name Resolution Policy Table: the names of each zone and below it go to
// resolver, and no other name does. Windows takes a change at once, also for a name that it had just not found. It reads
// the table while it is written, and answers no name at all while a rule in it isn't whole (its event 1023), so the
// rule comes in one transaction.
func (self *windowsSystem) names(number int, zones []string, resolver netip.Addr) error {
	path := namesPath + `\` + self.guid(number).String()
	if len(zones) == 0 {
		err := registry.DeleteKey(registry.LOCAL_MACHINE, path)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	if policy, err := registry.OpenKey(registry.LOCAL_MACHINE, namesPolicyPath, registry.ENUMERATE_SUB_KEYS); err == nil {
		defer policy.Close()
		if rules, err := policy.ReadSubKeyNames(1); err == nil && 0 < len(rules) {
			return errors.New("the group policy has rules of its own")
		}
	}
	transaction, _, err := createTransaction.Call(0, 0, 0, 0, 0, 0, 0)
	if windows.Handle(transaction) == windows.InvalidHandle {
		return err
	}
	// what isn't committed by then never was
	defer windows.CloseHandle(windows.Handle(transaction))
	key, err := openVolatileKey(path, transaction)
	if err != nil {
		return err
	}
	suffixes := []string{}
	for _, zone := range zones {
		if zone == "." {
			suffixes = append(suffixes, zone)
		} else {
			suffixes = append(suffixes, "."+zone)
		}
	}
	if err := errors.Join(
		key.SetDWordValue("Version", 2),
		key.SetStringsValue("Name", suffixes),
		key.SetStringValue("GenericDNSServers", resolver.String()),
		// generic name servers, and no DNSSEC or DirectAccess
		key.SetDWordValue("ConfigOptions", 0x8),
		key.SetStringValue("IPSECCARestriction", ""),
		key.SetStringValue("Comment", "ur tun: removed when that tunnel ends"),
		key.Close(),
	); err != nil {
		return err
	}
	if ok, _, err := commit.Call(transaction); ok == 0 {
		return err
	}
	return nil
}

// Notes a tunnel's ways round it below the service's own key, which nobody but an administrator may write.
func (self *windowsSystem) remember(number int, routes []route) error {
	key, err := openVolatileKey(servicesPath+serviceName(self.sid)+`\Left`, 0)
	if err != nil {
		return err
	}
	defer key.Close()
	list, err := json.Marshal(routes)
	if err != nil {
		return err
	}
	return key.SetStringValue(fmt.Sprint(number), string(list))
}

// A read error must keep the slot unavailable until its recovery record is readable.
func (self *windowsSystem) remembered(number int) ([]route, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesPath+serviceName(self.sid)+"\\Left", registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer key.Close()
	list, _, err := key.GetStringValue(fmt.Sprint(number))
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var routes []route
	err = json.Unmarshal([]byte(list), &routes)
	return routes, err
}

// An adapter with a session on it. receive may run beside the others.
type wintunAdapter struct {
	adapter   *wintun.Adapter
	session   wintun.Session
	number    uint64
	alias     string
	ipv6Ready bool
	// an event that ends a wait of receive's
	closing windows.Handle

	// receive holds it, so that close takes no ring away under it
	ringLock sync.Mutex
	closed   bool
}

func (self *wintunAdapter) name() string { return self.alias }
func (self *wintunAdapter) luid() uint64 { return self.number }

func (self *wintunAdapter) receive(frame []byte) ([]byte, error) {
	self.ringLock.Lock()
	defer self.ringLock.Unlock()
	if self.closed {
		return nil, errAdapterClosed
	}
	for {
		// room for one more of the tunnel's MTU, the longest there is
		for len(frame)+2*tunhelper.Mtu < tunhelper.FrameMaxByteCount {
			packet, err := self.session.ReceivePacket()
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			if err != nil {
				return nil, err
			}
			frame, _ = tunhelper.AppendPacket(frame, packet)
			self.session.ReleaseReceivePacket(packet)
		}
		if 0 < len(frame) {
			return frame, nil
		}
		waits := []windows.Handle{self.closing, self.session.ReadWaitEvent()}
		event, err := windows.WaitForMultipleObjects(waits, false, windows.INFINITE)
		if err != nil {
			return nil, err
		}
		if event == windows.WAIT_OBJECT_0 {
			return nil, errAdapterClosed
		}
	}
}

func (self *wintunAdapter) send(packet []byte) {
	room, err := self.session.AllocateSendPacket(len(packet))
	if err != nil {
		// the ring is full: the packet is lost, as on any network
		return
	}
	copy(room, packet)
	self.session.SendPacket(room)
}

func (self *wintunAdapter) close() {
	windows.SetEvent(self.closing)
	self.ringLock.Lock()
	defer self.ringLock.Unlock()
	self.closed = true
	if self.session != (wintun.Session{}) {
		self.session.End()
	}
	windows.CloseHandle(self.closing)
	self.adapter.Close()
}
