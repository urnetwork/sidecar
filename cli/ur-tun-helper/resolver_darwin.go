// The default resolver is a temporary, supplemental service. The empty
// match domain covers ordinary names. Private names and other overlays'
// more specific rules continue to win. The service goes away on close
// or process death. Split names still use the individual resolver files.

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/ebitengine/purego"
	"github.com/urnetwork/sidecar/tunhelper"
)

// The helper builds without cgo. Only load the two system frameworks
// by their fixed system paths, and resolve a fixed set of functions.
type dnsFrameworks struct {
	newString    func(uintptr, *byte, int64, uint32, bool) uintptr
	newData      func(uintptr, *byte, int64) uintptr
	propertyList func(uintptr, uintptr, uint64, uintptr, uintptr) uintptr
	release      func(uintptr)
	equal        func(uintptr, uintptr) bool
	create       func(uintptr, uintptr, uintptr, uintptr) uintptr
	addTemporary func(uintptr, uintptr, uintptr) bool
	copyValue    func(uintptr, uintptr) uintptr
}

// Resolve all the calls before changing anything.
var loadDnsFrameworks = sync.OnceValues(func() (*dnsFrameworks, error) {
	const core = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
	const system = "/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration"
	cf, err := purego.Dlopen(core, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	sc, err := purego.Dlopen(system, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	f := &dnsFrameworks{}
	for _, call := range []struct {
		library uintptr
		name    string
		address any
	}{
		{library: cf, name: "CFStringCreateWithBytes", address: &f.newString},
		{library: cf, name: "CFDataCreate", address: &f.newData},
		{library: cf, name: "CFPropertyListCreateWithData", address: &f.propertyList},
		{library: cf, name: "CFRelease", address: &f.release},
		{library: cf, name: "CFEqual", address: &f.equal},
		{library: sc, name: "SCDynamicStoreCreate", address: &f.create},
		{library: sc, name: "SCDynamicStoreAddTemporaryValue", address: &f.addTemporary},
		{library: sc, name: "SCDynamicStoreCopyValue", address: &f.copyValue},
	} {
		symbol, err := purego.Dlsym(call.library, call.name)
		if err != nil {
			return nil, err
		}
		purego.RegisterFunc(call.address, symbol)
	}
	return f, nil
})

// The references belong to one open dynamic-store session.
type systemResolver struct {
	calls *dnsFrameworks
	store uintptr
	key   uintptr
	value uintptr
}

// The address is numeric, private and has no zone. No string in the
// property list or in the key comes from the invoking user's text.
func (self *darwinKernel) defaultResolver(index int, slot int, address netip.Addr) (dnsLease, error) {
	if index <= 0 || slot < 0 || slot > 1 || address.Zone() != "" || !tunhelper.AddressAllowed(address) {
		return nil, errors.New("the default resolver needs a private tunnel address")
	}
	f, err := loadDnsFrameworks()
	if err != nil {
		return nil, err
	}
	key := []byte(fmt.Sprintf("State:/Network/Service/network.ur.tun.%d.%d/DNS", index, slot))
	data := []byte(`<plist version="1.0"><dict>
<key>ServerAddresses</key><array><string>` + address.String() + `</string></array>
<key>SupplementalMatchDomains</key><array><string></string></array>
<key>SupplementalMatchOrders</key><array><integer>1</integer></array>
<key>SupplementalMatchDomainsNoSearch</key><integer>1</integer>
</dict></plist>`)
	const utf8Encoding = 0x08000100
	r := &systemResolver{calls: f}
	r.key = f.newString(0, &key[0], int64(len(key)), utf8Encoding, false)
	if r.key == 0 {
		return nil, errors.New("no key for the default resolver")
	}
	raw := f.newData(0, &data[0], int64(len(data)))
	if raw != 0 {
		r.value = f.propertyList(0, raw, 0, 0, 0)
		f.release(raw)
	}
	if r.value != 0 {
		r.store = f.create(0, r.key, 0, 0)
		if r.store != 0 && f.addTemporary(r.store, r.key, r.value) {
			return r, nil
		}
	}
	r.close()
	return nil, errors.New("the system refused the default resolver")
}

// A configd restart or another change can take a temporary service away.
func (self *systemResolver) active() bool {
	if self.store == 0 {
		return false
	}
	value := self.calls.copyValue(self.store, self.key)
	if value == 0 {
		return false
	}
	defer self.calls.release(value)
	return self.calls.equal(value, self.value)
}

// End our session only. Never delete a key by name after it changed.
func (self *systemResolver) close() {
	for _, ref := range []uintptr{self.store, self.key, self.value} {
		if ref != 0 {
			self.calls.release(ref)
		}
	}
	self.store, self.key, self.value = 0, 0, 0
}
