//go:build !ios_extension && !sidecar_http

// The compile's every-leg reading of a bare enclave tag name against enclave_formats.go's ParseEnclaveTagName, which
// only the legs that hold the enclave's formats build: the two must read every name alike (acl_compile_implicit_tags.go).

package sidecar

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Each name reads alike: well-formed, uppercase, short, long, non-hex, without the prefix, and the bare tag:enclave.
func TestAclImplicitTagEnclaveIdReadsAsParseEnclaveTagName(t *testing.T) {
	enclaveId := Id{0x7e, 0x11, 0xab, 0xcd}
	digits := hex.EncodeToString(enclaveId.Bytes())
	for _, name := range []string{
		"enclave-" + digits,
		"enclave-" + strings.ToUpper(digits),
		"enclave-" + digits[1:],
		"enclave-" + digits + "0",
		"enclave-" + digits[:30] + "zz",
		"enclave-",
		"enclave",
		"enclaves-" + digits,
		digits,
		"server",
	} {
		gotId, got := aclImplicitTagEnclaveId(name)
		wantId, want := ParseEnclaveTagName("tag:" + name)
		if got != want || gotId != wantId {
			t.Errorf("%q: the compile reads %v %t, the enclave formats %v %t", name, gotId, got, wantId, want)
		}
	}
	if gotId, got := aclImplicitTagEnclaveId("enclave-" + digits); !got || gotId != enclaveId {
		t.Errorf("a well-formed name read as %v %t", gotId, got)
	}
}
