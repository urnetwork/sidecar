//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The redaction methods are the person's alone (DESIGN-COMPUTE §37.12; Q-SCRUB-16; SCRUB-9 at the daemon): an MCP
// session, a caller with no pid, one with a harness among its ancestors and an unconfirmed change are each refused
// before the list is read; the changes are Confirm methods and the reads are not.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Every refusal comes before the list, with no Sidecar read.
func TestRedactionsDaemonMethodsArePersonOnly(t *testing.T) {
	harnessAncestor := false
	methods := RedactionsDaemonMethods(func(ctx context.Context, call *DaemonCall) bool { return harnessAncestor })
	confirms := map[string]bool{}
	for _, method := range methods {
		confirms[method.Name] = method.Confirm
		if !method.Network {
			t.Fatalf("%s acts on no network", method.Name)
		}
	}
	want := map[string]bool{
		RedactionsDaemonMethodList: false, RedactionsDaemonMethodDecide: true, RedactionsDaemonMethodDrop: true,
		RedactionsDaemonMethodRotate:  true,
		RedactionsDaemonMethodPreview: false, RedactionsDaemonMethodRedact: true, RedactionsDaemonMethodDisplay: false,
		RedactionsDaemonMethodStores: false, RedactionsDaemonMethodStoresRedact: true,
	}
	if len(confirms) != len(want) {
		t.Fatalf("methods %v", confirms)
	}
	for name, confirm := range want {
		if confirms[name] != confirm {
			t.Fatalf("%s confirm %v", name, confirms[name])
		}
	}
	calls := []*DaemonCall{
		{},
		{Hello: &DaemonHello{Mode: DaemonModeMcp, PeerPid: 4242}, Confirmed: true},
		{Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true},
		{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, Confirmed: true},
	}
	for i, call := range calls {
		for _, method := range methods {
			if _, err := method.Handler(context.Background(), call); !errors.Is(err, ErrHarnessPersonOnly) {
				t.Fatalf("call %d, %s: %v", i, method.Name, err)
			}
		}
	}
	harnessAncestor = true
	for _, method := range methods {
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, Confirmed: true, Sidecar: &Sidecar{}}
		if _, err := method.Handler(context.Background(), call); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Fatalf("under a harness, %s: %v", method.Name, err)
		}
	}
	harnessAncestor = false
	for _, method := range methods {
		if !method.Confirm {
			continue
		}
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, Sidecar: &Sidecar{}}
		if _, err := method.Handler(context.Background(), call); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Fatalf("unconfirmed, %s: %v", method.Name, err)
		}
	}
}

// The value a preview or a redact carries is a secret no reply may hold.
func TestRedactionsValueParamsAreSecret(t *testing.T) {
	if err := checkDaemonReply(&RedactionsValueParams{Value: []byte("x")}); err == nil {
		t.Fatal("a reply held the value")
	}
}

// A person's confirmed rotate reaches the list of the Sidecar it was asked of: the next value gets another key's marker.
func TestRedactionsDaemonRotateDrawsAnotherKey(t *testing.T) {
	host, _, _ := testPinSession(t, evsTestId("vault"))
	list, err := host.Redactions()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := list.Redact([]byte("violet key")); err != nil {
		t.Fatal(err)
	}
	before := len(list.file.Epochs)
	for _, method := range RedactionsDaemonMethods(func(ctx context.Context, call *DaemonCall) bool { return false }) {
		if method.Name != RedactionsDaemonMethodRotate {
			continue
		}
		call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, Confirmed: true, Sidecar: host}
		if _, err := method.Handler(t.Context(), call); err != nil {
			t.Fatal(err)
		}
	}
	if epochs := list.file.Epochs; len(epochs) != before+1 || !epochs[len(epochs)-1].Rotated {
		t.Fatalf("after a rotate the list has %d keys, %d before it", len(epochs), before)
	}
}
