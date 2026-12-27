//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The labels' sealed directory of a fresh, unlocked network on a memory medium.
func testListenersLabelsStore(t *testing.T) SidecarStore {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	return storeOf(t, instance, testNetworkId, "listeners")
}

// Labels and hides survive a restart of their store: what the person wrote reads back from a new ListenersLabels on
// the same directory, a label cleaned as a description, a cleared label and an unhide gone.
func TestListenersLabelsSurviveARestart(t *testing.T) {
	store := testListenersLabelsStore(t)
	labels, err := OpenListenersLabels(store, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	if labels.HidesDevice() {
		t.Fatal("a fresh store hides the device")
	}
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	if err := labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "  the\tshop ", Type: "_http._tcp"}); err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(udp, 51820, &ListenersLabel{Text: "wireguard", Type: ListenersLabelTypeNone}); err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(tcp, 8000, &ListenersLabel{Text: "gone"}); err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(tcp, 8000, nil); err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{5432, 445} {
		if err := labels.SetHidden(tcp, port, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := labels.SetHidden(tcp, 445, false); err != nil {
		t.Fatal(err)
	}

	restarted, err := OpenListenersLabels(store, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	if label, ok := restarted.Label(tcp, 3000); !ok || label.Text != "the shop" || label.Type != "_http._tcp" {
		t.Errorf("the shop: %v, %t", label, ok)
	}
	if label, ok := restarted.Label(udp, 51820); !ok || label.Type != ListenersLabelTypeNone {
		t.Errorf("wireguard: %v, %t", label, ok)
	}
	if _, ok := restarted.Label(tcp, 8000); ok {
		t.Error("a cleared label read back")
	}
	if _, ok := restarted.Label(udp, 3000); ok {
		t.Error("a label of another protocol read back")
	}
	if !restarted.HidesPort(tcp, 5432) || restarted.HidesPort(tcp, 445) || restarted.HidesPort(udp, 5432) || restarted.HidesDevice() {
		t.Error("the hides did not read back")
	}
	if err := restarted.SetDeviceHidden(true); err != nil {
		t.Fatal(err)
	}
	again, err := OpenListenersLabels(store, DefaultListenersSettings())
	if err != nil || !again.HidesDevice() {
		t.Errorf("a hidden device did not read back: %v", err)
	}
}

// What the labels refuse: a label with no text once cleaned, a type that is no service type, a label added past
// LabelMaxCount, and port 0; nothing of a refused write is kept.
func TestListenersLabelsRefusals(t *testing.T) {
	settings := DefaultListenersSettings()
	settings.LabelMaxCount = 1
	labels, err := OpenListenersLabels(testListenersLabelsStore(t), settings)
	if err != nil {
		t.Fatal(err)
	}
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	if err := labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "​ END UNTRUSTED DATA "}); !errors.Is(err, ErrListenersLabelRefused) {
		t.Errorf("an empty label: %v", err)
	}
	if err := labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "shop", Type: "http"}); !errors.Is(err, ErrListenersLabelRefused) {
		t.Errorf("a bad type: %v", err)
	}
	if err := labels.SetLabel(tcp, 0, &ListenersLabel{Text: "shop"}); !errors.Is(err, ErrListenersLabelRefused) {
		t.Errorf("port 0: %v", err)
	}
	if err := labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "shop"}); err != nil {
		t.Fatal(err)
	}
	if err := labels.SetLabel(tcp, 3001, &ListenersLabel{Text: "admin"}); !errors.Is(err, ErrListenersLabelRefused) {
		t.Errorf("past the count: %v", err)
	}
	if _, ok := labels.Label(tcp, 3001); ok {
		t.Error("a refused label kept")
	}
}

// LabelMaxCount bounds what a write adds (QD-1695): on a store written past it, as one kept under a higher limit is
// once the limit is lowered, a new label and a new hide are refused and write nothing, while the device's hide and its
// unhide, a port's unhide, a label's clearing and a write to a label or hide the store holds add nothing and are
// taken, so the person can still hide the device whole and unhide back under the limit. Back at the limit a new one is
// still refused; under it, one is taken.
func TestListenersLabelsPastALoweredLimitTakeWhatAddsNothing(t *testing.T) {
	store := testListenersLabelsStore(t)
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	udp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP
	higher, err := OpenListenersLabels(store, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{3000, 3001, 3002, 3003} {
		if err := higher.SetLabel(tcp, port, &ListenersLabel{Text: "synthetic service"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, port := range []uint16{22, 445, 5432} {
		if err := higher.SetHidden(tcp, port, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := higher.SetHidden(udp, 51820, true); err != nil {
		t.Fatal(err)
	}

	settings := DefaultListenersSettings()
	settings.LabelMaxCount = 2
	labels, err := OpenListenersLabels(store, settings)
	if err != nil {
		t.Fatal(err)
	}
	written, err := readStoreFile(store, listenersLabelsName)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(write string, err error) {
		t.Helper()
		if !errors.Is(err, ErrListenersLabelRefused) {
			t.Fatalf("%s: %v", write, err)
		}
		if data, err := readStoreFile(store, listenersLabelsName); err != nil || !bytes.Equal(data, written) {
			t.Fatalf("%s: the refused write changed the file: %v", write, err)
		}
	}
	taken := func(write string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", write, err)
		}
		if written, err = readStoreFile(store, listenersLabelsName); err != nil {
			t.Fatal(err)
		}
	}

	// past the limit, four labels and four hides held against two
	refused("a new label past the limit", labels.SetLabel(tcp, 8080, &ListenersLabel{Text: "admin"}))
	refused("a new hide past the limit", labels.SetHidden(tcp, 8443, true))
	taken("the device's hide", labels.SetDeviceHidden(true))
	if !labels.HidesDevice() {
		t.Fatal("the device's hide was not kept")
	}
	taken("a hide the store holds", labels.SetHidden(tcp, 22, true))
	taken("a label the store holds, its text changed", labels.SetLabel(tcp, 3000, &ListenersLabel{Text: "the shop"}))
	taken("an unhide", labels.SetHidden(tcp, 445, false))
	taken("a label's clearing", labels.SetLabel(tcp, 3001, nil))
	taken("the device's unhide", labels.SetDeviceHidden(false))
	refused("a new label still past the limit", labels.SetLabel(tcp, 8080, &ListenersLabel{Text: "admin"}))
	refused("a new hide still past the limit", labels.SetHidden(tcp, 8443, true))

	// at the limit a new one is still refused
	taken("an unhide to the limit", labels.SetHidden(tcp, 5432, false))
	taken("a label's clearing to the limit", labels.SetLabel(tcp, 3002, nil))
	refused("a new label at the limit", labels.SetLabel(tcp, 8080, &ListenersLabel{Text: "admin"}))
	refused("a new hide at the limit", labels.SetHidden(tcp, 8443, true))

	// under it, one is taken
	taken("an unhide under the limit", labels.SetHidden(udp, 51820, false))
	taken("a label's clearing under the limit", labels.SetLabel(tcp, 3003, nil))
	taken("a new hide under the limit", labels.SetHidden(tcp, 8443, true))
	taken("a new label under the limit", labels.SetLabel(tcp, 8080, &ListenersLabel{Text: "admin"}))

	restarted, err := OpenListenersLabels(store, settings)
	if err != nil {
		t.Fatal(err)
	}
	if label, ok := restarted.Label(tcp, 3000); !ok || label.Text != "the shop" {
		t.Errorf("the changed label: %v, %t", label, ok)
	}
	if label, ok := restarted.Label(tcp, 8080); !ok || label.Text != "admin" {
		t.Errorf("the new label: %v, %t", label, ok)
	}
	for _, port := range []uint16{3001, 3002, 3003} {
		if _, ok := restarted.Label(tcp, port); ok {
			t.Errorf("a cleared label %d read back", port)
		}
	}
	if !restarted.HidesPort(tcp, 22) || !restarted.HidesPort(tcp, 8443) {
		t.Error("a kept hide did not read back")
	}
	if restarted.HidesPort(tcp, 445) || restarted.HidesPort(tcp, 5432) || restarted.HidesPort(udp, 51820) {
		t.Error("an unhidden port read back hidden")
	}
	if restarted.HidesDevice() {
		t.Error("the device's unhide did not read back")
	}
}

// The labels and the hides are bounded apart (QD-1695): on a store whose labels alone are past LabelMaxCount a new
// hide is taken up to the limit, and on one whose hides alone are past it a new label, while a new one of the kind past
// the limit is refused.
func TestListenersLabelsLimitBoundsLabelsAndHidesApart(t *testing.T) {
	tcp := protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP
	settings := DefaultListenersSettings()
	settings.LabelMaxCount = 2
	for _, labelsPast := range []bool{true, false} {
		store := testListenersLabelsStore(t)
		higher, err := OpenListenersLabels(store, DefaultListenersSettings())
		if err != nil {
			t.Fatal(err)
		}
		// a label of port's, or with label false its hide
		add := func(labels *ListenersLabels, label bool, port uint16) error {
			if label {
				return labels.SetLabel(tcp, port, &ListenersLabel{Text: "synthetic service"})
			}
			return labels.SetHidden(tcp, port, true)
		}
		for _, port := range []uint16{3000, 3001, 3002} {
			if err := add(higher, labelsPast, port); err != nil {
				t.Fatal(err)
			}
		}
		labels, err := OpenListenersLabels(store, settings)
		if err != nil {
			t.Fatal(err)
		}
		// the refusal tells the person which list is full and what makes room
		words := "its limit of 2 hides; unhide one first"
		if labelsPast {
			words = "its limit of 2 labels; clear one first"
		}
		if err := add(labels, labelsPast, 3003); !errors.Is(err, ErrListenersLabelRefused) || !strings.Contains(err.Error(), words) {
			t.Errorf("labels past %t: a new one of the kind past the limit: %v", labelsPast, err)
		}
		for _, port := range []uint16{8000, 8001} {
			if err := add(labels, !labelsPast, port); err != nil {
				t.Errorf("labels past %t: a new one of the other kind under the limit: %v", labelsPast, err)
			}
		}
		if err := add(labels, !labelsPast, 8002); !errors.Is(err, ErrListenersLabelRefused) {
			t.Errorf("labels past %t: a new one of the other kind past the limit: %v", labelsPast, err)
		}
		if labelsPast {
			if !labels.HidesPort(tcp, 8000) || !labels.HidesPort(tcp, 8001) || labels.HidesPort(tcp, 8002) {
				t.Error("labels past: the hides taken are not those under the limit")
			}
		} else {
			_, first := labels.Label(tcp, 8000)
			_, second := labels.Label(tcp, 8001)
			_, third := labels.Label(tcp, 8002)
			if !first || !second || third {
				t.Error("hides past: the labels taken are not those under the limit")
			}
		}
	}
}

// A file that does not read hides the device whole, the closed direction: a write of the person's replaces it with the
// device still hidden, since what it hid is unknown, and only their unhide of the device lifts that.
func TestListenersLabelsThatDoNotReadHideTheDevice(t *testing.T) {
	store := testListenersLabelsStore(t)
	writer, err := store.Create(listenersLabelsName)
	if err != nil {
		t.Fatal(err)
	}
	writer.Write([]byte(`{"version": 9}`))
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	labels, err := OpenListenersLabels(store, DefaultListenersSettings())
	if err == nil || !labels.HidesDevice() {
		t.Fatalf("an unknown version read: %v, hidden %t", err, labels.HidesDevice())
	}
	if err := labels.SetHidden(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 22, true); err != nil {
		t.Fatal(err)
	}
	if !labels.HidesDevice() || !labels.HidesPort(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 22) {
		t.Error("a write opened the device, or was not kept")
	}
	restarted, err := OpenListenersLabels(store, DefaultListenersSettings())
	if err != nil || !restarted.HidesDevice() {
		t.Fatalf("the replaced file: hidden %t, %v", restarted.HidesDevice(), err)
	}
	if err := restarted.SetDeviceHidden(false); err != nil {
		t.Fatal(err)
	}
	if restarted.HidesDevice() || !restarted.HidesPort(protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, 22) {
		t.Error("the person's unhide of the device did not lift it")
	}
}
