//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The run of harness_attached_hook_test.go, which is in the external package because it drives mcp's hooks.

package sidecar

import "testing"

// A run another device of the person asked for, at work in an attached session of this one.
type AttachedRunForTest struct{ dispatch *testAttachedDispatch }

// The run in the session of harness's process, at the version the release names.
func NewAttachedRunForTest(t *testing.T, harness, version string, process ProcessIdentity) *AttachedRunForTest {
	t.Helper()
	row := testAttachedSession()
	row.Harness, row.Version = harness, version
	d := testAttachedDispatchFor(t, row)
	d.relay.Process = process
	if err := d.host.publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if d.next(t, true) == nil {
		t.Fatal("missing delivery")
	}
	return &AttachedRunForTest{dispatch: d}
}

func (self *AttachedRunForTest) Host() *AttachedHarnessHost { return self.dispatch.host }

func (self *AttachedRunForTest) Relay() *AttachedHarnessRelay { return self.dispatch.relay }

// The run as the device that asked for it reads it.
func (self *AttachedRunForTest) Card(t *testing.T) *attachedCard {
	t.Helper()
	return self.dispatch.card(t)
}
