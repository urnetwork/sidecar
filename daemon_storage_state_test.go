//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"reflect"
	"testing"
	"time"
)

// Everything of the storage's state crosses the daemon's socket, in storage.status and in each storage event: a field that
// the wire form forgets stays false on a desktop app, which then calls a moving storage a lost connection.
func TestDaemonStorageStateCarriesEveryField(t *testing.T) {
	state := &SidecarStorageState{}
	fields := reflect.ValueOf(state).Elem()
	filled := 0
	for i := range fields.NumField() {
		if fields.Type().Field(i).Name == "ModeUnknown" {
			// told by an empty mode, below
			continue
		}
		if !fields.Type().Field(i).IsExported() {
			// the device's own, which counts Queued and Left by it before either is read
			continue
		}
		filled += 1
		switch field := fields.Field(i).Addr().Interface().(type) {
		case *string:
			*field = "synthetic"
		case *EvsQueueWaits:
			*field = EvsQueueWaitsFull
		case *StorageJoinPageStage:
			*field = StorageJoinPageAsk
		case *bool:
			*field = true
		case *int:
			*field = 1
		case *int64:
			*field = 1
		case *time.Time:
			*field = time.UnixMilli(1)
		case *Id:
			*field = NewId()
		case **Id:
			id := NewId()
			*field = &id
		case **QuotaPlanEnd:
			*field = &QuotaPlanEnd{State: QuotaPlanEndStateHeld}
		default:
			t.Fatalf("%s has a type this test doesn't fill", fields.Type().Field(i).Name)
		}
	}
	wire := reflect.ValueOf(NewDaemonStorageState(state)).Elem()
	if wire.NumField() != filled {
		t.Errorf("the wire has %d fields, the state %d", wire.NumField(), filled)
	}
	for i := range wire.NumField() {
		if wire.Field(i).IsZero() {
			t.Errorf("%s is empty on the wire", wire.Type().Field(i).Name)
		}
	}
	if unknown := NewDaemonStorageState(&SidecarStorageState{Mode: "hosted", ModeUnknown: true}); unknown.Mode != "" {
		t.Errorf("a plan that isn't known crosses the wire as %q", unknown.Mode)
	}
}
