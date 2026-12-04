//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// The native read entry point over a store from the in-memory seal world.
func newTestConnectionStatusCore(store *ConnectionStore) *Sidecar {
	core := testComputeSidecar()
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) {
			return store, nil
		}, nil),
	}))
	return core
}

// The native list carries display fields only, skips a removed record, and reads only the member's own repos.
func TestConnectionStatusesMetadataOnly(t *testing.T) {
	world, _, definitions, desktop := newTestConnectionWorld(t)
	ctx := t.Context()
	const refreshToken = "synthetic-status-refresh-canary"
	save := testConnectionGoogleSave(t, "personal", []byte(refreshToken))
	save.Account.Name = "person@calendar.example"
	if _, err := desktop.store.Save(ctx, save); err != nil {
		t.Fatal(err)
	}
	removed, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "disconnected", []byte(refreshToken)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := desktop.store.Update(ctx, removed.RepoId, func(connection *Connection) (*Connection, error) {
		connection.State = ConnectionStateRemoved
		return connection, nil
	}); err != nil {
		t.Fatal(err)
	}
	otherMemberId := NewId()
	other := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &otherMemberId, consented: true}, definitions, nil)
	if _, err := other.store.Save(ctx, testConnectionGoogleSave(t, "other-member", []byte(refreshToken))); err != nil {
		t.Fatal(err)
	}
	desktop.repos.failWrites(errors.New("listing cannot write"))
	statuses, err := newTestConnectionStatusCore(desktop.store).ConnectionStatuses(ctx)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("got %d statuses, want the one current connection: %v", len(statuses), err)
	}
	status := statuses[0]
	if status.Label != save.Label || status.Service != save.ServiceId || status.Account != save.Account.Name ||
		status.State != ConnectionStateActive || !slices.Equal(status.Scopes, save.Scopes) {
		t.Errorf("unexpected connection metadata: %+v", status)
	}
	data, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	fieldNames := []string{"label", "service", "account", "state", "features", "scopes"}
	if len(fields) != len(fieldNames) || bytes.Contains(data, []byte(refreshToken)) {
		t.Fatalf("unexpected fields in connection metadata: %s", data)
	}
	for _, name := range fieldNames {
		if _, ok := fields[name]; !ok {
			t.Errorf("connection metadata is missing %s", name)
		}
	}
	if got := string(fields["features"]); got != `[{"name":"calendar","on":true}]` {
		t.Errorf("unexpected features: %s", got)
	}
}

// Platform grants and current policy set feature status. Withdrawing consent refuses the same running core.
func TestConnectionStatusesConsentAndGrants(t *testing.T) {
	world, memberId, definitions, desktop := newTestConnectionWorld(t)
	ctx := t.Context()
	if _, err := desktop.store.Save(ctx, testConnectionGoogleSave(t, "personal", []byte("synthetic-desktop-refresh"))); err != nil {
		t.Fatal(err)
	}
	phone := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{
		member: &memberId, consented: true, readOnly: true, platform: DeviceSealPlatformIos,
	}, definitions, nil)
	withoutDefinitions := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{
		member: &memberId, consented: true,
	}, nil, nil)
	for _, device := range []*testConnectionDevice{phone, withoutDefinitions} {
		core := newTestConnectionStatusCore(device.store)
		statuses, err := core.ConnectionStatuses(ctx)
		if err != nil || len(statuses) != 1 {
			t.Fatalf("a consented device on %s got %d statuses: %v", device.platform, len(statuses), err)
		}
		if features := statuses[0].Features; len(features) != 1 || features[0].Name != "calendar" || features[0].On {
			t.Errorf("a device on %s with no applicable grant got %+v", device.platform, features)
		}
		world.withdraw(memberId, device.id)
		if statuses, err := core.ConnectionStatuses(ctx); statuses != nil || !errors.Is(err, ErrConnectionRefused) {
			t.Errorf("a device on %s after consent withdrawal got %v, %v", device.platform, statuses, err)
		}
	}
}
