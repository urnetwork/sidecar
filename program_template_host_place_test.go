//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A repository on evs is served by the rooms of the person's agents' enclave, and one on a git host by the provider that
// reads it through the person's connection. A source without rooms serves both itself.
func TestProgramTemplateRepositorysProvider(t *testing.T) {
	device := &Sidecar{settings: &SidecarSettings{Program: DefaultProgramSettings()}}
	standing, err := newSidecarProgramStanding(device)
	if err != nil {
		t.Fatal(err)
	}
	defer standing.unregister()
	defer standing.schedules.close()
	host, ok := standing.program.TemplateHost.(*programTemplateHost)
	if !ok || host.native.available() {
		t.Fatal("a provider of the product's own before its repositories can be read")
	}
	device.leg = &sidecarConnectLeg{sidecar: device, components: []SidecarComponent{&EvsComponent{client: &EvsClient{}}}}
	if !host.native.available() {
		t.Fatal("no provider of the product's own")
	}
	shapes := []*EnclaveShape{{HourNanoUsd: 90}, {HourNanoUsd: 40}}
	var shapesErr error
	rooms := &templateRoomProvider{device: device, shapes: func(context.Context) ([]*EnclaveShape, error) { return shapes, shapesErr }}
	other := &testTemplateProvision{}
	inRooms := &programTemplateSession{host: host, provider: rooms}
	elsewhere := &programTemplateSession{host: host, provider: other}
	own := NewId().String()
	for _, c := range []struct {
		repository string
		want       ProgramTemplateProvider
	}{
		{repository: own, want: rooms}, {repository: "acme/api", want: host.native}, {repository: "acme/" + own, want: host.native}, {repository: "api", want: host.native}, {repository: (Id{}).String(), want: host.native},
	} {
		if got := inRooms.at(c.repository); got != c.want {
			t.Errorf("%s is served by %T", c.repository, got)
		}
		if got := elsewhere.at(c.repository); got != ProgramTemplateProvider(other) {
			t.Errorf("%s of another source is served by %T", c.repository, got)
		}
	}
	if price, err := inRooms.createPrice(t.Context()); price != 40 || err != nil {
		t.Errorf("an hour of a new enclave costs %d: %v", price, err)
	}
	if price, err := elsewhere.createPrice(t.Context()); price != 0 || err != nil {
		t.Errorf("a source that names no price: %d: %v", price, err)
	}
	shapesErr = errors.New("none on sale")
	if price, err := inRooms.createPrice(t.Context()); price != 0 || !errors.Is(err, shapesErr) {
		t.Errorf("no enclave can be made: %d: %v", price, err)
	}
}
