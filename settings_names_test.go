package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// The settings that a leg's constructor gives run a Sidecar once a host has set its urls. Sockets.Names is nil on every
// leg but a page's, where nil holds the device to none; a page's Worker is refused without its names, whoever made its
// settings, and takes what its constructor gives.
func TestDefaultSettingsOfThisLegAreTaken(t *testing.T) {
	names := func(settings *SidecarSettings, value *SidecarSocketNamesSettings) *SidecarSettings {
		settings.Sockets.Names = value
		return settings
	}
	page := &SidecarSocketNamesSettings{Listen: []string{"smtp/25/mx"}, Dial: []string{"ur/smtpedge", "evs/store"}}
	worker := sidecarSettingsLeg == sidecarLegWorker
	if given := validSidecarSettings(); (given.Sockets.Names != nil) != worker {
		t.Errorf("the leg's own names: %+v, a page's Worker: %t", given.Sockets.Names, worker)
	} else if err := given.validate(); err != nil {
		t.Errorf("the leg's own settings: %v", err)
	}
	if err := names(validSidecarSettings(), page).validate(); err != nil {
		t.Errorf("a page's names: %v", err)
	}
	err := names(validSidecarSettings(), nil).validate()
	if !worker && err != nil {
		t.Errorf("no names on a leg that is held to none: %v", err)
	}
	if worker && (!errors.Is(err, errInvalidSettings) || !strings.Contains(err.Error(), "Sockets.Names")) {
		t.Errorf("no names in a page's Worker: %v", err)
	}
}

// A nil that no field gives a meaning is refused as before.
func TestAStructWhoseNilHasNoMeaningIsRefused(t *testing.T) {
	for name, clear := range map[string]func(settings *SidecarSettings){
		"SidecarSettings.Search":            func(settings *SidecarSettings) { settings.Search = nil },
		"SidecarSettings.Gkm":               func(settings *SidecarSettings) { settings.Gkm = nil },
		"SidecarSettings.Sockets.Listeners": func(settings *SidecarSettings) { settings.Sockets.Listeners = nil },
	} {
		settings := validSidecarSettings()
		clear(settings)
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s left nil: %v", name, err)
		}
	}
}
