package model

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
)

// UI-75 through UI-80. The release cut exports the device package labels
// and contexts here beside the frontier data. The initial snapshot matches
// the products page's 2026-12-16 release data. A source build has no
// downloadable packages. The release test checks a populated manifest.
//
//go:embed compute_price_list_local.json
var computeLocalPriceData []byte

// A free model available locally. Remote use is off until a cut ships remote
// harnesses and its data says so.
type ComputeLocalModel struct {
	Label     string                `json:"label"`
	Devices   []*ComputeLocalDevice `json:"devices"`
	RemoteUse bool                  `json:"remote_use"`
}

// One device class with all its pinned variants and the largest context.
type ComputeLocalDevice struct {
	DeviceClass   string   `json:"device_class"`
	Variants      []string `json:"variants"`
	ContextWindow int64    `json:"context_window"`
	MemoryGib     int64    `json:"memory_gib,omitempty"`
}

// The price list never needs the manifest's package URLs or hashes.
type computeLocalPriceRelease struct {
	Label string `json:"label"`
	// Whether the release has remote harnesses, which reach this model from
	// the network's other devices (UI-78).
	RemoteUse bool `json:"remote_use,omitempty"`
	Packages  []struct {
		Model         string `json:"model"`
		Variant       string `json:"variant"`
		DeviceClass   string `json:"device_class"`
		ContextWindow int64  `json:"context_window"`
		MemoryGib     int64  `json:"memory_gib,omitempty"`
	} `json:"packages"`
}

// Read the cut strictly. The row has one device entry per class, always
// ordered from phones to desktops regardless of the manifest's order.
func computeLocalPriceRow(data []byte) (*ComputeLocalModel, error) {
	release := &computeLocalPriceRelease{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !json.Valid(data) || decoder.Decode(release) != nil || release.Label == "" || len(release.Packages) == 0 {
		return nil, fmt.Errorf("%w: invalid local release", ErrComputePriceList)
	}
	classes := []string{"phone", "laptop", "desktop"}
	devices := map[string]*ComputeLocalDevice{}
	for _, entry := range release.Packages {
		if !slices.Contains(classes, entry.DeviceClass) || entry.Model == "" || entry.Variant == "" || entry.ContextWindow <= 0 || entry.MemoryGib < 0 {
			return nil, fmt.Errorf("%w: invalid local package", ErrComputePriceList)
		}
		device := devices[entry.DeviceClass]
		if device == nil {
			device = &ComputeLocalDevice{DeviceClass: entry.DeviceClass, MemoryGib: entry.MemoryGib}
			devices[entry.DeviceClass] = device
		}
		if slices.Contains(device.Variants, entry.Variant) {
			return nil, fmt.Errorf("%w: duplicate local variant", ErrComputePriceList)
		}
		device.Variants = append(device.Variants, entry.Variant)
		device.ContextWindow = max(device.ContextWindow, entry.ContextWindow)
		device.MemoryGib = min(device.MemoryGib, entry.MemoryGib)
	}
	local := &ComputeLocalModel{Label: release.Label, RemoteUse: release.RemoteUse}
	for _, class := range classes {
		if entry := devices[class]; entry != nil {
			local.Devices = append(local.Devices, entry)
		}
	}
	return local, nil
}
