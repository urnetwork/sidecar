//go:build !ios_extension && !sidecar_http && linux

// Read through procfs and sysfs. No path in this file is user-selected.
package sidecar

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Return an empty string for optional firmware counters that are absent.
func harnessLinuxMetric(name string) string {
	data, _ := os.ReadFile(name)
	return strings.TrimSpace(string(data))
}

// The kernel exports memory totals in KiB.
func harnessLinuxMemory(text string) (int64, int64) {
	var total, free int64
	for line := range strings.SplitSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] != "kB" {
			continue
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = kb << 10
		case "MemAvailable:":
			free = kb << 10
		}
	}
	return total, free
}

// Ignore guest time, already included by Linux in the user counters.
func (self *harnessNativeMeter) linuxLoad(text string) (float64, error) {
	line, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, errors.New("missing host CPU report")
	}
	var total, idle uint64
	for i, field := range fields[1:min(len(fields), 9)] {
		value, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return 0, err
		}
		if i == 3 || i == 4 {
			idle += value
		}
		total += value
	}
	return self.load(idle, total), nil
}

// A stalled memory reclaim is pressure even while CPU is under target.
func harnessLinuxPressure(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		for field := range strings.FieldsSeq(line) {
			if raw, ok := strings.CutPrefix(field, "avg10="); ok {
				value, err := strconv.ParseFloat(raw, 64)
				return err == nil && value > 0
			}
		}
	}
	return false
}

// Report package/core pairs, battery state and any measured GPU memory.
// A missing optional counter never supplies a fictitious device.
func (self *harnessNativeMeter) read(sample *HarnessHostSample, parent string) error {
	sample.Logical = runtime.NumCPU()
	cores := map[string]bool{}
	for block := range strings.SplitSeq(harnessLinuxMetric("/proc/cpuinfo"), "\n\n") {
		name, pkg, core := "", "", ""
		for line := range strings.SplitSeq(block, "\n") {
			key, value, _ := strings.Cut(line, ":")
			switch strings.TrimSpace(key) {
			case "model name":
				name = strings.TrimSpace(value)
			case "physical id":
				pkg = strings.TrimSpace(value)
			case "core id":
				core = strings.TrimSpace(value)
			}
		}
		if name != "" {
			sample.Model = name
		}
		if pkg != "" && core != "" {
			cores[pkg+"/"+core] = true
		}
	}
	sample.Physical = sample.Logical
	if len(cores) > 0 {
		sample.Physical = min(len(cores), sample.Logical)
	}
	load, err := self.linuxLoad(harnessLinuxMetric("/proc/stat"))
	if err != nil {
		return err
	}
	sample.Load = load
	sample.Total, sample.Available = harnessLinuxMemory(harnessLinuxMetric("/proc/meminfo"))
	sample.Pressure = harnessLinuxPressure(harnessLinuxMetric("/proc/pressure/memory"))
	devices, _ := filepath.Glob("/sys/class/power_supply/*")
	for _, device := range devices {
		if harnessLinuxMetric(device+"/type") != "Battery" {
			continue
		}
		sample.OnBattery = harnessLinuxMetric(device+"/status") == "Discharging"
		if level, err := strconv.ParseFloat(harnessLinuxMetric(device+"/capacity"), 64); err == nil {
			sample.Battery = level / 100
		}
	}
	cards, _ := filepath.Glob("/sys/class/drm/card*/device/mem_info_vram_total")
	for _, card := range cards {
		memory, err := strconv.ParseInt(harnessLinuxMetric(card), 10, 64)
		if err == nil && memory > 0 {
			sample.Accelerators = append(sample.Accelerators, HarnessHostAccelerator{Kind: "gpu", Memory: memory})
		}
	}
	volume, err := harnessVolume(parent)
	if err != nil {
		return err
	}
	sample.Volumes = []HarnessHostVolume{volume}
	return nil
}
