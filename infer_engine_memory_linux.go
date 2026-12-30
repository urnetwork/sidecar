//go:build linux && !ios_extension && !sidecar_http

package sidecar

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
)

// A line of /proc/meminfo, in bytes.
func inferEngineMeminfo(name string) (int64, error) {
	meminfo, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	defer meminfo.Close()
	scanner := bufio.NewScanner(meminfo)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 3 && fields[0] == name+":" && fields[2] == "kB" {
			kibibytes, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			if 0 < kibibytes {
				return kibibytes * 1024, nil
			}
			break
		}
	}
	return 0, errors.New("/proc/meminfo gives no " + name)
}

// Whether less than minFreeFraction of the device's memory is free, on Linux and on Android. Not short where the kernel
// doesn't say.
func inferEngineMemoryShort(minFreeFraction float64) bool {
	total, err := inferEngineMeminfo("MemTotal")
	if err != nil {
		return false
	}
	available, err := inferEngineMeminfo("MemAvailable")
	return err == nil && float64(available) < minFreeFraction*float64(total)
}
