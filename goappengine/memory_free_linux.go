//go:build linux && !android && !ios_extension && !sidecar_http && !sidecar_page

package goappengine

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

func freeMemory() (int64, error) {
	content, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(content)) {
		if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "MemAvailable:" {
			kilobytes, err := strconv.ParseInt(fields[1], 10, 64)
			return kilobytes * 1024, err
		}
	}
	return 0, errors.New("the system doesn't say how much memory is free")
}
