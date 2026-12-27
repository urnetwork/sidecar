//go:build !ios_extension && !sidecar_http

// Each command's own limits in a container (DESIGN-THIRD-PASS.md 53.6, D5; DESIGN-COMPUTE §11.10): the scope holds all
// of a container's commands to one ceiling, so without these one build could take the memory and the CPU every other
// command needs. Each command Exec starts has a cgroup of its own beneath ur-exec, and takes there:
//
//	cpu.weight  one command's share among its siblings, however many processes it starts
//	memory.max  a share of the scope's own ceiling, or of the VM's memory where the scope has none; past it the kernel
//	            ends one of the command's own processes, the largest, and no other command's
//
// Both hold from the command's first instruction, since it starts in its cgroup. A kernel or a scope without the
// controllers refuses the container's start, and a leaf that takes no limit refuses its command: neither runs without
// them. Under runsc (D-ENC-13's evaluation) the sandbox holds every command and an Exec has no cgroup of its own, so
// the scope's limits are the only ones.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// cgroup v2's files, and cpu.weight's range.
const (
	enclaveCgroupSubtreeControlName = "cgroup.subtree_control"
	enclaveCgroupCpuWeightName      = "cpu.weight"
	enclaveCgroupMemoryMaxName      = "memory.max"
	enclaveCgroupNoLimit            = "max"
	enclaveCgroupCpuWeightMax       = 10000
)

// A cgroup file that does not read as the kernel writes it.
var errEnclaveCgroupFile = errors.New("a cgroup file does not read")

// What one command may take: EnclaveContainerRoleSettings' ExecCpuWeight and ExecMemoryMaxPercent. Zero is no limit.
type EnclaveContainerExecLimits struct {
	CpuWeight        int
	MemoryMaxPercent int
}

// Lets the commands' cgroups beneath execPath take the limits: the controllers on, from the scope down. Called once
// the scope's own processes run in its children, as nspawn puts them.
func (self *EnclaveContainerExecLimits) prepare(scopePath string, execPath string) error {
	controllers := []string{}
	if 0 < self.CpuWeight {
		controllers = append(controllers, "+cpu")
	}
	if 0 < self.MemoryMaxPercent {
		controllers = append(controllers, "+memory")
	}
	if len(controllers) == 0 {
		return nil
	}
	for _, directory := range []string{scopePath, execPath} {
		if err := writeEnclaveCgroupFile(filepath.Join(directory, enclaveCgroupSubtreeControlName), strings.Join(controllers, " ")); err != nil {
			return fmt.Errorf("%w: a command's own limits need the cpu and memory controllers: %w", ErrEnclaveContainerKernel, err)
		}
	}
	return nil
}

// Writes the limits into a command's cgroup before it starts. scopePath is the scope whose ceiling the memory is a
// share of, and vmMemory answers the VM's.
func (self *EnclaveContainerExecLimits) apply(scopePath string, leafPath string, vmMemory func() (int64, error)) error {
	if 0 < self.CpuWeight {
		if err := writeEnclaveCgroupFile(filepath.Join(leafPath, enclaveCgroupCpuWeightName), strconv.Itoa(self.CpuWeight)); err != nil {
			return err
		}
	}
	if self.MemoryMaxPercent <= 0 {
		return nil
	}
	ceiling, limited, err := readEnclaveCgroupMemoryMax(scopePath)
	if err != nil {
		return err
	}
	if !limited {
		if ceiling, err = vmMemory(); err != nil {
			return err
		}
	}
	// the hundreds and the rest apart, since a ceiling times 100 may pass an int64
	percent := int64(self.MemoryMaxPercent)
	return writeEnclaveCgroupFile(filepath.Join(leafPath, enclaveCgroupMemoryMaxName), strconv.FormatInt(ceiling/100*percent+ceiling%100*percent/100, 10))
}

// A cgroup's memory ceiling in bytes, false for none.
func readEnclaveCgroupMemoryMax(cgroupPath string) (int64, bool, error) {
	text, err := os.ReadFile(filepath.Join(cgroupPath, enclaveCgroupMemoryMaxName))
	if err != nil {
		return 0, false, err
	}
	value := strings.TrimSpace(string(text))
	if value == enclaveCgroupNoLimit {
		return 0, false, nil
	}
	byteCount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || byteCount < 0 {
		return 0, false, fmt.Errorf("%w: %s", errEnclaveCgroupFile, enclaveCgroupMemoryMaxName)
	}
	return byteCount, true, nil
}

// Writes a cgroup file in one write, as the kernel reads it. The file is the kernel's, so none is made: one that is
// absent is a controller that is off.
func writeEnclaveCgroupFile(name string, text string) error {
	file, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = io.WriteString(file, text)
	return errors.Join(err, file.Close())
}

// MemTotal of /proc/meminfo's text, in bytes.
func parseEnclaveMemTotal(text string) (int64, error) {
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "MemTotal:" && fields[2] == "kB" {
			kibibytes, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil || kibibytes <= 0 || kibibytes != kibibytes*1024/1024 {
				break
			}
			return kibibytes * 1024, nil
		}
	}
	return 0, fmt.Errorf("%w: MemTotal", errEnclaveCgroupFile)
}

// The VM's memory.
func enclaveVmMemory() (int64, error) {
	text, err := fs.ReadFile(os.DirFS("/proc"), "meminfo")
	if err != nil {
		return 0, err
	}
	return parseEnclaveMemTotal(string(text))
}
