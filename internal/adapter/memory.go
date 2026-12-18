package adapter

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// availableMemory returns, in bytes, the memory the scanner may use: the
// memory limit of its container (cgroup v2 or v1) when it has one, else the
// machine's total memory. ok is false when neither can be read (a system
// without /proc, such as macOS).
var availableMemory = func() (bytes uint64, ok bool) { return readAvailableMemory("/") }

// readAvailableMemory is availableMemory read under root, so that tests can
// give it a fake /proc and /sys.
func readAvailableMemory(root string) (uint64, bool) {
	total, haveTotal := memTotal(filepath.Join(root, "proc", "meminfo"))
	limit, haveLimit := cgroupMemoryLimit(root)
	switch {
	case haveLimit && (!haveTotal || limit < total):
		return limit, true
	case haveTotal:
		return total, true
	}
	return 0, false
}

// memTotal reads the MemTotal line of /proc/meminfo, given in kB.
func memTotal(path string) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "MemTotal:" {
			kb, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil || kb == 0 {
				return 0, false
			}
			return kb * 1024, true
		}
	}
	return 0, false
}

// unlimitedV1 is above any real limit: cgroup v1 writes a value near
// 2^63 when a container has no memory limit.
const unlimitedV1 = 1 << 60

// cgroupMemoryLimit reads the container's memory limit: memory.max under
// cgroup v2 (« max » when there is none), memory.limit_in_bytes under v1.
func cgroupMemoryLimit(root string) (uint64, bool) {
	if b, err := os.ReadFile(filepath.Join(root, "sys", "fs", "cgroup", "memory.max")); err == nil {
		v := strings.TrimSpace(string(b))
		if v == "max" {
			return 0, false
		}
		n, err := strconv.ParseUint(v, 10, 64)
		return n, err == nil && n > 0
	}
	if b, err := os.ReadFile(filepath.Join(root, "sys", "fs", "cgroup", "memory", "memory.limit_in_bytes")); err == nil {
		n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return n, err == nil && n > 0 && n < unlimitedV1
	}
	return 0, false
}
