package adapter

import (
	"os"
	"path/filepath"
	"testing"
)

// fakeRoot writes the given files under a temporary root.
func fakeRoot(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const meminfo16G = "MemTotal:       16777216 kB\nMemFree:         1000000 kB\n"

func TestAvailableMemory(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  uint64
		ok    bool
	}{
		{"machine only", map[string]string{"proc/meminfo": meminfo16G}, 16 << 30, true},
		{"cgroup v2 limit", map[string]string{"proc/meminfo": meminfo16G, "sys/fs/cgroup/memory.max": "2147483648\n"}, 2 << 30, true},
		{"cgroup v2 without limit", map[string]string{"proc/meminfo": meminfo16G, "sys/fs/cgroup/memory.max": "max\n"}, 16 << 30, true},
		{"cgroup v2 limit above the machine", map[string]string{"proc/meminfo": meminfo16G, "sys/fs/cgroup/memory.max": "68719476736\n"}, 16 << 30, true},
		{"cgroup v1 limit", map[string]string{"proc/meminfo": meminfo16G, "sys/fs/cgroup/memory/memory.limit_in_bytes": "3221225472\n"}, 3 << 30, true},
		{"cgroup v1 without limit", map[string]string{"proc/meminfo": meminfo16G, "sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n"}, 16 << 30, true},
		{"cgroup limit, no meminfo", map[string]string{"sys/fs/cgroup/memory.max": "1073741824"}, 1 << 30, true},
		{"nothing readable", nil, 0, false},
		{"garbage", map[string]string{"proc/meminfo": "MemTotal: lots kB\n", "sys/fs/cgroup/memory.max": "lots"}, 0, false},
	}
	for _, c := range cases {
		got, ok := readAvailableMemory(fakeRoot(t, c.files))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: %d, %v; want %d, %v", c.name, got, ok, c.want, c.ok)
		}
	}
}
