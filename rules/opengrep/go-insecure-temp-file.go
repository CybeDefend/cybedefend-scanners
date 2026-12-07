//go:build ignore

// Annotated test file for go-insecure-temp-file. Deliberately vulnerable: do not run.
package sample

import (
	"io/ioutil"
	"os"
	"path/filepath"
)

func export(data []byte) error {
	// ruleid: go-insecure-temp-file
	return os.WriteFile("/tmp/export.csv", data, 0o644)
}

func lockFile() (*os.File, error) {
	// ruleid: go-insecure-temp-file
	return os.Create("/tmp/app.lock")
}

func legacy(data []byte) {
	// ruleid: go-insecure-temp-file
	ioutil.WriteFile("/var/tmp/cache.json", data, 0600)
}

func joined(data []byte) error {
	// ruleid: go-insecure-temp-file
	return os.WriteFile(filepath.Join(os.TempDir(), "session.json"), data, 0o600)
}

func dir() error {
	// ruleid: go-insecure-temp-file
	return os.MkdirAll("/tmp/build-cache", 0o755)
}

func random(data []byte) error {
	// ok: go-insecure-temp-file
	f, err := os.CreateTemp("", "export-*.csv")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	return err
}

func randomDir() (string, error) {
	// ok: go-insecure-temp-file
	return os.MkdirTemp("", "build-")
}

func configured(path string, data []byte) error {
	// ok: go-insecure-temp-file
	return os.WriteFile(path, data, 0o600)
}

func appDir(data []byte) error {
	// ok: go-insecure-temp-file
	return os.WriteFile("/var/lib/app/state.json", data, 0o600)
}

func readOnly() {
	// Opening for reading is not creating a file.
	// ok: go-insecure-temp-file
	os.ReadFile("/tmp/input.txt")
}
