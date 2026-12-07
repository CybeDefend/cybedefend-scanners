//go:build ignore

// Annotated test file for go-world-writable-permissions. Deliberately vulnerable: do not run.
package sample

import (
	"io/ioutil"
	"os"
)

func share(path string) {
	// ruleid: go-world-writable-permissions
	os.Chmod(path, 0777)
	// ruleid: go-world-writable-permissions
	os.Chmod(path, 0o666)
	// ruleid: go-world-writable-permissions
	os.Chmod(path, os.FileMode(0776))
}

func handle(f *os.File) {
	// ruleid: go-world-writable-permissions
	f.Chmod(0777)
}

func write(path string, data []byte) {
	// ruleid: go-world-writable-permissions
	os.WriteFile(path, data, 0777)
	// ruleid: go-world-writable-permissions
	ioutil.WriteFile(path, data, 0o772)
	// ruleid: go-world-writable-permissions
	os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0777)
}

func safe(path string, data []byte, f *os.File) {
	// ok: go-world-writable-permissions
	os.Chmod(path, 0600)
	// ok: go-world-writable-permissions
	os.Chmod(path, 0o755)
	// ok: go-world-writable-permissions
	f.Chmod(0640)
	// ok: go-world-writable-permissions
	os.WriteFile(path, data, 0o600)
	// 0666 when creating a file is the os.Create default and is reduced by the umask.
	// ok: go-world-writable-permissions
	os.WriteFile(path, data, 0666)
	// ok: go-world-writable-permissions
	os.OpenFile(path, os.O_RDONLY, 0)
	// Directories created with 0777 are the Go idiom and are reduced by the umask.
	// ok: go-world-writable-permissions
	os.MkdirAll(path, 0777)
}

func variable(path string, mode os.FileMode) {
	// ok: go-world-writable-permissions
	os.Chmod(path, mode)
}
