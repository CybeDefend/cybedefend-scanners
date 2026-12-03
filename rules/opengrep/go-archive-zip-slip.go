//go:build ignore

// Annotated test file for go-archive-zip-slip. Deliberately vulnerable: do not run.
package sample

import (
	"archive/tar"
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func unzip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if f.FileInfo().IsDir() {
			// ruleid: go-archive-zip-slip
			os.MkdirAll(target, 0o755)
			continue
		}
		// ruleid: go-archive-zip-slip
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, f.Mode())
		if err != nil {
			return err
		}
		rc, _ := f.Open()
		io.Copy(out, rc)
	}
	return nil
}

func untar(in io.Reader, dest string) error {
	tr := tar.NewReader(in)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		path := dest + "/" + hdr.Name
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			// ruleid: go-archive-zip-slip
			os.Symlink(hdr.Linkname, path)
		case tar.TypeReg:
			// ruleid: go-archive-zip-slip
			f, _ := os.Create(path)
			io.Copy(f, tr)
		}
	}
}

func extractOne(f *zip.File, dest string) error {
	// ruleid: go-archive-zip-slip
	return os.WriteFile(filepath.Join(dest, f.Name), nil, 0o644)
}

func unzipChecked(src, dest string) error {
	r, _ := zip.OpenReader(src)
	for _, f := range r.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
			continue
		}
		// ok: go-archive-zip-slip
		os.Create(target)
	}
	return nil
}

func untarIsLocal(tr *tar.Reader, dest string) error {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		if !filepath.IsLocal(hdr.Name) {
			continue
		}
		// ok: go-archive-zip-slip
		os.Create(filepath.Join(dest, hdr.Name))
	}
}

func flatten(src, dest string) error {
	r, _ := zip.OpenReader(src)
	for _, f := range r.File {
		// ok: go-archive-zip-slip
		os.Create(filepath.Join(dest, filepath.Base(f.Name)))
	}
	return nil
}

func listOnly(src string) {
	r, _ := zip.OpenReader(src)
	for _, f := range r.File {
		// Reading entry names without writing to disk is fine.
		// ok: go-archive-zip-slip
		println(f.Name)
	}
}

func unrelatedName(dest string, user struct{ Name string }) {
	// A Name field that does not come from an archive entry.
	// ok: go-archive-zip-slip
	os.MkdirAll(filepath.Join(dest, user.Name), 0o755)
}

func unzipSanitized(rd *zip.Reader, out string) error {
	for _, f := range rd.File {
		p := sanitizePath(f.Name)
		if p == "" {
			continue
		}
		// ok: go-archive-zip-slip
		os.MkdirAll(filepath.Join(out, p), 0o700)
	}
	return nil
}

func untarWithHelper(tr *tar.Reader, outputDirPath string) error {
	for {
		header, err := tr.Next()
		if err != nil {
			return err
		}
		// filesystem.JoinPaths is the application's own safe join (it roots the entry under "/" first).
		p := filesystem.JoinPaths(outputDirPath, header.Name)
		// ok: go-archive-zip-slip
		os.MkdirAll(p, 0o755)
		// ok: go-archive-zip-slip
		os.Create(p)
	}
}

// ---- Adversarial cases ----

func r5UnzipJoin(zr *zip.Reader, dest string) error {
	for _, f := range zr.File {
		target := filepath.Join(dest, f.Name)
		if f.FileInfo().IsDir() {
			// ruleid: go-archive-zip-slip
			os.MkdirAll(target, 0o755)
			continue
		}
		// ruleid: go-archive-zip-slip
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, f.Mode())
		if err != nil {
			return err
		}
		out.Close()
	}
	return nil
}

func r5UnzipChecked(zr *zip.Reader, dest string) error {
	for _, f := range zr.File {
		target := filepath.Join(dest, f.Name)
		if !strings.HasPrefix(target, filepath.Clean(dest)+string(os.PathSeparator)) {
			return fmt.Errorf("illegal path %s", f.Name)
		}
		// ok: go-archive-zip-slip
		out, _ := os.Create(target)
		out.Close()
	}
	return nil
}

func r5UnzipLocal(zr *zip.Reader, dest string) error {
	for _, f := range zr.File {
		if !filepath.IsLocal(f.Name) {
			continue
		}
		// ok: go-archive-zip-slip
		out, _ := os.Create(filepath.Join(dest, f.Name))
		out.Close()
	}
	return nil
}

func r5UntarSymlink(tr *tar.Reader, dest string) error {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		// ruleid: go-archive-zip-slip
		os.Symlink(hdr.Linkname, filepath.Join(dest, hdr.Name))
	}
}

func r5UntarBase(tr *tar.Reader, dest string) error {
	for {
		hdr, err := tr.Next()
		if err != nil {
			return err
		}
		// Only the last element of the entry name is kept.
		// ok: go-archive-zip-slip
		out, _ := os.Create(filepath.Join(dest, filepath.Base(hdr.Name)))
		out.Close()
	}
}
