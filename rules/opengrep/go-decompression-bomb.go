//go:build ignore

// Annotated test file for go-decompression-bomb. Deliberately vulnerable: do not run.
package sample

import (
	"archive/zip"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"io/ioutil"
	"net/http"
	"os"
)

func upload(w http.ResponseWriter, r *http.Request) {
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return
	}
	// ruleid: go-decompression-bomb
	data, _ := io.ReadAll(zr)
	_ = data
}

func extractTo(dst *os.File, src io.Reader) error {
	zr, err := zlib.NewReader(src)
	if err != nil {
		return err
	}
	// ruleid: go-decompression-bomb
	_, err = io.Copy(dst, zr)
	return err
}

func inflate(src io.Reader) []byte {
	fr := flate.NewReader(src)
	// ruleid: go-decompression-bomb
	b, _ := ioutil.ReadAll(fr)
	return b
}

func zipEntries(r *zip.Reader, dst io.Writer) {
	for _, f := range r.File {
		rc, err := f.Open()
		if err != nil {
			continue
		}
		// ruleid: go-decompression-bomb
		io.Copy(dst, rc)
		rc.Close()
	}
}

func limited(w http.ResponseWriter, r *http.Request) {
	zr, err := gzip.NewReader(r.Body)
	if err != nil {
		return
	}
	// ok: go-decompression-bomb
	data, _ := io.ReadAll(io.LimitReader(zr, 10<<20))
	_ = data
}

func copyN(dst io.Writer, src io.Reader) error {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return err
	}
	// ok: go-decompression-bomb
	_, err = io.CopyN(dst, zr, 1<<30)
	return err
}

func zipChecked(r *zip.Reader, dst io.Writer) {
	for _, f := range r.File {
		if f.UncompressedSize64 > 100<<20 {
			continue
		}
		rc, _ := f.Open()
		// ok: go-decompression-bomb
		io.Copy(dst, rc)
	}
}

func plainCopy(dst io.Writer, src io.Reader) {
	// Not a decompressing reader.
	// ok: go-decompression-bomb
	io.Copy(dst, src)
}

func openFile(dst io.Writer) {
	fh, _ := os.Open("report.csv")
	// os.Open returns a plain file, not a decompressor; only Open with no argument (zip.File.Open) is tracked.
	// ok: go-decompression-bomb
	io.Copy(dst, fh)
}

func uploadedFile(w http.ResponseWriter, r *http.Request, dst io.Writer) {
	_, fh, _ := r.FormFile("file")
	f, _ := fh.Open()
	// An uploaded multipart file is not a decompressor.
	// ok: go-decompression-bomb
	io.Copy(dst, f)
}

func extractOne(f *zip.File, dst io.Writer) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	// ruleid: go-decompression-bomb
	_, err = io.Copy(dst, rc)
	return err
}
