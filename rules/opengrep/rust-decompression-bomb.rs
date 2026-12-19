// Annotated test file for rust-decompression-bomb. Deliberately vulnerable: do not run.
use std::fs::File;
use std::io::{self, Read};

use actix_web::{post, web, HttpResponse};
use bytes::Bytes;
use flate2::read::{GzDecoder, ZlibDecoder};
use tar::Archive;

const MAX: u64 = 10 * 1024 * 1024;

#[post("/gz")]
async fn upload(body: Bytes) -> HttpResponse {
    let mut d = GzDecoder::new(&body[..]);
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    d.read_to_end(&mut out).unwrap_or_default();
    HttpResponse::Ok().body(out)
}

fn to_string(body: &[u8]) -> io::Result<String> {
    let mut d = flate2::read::DeflateDecoder::new(body);
    let mut s = String::new();
    // ruleid: rust-decompression-bomb
    d.read_to_string(&mut s)?;
    Ok(s)
}

fn copy_to_file(body: &[u8], path: &str) -> io::Result<u64> {
    let mut d = ZlibDecoder::new(body);
    let mut f = File::create(path)?;
    // ruleid: rust-decompression-bomb
    io::copy(&mut d, &mut f)
}

fn inline(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    GzDecoder::new(body).read_to_end(&mut out)?;
    Ok(out)
}

fn zstd_all(body: &[u8]) -> io::Result<Vec<u8>> {
    // ruleid: rust-decompression-bomb
    zstd::stream::decode_all(body)
}

fn zstd_reader(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut d = zstd::stream::read::Decoder::new(body)?;
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    d.read_to_end(&mut out)?;
    Ok(out)
}

fn miniz(body: &[u8]) -> Vec<u8> {
    // ruleid: rust-decompression-bomb
    miniz_oxide::inflate::decompress_to_vec(body).unwrap_or_default()
}

fn tar_gz(upload: File, dir: &str) -> io::Result<()> {
    let gz = GzDecoder::new(upload);
    // ruleid: rust-decompression-bomb
    Archive::new(gz).unpack(dir)
}

fn tar_gz_var(upload: File, dir: &str) -> io::Result<()> {
    let gz = GzDecoder::new(upload);
    let mut archive = Archive::new(gz);
    // ruleid: rust-decompression-bomb
    archive.unpack(dir)
}

fn zip_entries(upload: File, dir: &std::path::Path) -> zip::result::ZipResult<()> {
    let mut archive = zip::ZipArchive::new(upload)?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let mut out = File::create(dir.join(file.name()))?;
        // ruleid: rust-decompression-bomb
        io::copy(&mut file, &mut out)?;
    }
    Ok(())
}

fn zip_extract(upload: File, dir: &str) -> zip::result::ZipResult<()> {
    let mut archive = zip::ZipArchive::new(upload)?;
    // ruleid: rust-decompression-bomb
    archive.extract(dir)
}

fn bounded(body: &[u8]) -> io::Result<Vec<u8>> {
    let d = GzDecoder::new(body);
    let mut out = Vec::new();
    // ok: rust-decompression-bomb
    d.take(MAX).read_to_end(&mut out)?;
    Ok(out)
}

fn bounded_copy(body: &[u8], path: &str) -> io::Result<u64> {
    let d = ZlibDecoder::new(body);
    let mut f = File::create(path)?;
    // ok: rust-decompression-bomb
    io::copy(&mut d.take(MAX), &mut f)
}

fn bounded_bulk(body: &[u8]) -> io::Result<Vec<u8>> {
    // ok: rust-decompression-bomb
    zstd::bulk::decompress(body, MAX as usize)
}

fn bounded_miniz(body: &[u8]) -> Option<Vec<u8>> {
    // ok: rust-decompression-bomb
    miniz_oxide::inflate::decompress_to_vec_with_limit(body, MAX as usize).ok()
}

fn zip_checked(upload: File, dir: &std::path::Path) -> zip::result::ZipResult<()> {
    let mut archive = zip::ZipArchive::new(upload)?;
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        if file.size() > MAX {
            continue;
        }
        let mut out = File::create(dir.join(file.name()))?;
        // ok: rust-decompression-bomb
        io::copy(&mut file, &mut out)?;
    }
    Ok(())
}

fn plain(path: &str) -> io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let mut out = Vec::new();
    // ok: rust-decompression-bomb
    f.read_to_end(&mut out)?;
    Ok(out)
}

fn compress(body: &[u8]) -> io::Result<Vec<u8>> {
    let mut e = flate2::read::GzEncoder::new(body, flate2::Compression::default());
    let mut out = Vec::new();
    // ok: rust-decompression-bomb
    e.read_to_end(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let mut d = GzDecoder::new(&b""[..]);
        let mut out = Vec::new();
        // Opengrep cannot match a #[cfg(test)] module, so unit tests inside a source file are reported.
        // todook: rust-decompression-bomb
        d.read_to_end(&mut out).unwrap();
    }
}

// --- libflate decoders ---

// Another crate's Decoder, with no libflate import in scope.
mod frame_codec {
    use std::io::Read;
    use line_codec::Decoder;

    pub fn frames(i: &[u8]) -> Vec<u8> {
        let mut dec = Decoder::new(i);
        let mut out = Vec::new();
        // ok: rust-decompression-bomb
        dec.read_to_end(&mut out).unwrap();
        out
    }
}

fn libflate_deflate_full_path(i: &[u8]) -> Vec<u8> {
    let mut dec = libflate::deflate::Decoder::new(i);
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    dec.read_to_end(&mut out).unwrap();
    out
}

fn libflate_module_path(i: &[u8]) -> io::Result<Vec<u8>> {
    let mut dec = libflate::zlib::Decoder::new(i)?;
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    io::copy(&mut dec, &mut out)?;
    Ok(out)
}

fn libflate_inline(i: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    libflate::gzip::Decoder::new(i)?.read_to_end(&mut out)?;
    Ok(out)
}

fn libflate_bounded(i: &[u8]) -> io::Result<Vec<u8>> {
    let dec = libflate::deflate::Decoder::new(i);
    let mut out = Vec::new();
    // ok: rust-decompression-bomb
    dec.take(MAX).read_to_end(&mut out)?;
    Ok(out)
}

use libflate::gzip::Decoder;

fn libflate_imported(i: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut dec = Decoder::new(&i[..]).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    // ruleid: rust-decompression-bomb
    dec.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

fn libflate_imported_string(i: &[u8]) -> io::Result<String> {
    let mut dec = Decoder::new(i)?;
    let mut s = String::new();
    // ruleid: rust-decompression-bomb
    dec.read_to_string(&mut s)?;
    Ok(s)
}
