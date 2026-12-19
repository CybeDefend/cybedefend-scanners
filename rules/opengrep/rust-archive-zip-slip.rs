// Annotated test file for rust-archive-zip-slip. Deliberately vulnerable: do not run.
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

fn extract_zip(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    for i in 0..archive.len() {
        let mut file = archive.by_index(i).unwrap();
        let out = dest.join(file.name());
        // ruleid: rust-archive-zip-slip
        let mut f = File::create(&out).unwrap();
        io::copy(&mut file, &mut f).unwrap();
    }
}

fn extract_zip_var(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        let name = file.name().to_string();
        let out = PathBuf::from(&name);
        // ruleid: rust-archive-zip-slip
        fs::create_dir_all(dest.join(out)).unwrap();
    }
}

fn extract_tar(archive_reader: File, dest: &Path) {
    let mut archive = tar::Archive::new(archive_reader);
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        // ruleid: rust-archive-zip-slip
        entry.unpack(dest.join(&path)).unwrap();
    }
}

// ---- negatives ----

fn extract_enclosed(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        let Some(rel) = file.enclosed_name() else { continue };
        let out = dest.join(rel);
        // ok: rust-archive-zip-slip
        File::create(&out).unwrap();
    }
}

fn extract_unpack_in(archive_reader: File, dest: &Path) {
    let mut archive = tar::Archive::new(archive_reader);
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        // ok: rust-archive-zip-slip
        entry.unpack_in(dest).unwrap();
    }
}

fn extract_checked(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        let out = dest.join(file.name());
        if !out.starts_with(dest) {
            continue;
        }
        // ok: rust-archive-zip-slip
        File::create(&out).unwrap();
    }
}

fn checked_by_helper(archive_reader: File, dest: &Path, root: &str) {
    let mut archive = tar::Archive::new(archive_reader);
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().into_owned();
        let Some(relative) = path_below_root(&path, root) else { continue };
        let target = dest.join(relative);
        // ok: rust-archive-zip-slip
        fs::create_dir_all(&target).unwrap();
    }
}

fn whole_archive(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    // ok: rust-archive-zip-slip
    archive.extract(dest).unwrap();
}

fn file_name_only(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    let file = archive.by_index(0).unwrap();
    let base = Path::new(file.name()).file_name().unwrap();
    // ok: rust-archive-zip-slip
    fs::write(dest.join(base), b"").unwrap();
}

fn extract_by_name(archive: &mut zip::ZipArchive<File>, dest: &Path, wanted: &str) {
    let file = archive.by_name(wanted).unwrap();
    let out = dest.join(file.name());
    // ruleid: rust-archive-zip-slip
    std::fs::write(&out, b"").unwrap();
}

fn mangled(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    let file = archive.by_index(0).unwrap();
    let out = dest.join(file.mangled_name());
    // ok: rust-archive-zip-slip
    std::fs::write(&out, b"").unwrap();
}

fn size_only(archive: &mut zip::ZipArchive<File>, dest: &Path) {
    let file = archive.by_index(0).unwrap();
    let report = dest.join(format!("{}.txt", file.size()));
    // ok: rust-archive-zip-slip
    std::fs::write(&report, b"").unwrap();
}

// ---- Adversarial cases ----

fn r5_zip_name(archive: &mut zip::ZipArchive<File>, dest: &Path) -> io::Result<()> {
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let out = dest.join(entry.name());
        // ruleid: rust-archive-zip-slip
        let mut f = File::create(&out)?;
        io::copy(&mut entry, &mut f)?;
    }
    Ok(())
}

fn r5_zip_enclosed(archive: &mut zip::ZipArchive<File>, dest: &Path) -> io::Result<()> {
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        let Some(rel) = entry.enclosed_name() else { continue };
        let out = dest.join(rel);
        // ok: rust-archive-zip-slip
        let mut f = File::create(&out)?;
        io::copy(&mut entry, &mut f)?;
    }
    Ok(())
}

fn r5_tar_path(archive: &mut tar::Archive<File>, dest: &Path) -> io::Result<()> {
    for entry in archive.entries()? {
        let mut entry = entry?;
        let out = dest.join(entry.path()?);
        // ruleid: rust-archive-zip-slip
        entry.unpack(&out)?;
    }
    Ok(())
}

fn r5_tar_unpack_in(archive: &mut tar::Archive<File>, dest: &Path) -> io::Result<()> {
    for entry in archive.entries()? {
        let mut entry = entry?;
        // unpack_in refuses entries that leave the destination.
        // ok: rust-archive-zip-slip
        entry.unpack_in(dest)?;
    }
    Ok(())
}

// --- An entry handed to a callback (sevenz-rust for_each_entries) ---

fn r6_seven_z(seven: &mut ArchiveReader<File>, dest: &Path) -> Result<(), Error> {
    seven.for_each_entries(|entry, reader| {
        let dest_path = dest.join(entry.name());
        // ruleid: rust-archive-zip-slip
        let mut file = File::create(&dest_path)?;
        std::io::copy(reader, &mut file)?;
        Ok(true)
    })?;
    Ok(())
}

fn r6_seven_z_checked(seven: &mut ArchiveReader<File>, dest: &Path) -> Result<(), Error> {
    seven.for_each_entries(|entry, reader| {
        let dest_path = safe_join(dest, entry.name())?;
        // ok: rust-archive-zip-slip
        let mut file = File::create(&dest_path)?;
        std::io::copy(reader, &mut file)?;
        Ok(true)
    })?;
    Ok(())
}

// --- A directory entry is not an archive entry ---

fn r7_clean_dir(dir: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // ok: rust-archive-zip-slip
        std::fs::remove_file(entry.path())?;
    }
    Ok(())
}

// ---- format!, write! forms ----

fn extract_zip_format(archive: &mut zip::ZipArchive<File>, dest: &str) {
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        let name = file.name().to_owned();
        // ruleid: rust-archive-zip-slip
        fs::write(format!("{dest}/{name}"), b"").unwrap();
    }
}

fn extract_zip_format_method(archive: &mut zip::ZipArchive<File>, dest: &str) {
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        let out = format!("{}/{}", dest, file.name().trim_start_matches("./"));
        // ruleid: rust-archive-zip-slip
        File::create(&out).unwrap();
    }
}

fn extract_zip_format_enclosed(archive: &mut zip::ZipArchive<File>, dest: &str) {
    for i in 0..archive.len() {
        let file = archive.by_index(i).unwrap();
        let Some(name) = file.enclosed_name() else { continue };
        let index = i;
        // ok: rust-archive-zip-slip
        fs::write(format!("{dest}/{index}"), b"").unwrap();
    }
}

// --- A literal prefix test on the entry name is not a containment check ---

fn extract_prefix_branch(archive: &mut zip::ZipArchive<File>, dest: &Path) -> io::Result<()> {
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let name = file.name().to_string();
        let out = if name == "main.bin" {
            dest.join("main.bin")
        } else if name.starts_with("data/") {
            let rest = name.strip_prefix("data/").unwrap();
            dest.join("unpacked").join(rest)
        } else {
            continue;
        };
        // ruleid: rust-archive-zip-slip
        let mut f = File::create(&out)?;
        io::copy(&mut file, &mut f)?;
    }
    Ok(())
}

fn extract_prefix_guard(archive: &mut zip::ZipArchive<File>, dest: &Path) -> io::Result<()> {
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let name = file.name().to_string();
        if name.starts_with("data/") {
            let out = dest.join(&name);
            // ruleid: rust-archive-zip-slip
            let mut f = File::create(&out)?;
            io::copy(&mut file, &mut f)?;
        }
    }
    Ok(())
}

fn extract_prefix_then_contained(archive: &mut zip::ZipArchive<File>, dest: &Path) -> io::Result<()> {
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let name = file.name().to_string();
        if !name.starts_with("data/") {
            continue;
        }
        let out = dest.join(&name);
        if !out.starts_with(dest) {
            continue;
        }
        // ok: rust-archive-zip-slip
        let mut f = File::create(&out)?;
        io::copy(&mut file, &mut f)?;
    }
    Ok(())
}
