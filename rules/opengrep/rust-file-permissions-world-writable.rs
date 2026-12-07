// Annotated test file for rust-file-permissions-world-writable. Deliberately vulnerable: do not run.
use std::fs::{self, OpenOptions, Permissions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

fn shared(path: &str) {
    // ruleid: rust-file-permissions-world-writable
    fs::set_permissions(path, Permissions::from_mode(0o777)).unwrap();
}

fn create(path: &str) {
    // ruleid: rust-file-permissions-world-writable
    let f = OpenOptions::new().create(true).write(true).mode(0o666).open(path).unwrap();
}

fn change(path: &str) {
    let mut perms = fs::metadata(path).unwrap().permissions();
    // ruleid: rust-file-permissions-world-writable
    perms.set_mode(0o1777);
}

// ---- negatives ----

fn private(path: &str) {
    // ok: rust-file-permissions-world-writable
    fs::set_permissions(path, Permissions::from_mode(0o600)).unwrap();
    // ok: rust-file-permissions-world-writable
    let f = OpenOptions::new().create(true).write(true).mode(0o644).open(path).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    // ok: rust-file-permissions-world-writable
    perms.set_mode(0o755);
}

fn other_mode(app: &mut App) {
    // ok: rust-file-permissions-world-writable
    app.mode(Mode::Dark);
}
