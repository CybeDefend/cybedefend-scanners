// Annotated test file for rust-command-shell. Deliberately vulnerable: do not run.
use std::process::Command;

fn backup(dir: &str, name: &str) {
    let script = format!("tar -czf /backups/{}.tgz {}", name, dir);
    // ruleid: rust-command-shell
    Command::new("sh").arg("-c").arg(&script).status().unwrap();
}

fn run_hook(hook: String) {
    // ruleid: rust-command-shell
    tokio::process::Command::new("bash").args(["-c", &hook]).spawn().unwrap();
}

fn windows(cmd_line: &str) {
    let mut c = Command::new("cmd");
    // ruleid: rust-command-shell
    c.arg("/C").arg(cmd_line);
    c.output().unwrap();
}

// ---- negatives ----

fn constant_script() {
    // ok: rust-command-shell
    Command::new("sh").arg("-c").arg("ls -la | wc -l").status().unwrap();
    // ok: rust-command-shell
    Command::new("bash").args(["-c", "echo ready"]).status().unwrap();
}

fn positional(name: &str) {
    // ok: rust-command-shell
    Command::new("sh").args(["-c", "tar -czf \"$1.tgz\" .", "sh", name]).status().unwrap();
}

fn no_shell(dir: &str) {
    // ok: rust-command-shell
    Command::new("tar").arg("-czf").arg(dir).status().unwrap();
}

fn script_file(path: &str) {
    // ok: rust-command-shell
    Command::new("sh").arg(path).status().unwrap();
}
