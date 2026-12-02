// Annotated test file for rust-ssh-host-key-not-verified. Deliberately vulnerable: do not run.
use async_ssh2_tokio::client::{AuthMethod, Client, ServerCheckMethod};
use russh::client;

struct AcceptAll;

impl client::Handler for AcceptAll {
    type Error = russh::Error;

    // ruleid: rust-ssh-host-key-not-verified
    async fn check_server_key(&mut self, _server_public_key: &ssh_key::PublicKey) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn connect() {
    let auth = AuthMethod::with_password("pw");
    // ruleid: rust-ssh-host-key-not-verified
    let c = Client::connect(("10.0.0.1", 22), "root", auth, ServerCheckMethod::NoCheck).await;
}

// ---- negatives ----

struct KnownHosts {
    host: String,
    port: u16,
}

impl client::Handler for KnownHosts {
    type Error = russh::Error;

    // ok: rust-ssh-host-key-not-verified
    async fn check_server_key(&mut self, key: &ssh_key::PublicKey) -> Result<bool, Self::Error> {
        Ok(russh::keys::check_known_hosts(&self.host, self.port, key)?)
    }
}

async fn connect_checked() {
    let auth = AuthMethod::with_password("pw");
    // ok: rust-ssh-host-key-not-verified
    let c = Client::connect(("10.0.0.1", 22), "root", auth, ServerCheckMethod::DefaultKnownHostsFile).await;
}

struct Thrussh;

impl thrussh::client::Handler for Thrussh {
    type Error = anyhow::Error;

    // ruleid: rust-ssh-host-key-not-verified
    fn check_server_key(self, _server_public_key: &key::PublicKey) -> Self::FutureBool {
        Ok(true)
    }
}

struct Pinned {
    fingerprint: String,
}

impl client::Handler for Pinned {
    type Error = russh::Error;

    // ok: rust-ssh-host-key-not-verified
    async fn check_server_key(&mut self, key: &ssh_key::PublicKey) -> Result<bool, Self::Error> {
        Ok(key.fingerprint(Default::default()).to_string() == self.fingerprint)
    }
}

// a different method that returns Ok(true)
impl Health {
    // ok: rust-ssh-host-key-not-verified
    fn check_server_status(&self) -> Result<bool, Error> {
        Ok(true)
    }
}
