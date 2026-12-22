//! Account-only Windows test build. Neither endpoint retains a device password.
//! The local account app owns the visit lifetime and checks the office TCP endpoint.
use hbb_common::{
    config::{self, Config},
    tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::{ClientOptions, NamedPipeClient},
        time::timeout,
    },
    Stream,
};
use std::{
    env, fs,
    os::windows::io::AsRawHandle,
    path::Path,
    time::{Duration, Instant},
};

pub const ENABLED: bool = option_env!("ITD_GRANT_PREVIEW").is_some();
pub const SERVICE: bool = option_env!("ITD_ACCOUNT_RECEIVER").is_some();
const BROKER: &str = r"C:\Program Files\ITD-Account-Pilot\service-1\ITDave.Accounts.exe";

fn matches_env(name: &str, value: &str) -> bool {
    env::var(name).as_deref() == Ok(value)
}

fn valid_id(value: &str) -> bool {
    (6..=12).contains(&value.len()) && !value.starts_with('0') &&
        value.bytes().all(|b| b.is_ascii_digit())
}

pub fn valid_launch() -> bool {
    let id = Config::get_id();
    let args: Vec<_> = env::args().skip(1).collect();
    if !valid_id(&id) || !matches_env("ITD_VISIT_ID", &id)
        || config::ITD_APP_NAME != "ITDGrantPilot" || crate::platform::is_installed()
    {
        return false;
    }
    match args.as_slice() {
        [] => matches_env("ITD_VISIT_ROLE", "receiver"),
        [op, target, flag] => op == "--connect" && flag == "--relay"
            && matches_env("ITD_VISIT_ROLE", "viewer") && valid_id(target)
            && matches_env("ITD_VISIT_PEER", target) && *target != id,
        [op] => op == "--cm" && matches_env("ITD_VISIT_ROLE", "receiver"),
        _ => false,
    }
}

pub fn restrict() {
    let mut hard = config::HARD_SETTINGS.write().unwrap();
    hard.insert("conn-type".into(), if matches_env("ITD_VISIT_ROLE", "receiver") {
        "incoming".into()
    } else {
        "outgoing".into()
    });
    for name in ["disable-installation", "disable-tcp-listen", "disable-ab"] {
        hard.insert(name.into(), "Y".into());
    }
    drop(hard);
    let mut opts = config::OVERWRITE_SETTINGS.write().unwrap();
    for name in ["enable-file-transfer", "enable-terminal", "enable-tunnel",
        "enable-clipboard", "enable-audio", "enable-camera", "enable-record-session",
        "enable-block-input", "enable-privacy-mode", "enable-remote-restart",
        "enable-lan-discovery", "enable-perm-change-in-accept-window"] {
        opts.insert(name.into(), "N".into());
    }
    for name in ["direct-server", "allow-remote-config-modification",
        "allow-auto-record-incoming", "allow-auto-record-outgoing"] {
        opts.insert(name.into(), "".into());
    }
    opts.insert("approve-mode".into(), "password".into());
    opts.insert("verification-method".into(), "use-permanent-password".into());
    opts.insert("relay-server".into(), "remote.itdaveshelpdesk.co.uk".into());
}

#[link(name = "kernel32")]
extern "system" {
    fn GetNamedPipeServerProcessId(pipe: *mut std::ffi::c_void, pid: *mut u32) -> i32;
}

fn trusted_pipe() -> Option<NamedPipeClient> {
    let name = env::var("ITD_VISIT_PIPE").ok()?;
    if name.len() != 32 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let pipe = ClientOptions::new().open(format!(r"\\.\pipe\ITDVisit-{name}")).ok()?;
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0
        || pid == 0 || !matches_env("ITD_VISIT_BROKER", &pid.to_string()) {
        return None;
    }
    let file = crate::platform::windows::get_process_executable_path(pid).ok()?;
    if fs::canonicalize(file).ok()? != fs::canonicalize(Path::new(BROKER)).ok()? {
        return None;
    }
    Some(pipe)
}

mod installed;
pub use installed::authorise;

pub enum Lease {
    Pipe(NamedPipeClient, Instant),
    Service(hbb_common::tokio::sync::watch::Receiver<Instant>),
}

impl Lease {
    pub fn active(&mut self) -> bool {
        let (pipe, last) = match self {
            Self::Pipe(pipe, last) => (pipe, last),
            Self::Service(rx) => {
                return rx.has_changed().is_ok()
                    && rx.borrow_and_update().elapsed() < Duration::from_secs(8);
            }
        };
        let mut b = [0; 16];
        if last.elapsed() >= Duration::from_secs(8) {
            return false;
        }
        match pipe.try_read(&mut b) {
            Ok(n) if n > 0 && b[..n].iter().all(|x| *x == 1) => {
                *last = Instant::now();
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => true,
            _ => false,
        }
    }
}

// An unpredictable connection challenge binds both ends of the same encrypted stream.
// Only the launcher's pinned, authenticated process can supply the one-use verifier.
pub async fn exchange(role: &str, peer: &str, challenge: &str, port: u16)
    -> Option<([u8; 32], Lease)> {
    let local = Config::get_id();
    if !ENABLED || !matches_env("ITD_VISIT_ROLE", role) || !matches_env("ITD_VISIT_PEER", peer)
        || !matches_env("ITD_VISIT_ID", &local) || !valid_id(peer) || !valid_id(&local)
        || peer == local || port == 0 || challenge.len() != 48
        || !challenge.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut pipe = trusted_pipe()?;
    let request = format!("ITD1 {role} {local} {peer} {port} {challenge}\n");
    timeout(Duration::from_secs(8), async {
        pipe.write_all(request.as_bytes()).await.ok()?;
        let mut value = [0; 32];
        pipe.read_exact(&mut value).await.ok()?;
        Some((value, Lease::Pipe(pipe, Instant::now())))
    }).await.ok()?
}

pub fn secured_port(stream: &Stream) -> Option<u16> {
    (stream.is_secured() && matches!(stream, Stream::Tcp(_))).then(|| stream.local_addr().port())
}
