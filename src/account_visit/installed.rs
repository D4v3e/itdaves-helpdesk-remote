//! Account authentication for an already installed Windows receiver.
//! No service changes, saved session credentials, listener or interactive login.
use super::{valid_id, Lease, SERVICE};
use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine as _},
    config::Config,
    sha2::{Digest, Sha256},
    tokio::{self, sync::watch, time::sleep},
};
use serde_derive::Deserialize;
use std::{fs, net::Ipv4Addr, path::Path, time::{Duration, Instant}};

mod machine;

const HOME: &str = r"C:\Program Files\ITD-Account-Pilot\service-1";
const APP: &str = r"C:\Program Files\ITDavesHelpdesk\ITDavesHelpdesk.exe";
const ORIGIN: &str = "https://helpdesk-account.home.lab:48733";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Assignment {
    viewer: String,
    receiver: String,
    relay: Ipv4Addr,
    leaf: String,
    fingerprint: String,
}

fn digest(data: &[u8]) -> String {
    format!("{:X}", Sha256::digest(data))
}

fn assignment(peer: &str, port: u16) -> Option<Assignment> {
    if !SERVICE || !crate::common::is_server() || !crate::platform::is_root()
        || !crate::platform::is_installed() || !valid_id(peer) || port == 0
        || fs::canonicalize(std::env::current_exe().ok()?).ok()? != fs::canonicalize(APP).ok()? {
        return None;
    }
    let path = Path::new(HOME).join("receiver.json");
    if fs::symlink_metadata(&path).ok()?.len() > 2048 { return None; }
    let pair: Assignment = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
    if pair.viewer != peer || !valid_id(&pair.receiver) || pair.viewer == pair.receiver
        || pair.receiver != Config::get_id() || !machine::on_relay(port, pair.relay) {
        return None;
    }
    Some(pair)
}

fn certified(response: &reqwest::Response, pair: &Assignment) -> bool {
    response.extensions().get::<reqwest::tls::TlsInfo>()
        .and_then(|info| info.peer_certificate())
        .is_some_and(|cert| digest(cert) == pair.leaf)
}

struct Visit {
    http: reqwest::Client,
    pair: Assignment,
    challenge: String,
    port: u16,
}

impl Visit {
    async fn proof(&self, sequence: u32) -> Option<reqwest::Response> {
        if !machine::on_relay(self.port, self.pair.relay) { return None; }
        let message = format!("ITD desktop visit v1\n{ORIGIN}\n{}\n{}\n{}\n{sequence}",
            self.pair.viewer, self.pair.receiver, self.challenge);
        let (point, signature) = machine::sign(Sha256::digest(message.as_bytes()).into())?;
        if digest(&point) != self.pair.fingerprint { return None; }
        let response = self.http.post(format!("{ORIGIN}/receiver/visit"))
            .header("Origin", ORIGIN).header("X-Helpdesk", "1")
            .json(&serde_json::json!({
                "challenge": self.challenge, "sequence": sequence,
                "publicPoint": STANDARD.encode(point), "signature": STANDARD.encode(signature)
            }))
            .send().await.ok()?;
        certified(&response, &self.pair).then_some(response)
    }

    async fn renew(self, gate: watch::Sender<Instant>) {
        // The account session expires at fifteen minutes, including time spent
        // on the computer selection page. Renewals can never extend that login.
        for seq in 1..=450 {
            tokio::select! {
                _ = gate.closed() => return,
                _ = sleep(Duration::from_secs(2)) => {}
            }
            let Some(reply) = self.proof(seq).await else { return; };
            if reply.status() != reqwest::StatusCode::NO_CONTENT || gate.send(Instant::now()).is_err() {
                return;
            }
        }
    }
}

pub async fn authorise(peer: &str, challenge: &str, port: u16) -> Option<([u8;32], Lease)> {
    if challenge.len()!=48 || !challenge.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let pair = assignment(peer, port)?;
    let http = reqwest::Client::builder().https_only(true).use_native_tls().tls_info(true)
        .redirect(reqwest::redirect::Policy::none()).no_proxy()
        .timeout(Duration::from_secs(3)).build().ok()?;
    let health = http.get(format!("{ORIGIN}/health")).send().await.ok()?;
    if health.status()!=reqwest::StatusCode::OK || !certified(&health, &pair) { return None; }
    drop(health);
    let visit = Visit { http, pair, challenge: challenge.to_owned(), port };
    let mut reply = visit.proof(0).await?;
    if reply.status() != reqwest::StatusCode::OK || reply.content_length()!=Some(32) {
        return None;
    }
    let mut verifier = [0u8;32];
    let mut pos = 0usize;
    while let Some(part) = reply.chunk().await.ok()? {
        let end = pos.checked_add(part.len())?;
        verifier.get_mut(pos..end)?.copy_from_slice(&part);
        pos=end;
    }
    if pos != verifier.len() || !machine::on_relay(port, visit.pair.relay) { return None; }
    let (gate, expiry) = watch::channel(Instant::now());
    tokio::spawn(visit.renew(gate));
    Some((verifier, Lease::Service(expiry)))
}
