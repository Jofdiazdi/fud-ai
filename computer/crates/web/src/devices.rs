//! Who may use a home server: devices the person let in with a code that works once.
//! The file is the truth, so `fud-ai devices` works while the server runs.
use std::{fs::File, path::PathBuf};

use fud_types::{Value, json};
use serde::{Deserialize, Serialize};

use crate::sessions::{hash, now, random, secret, write};

/// A device that wasn't used for this long has to be let in again.
const IDLE_SECONDS: u64 = 90 * 24 * 60 * 60;
const CODE_SECONDS: u64 = 10 * 60;
/// Wrong guesses before a code stops working.
const TRIES: u8 = 10;
/// Without letters and digits that look alike. 32 of them, so every byte is as likely.
const LETTERS: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    devices: Vec<Device>,
    code: Option<Code>,
}

/// Only hashes are kept, so the file doesn't let anyone in.
#[derive(Serialize, Deserialize)]
struct Device {
    id: String,
    name: String,
    hash: String,
    added: u64,
    seen: u64,
}

#[derive(Serialize, Deserialize)]
struct Code {
    hash: String,
    until: u64,
    tries: u8,
}

pub struct Devices {
    file: PathBuf,
}

impl Devices {
    pub fn new(file: PathBuf) -> Self {
        Self { file }
    }

    fn load(&self) -> Saved {
        let text = std::fs::read(&self.file).unwrap_or_default();
        let mut saved: Saved = serde_json::from_slice(&text).unwrap_or_default();
        saved.devices.retain(|one| one.seen + IDLE_SECONDS > now());
        saved
    }

    /// Changes the file while no other program does.
    fn change<T>(&self, change: impl FnOnce(&mut Saved) -> T) -> std::io::Result<T> {
        if let Some(folder) = self.file.parent() {
            std::fs::create_dir_all(folder)?;
        }
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.file.with_extension("lock"))?;
        lock.lock()?;
        let mut saved = self.load();
        let answer = change(&mut saved);
        write(&self.file, &saved)?;
        Ok(answer)
    }

    /// A code to type on the new device. It replaces the last one.
    pub fn new_code(&self) -> std::io::Result<String> {
        let letters: String = random::<8>()
            .iter()
            .map(|byte| char::from(LETTERS[usize::from(byte % 32)]))
            .collect();
        self.change(|saved| {
            saved.code = Some(Code {
                hash: hash(&letters),
                until: now() + CODE_SECONDS,
                tries: 0,
            });
        })?;
        Ok(format!("{}-{}", &letters[..4], &letters[4..]))
    }

    /// Takes the code, so it can't be used again, and gives the device its secret.
    pub fn pair(&self, code: &str, name: &str) -> std::io::Result<Option<String>> {
        let code: String = code.chars().filter(char::is_ascii_alphanumeric).collect();
        let code = hash(&code.to_ascii_uppercase());
        self.change(|saved| {
            let mut open = saved.code.take()?;
            if open.until < now() {
                return None;
            }
            if open.hash != code {
                open.tries += 1;
                saved.code = Some(open).filter(|open| open.tries < TRIES);
                return None;
            }
            let token = secret();
            let name: String = name.trim().chars().take(60).collect();
            saved.devices.push(Device {
                id: secret()[..8].to_owned(),
                name: if name.is_empty() { "?".into() } else { name },
                hash: hash(&token),
                added: now(),
                seen: now(),
            });
            Some(token)
        })
    }

    pub fn knows(&self, token: &str) -> bool {
        let token = hash(token);
        let saved = self.load();
        let Some(device) = saved.devices.iter().find(|one| one.hash == token) else {
            return false;
        };
        // Once a day is enough to know that it is still used.
        if device.seen + 24 * 60 * 60 < now() {
            let _ = self.change(|saved| {
                if let Some(device) = saved.devices.iter_mut().find(|one| one.hash == token) {
                    device.seen = now();
                }
            });
        }
        true
    }

    /// `[{id, name, added, seen}]`, times in seconds since 1970.
    pub fn list(&self) -> Vec<Value> {
        self.load()
            .devices
            .iter()
            .map(|one| json!({ "id": one.id, "name": one.name, "added": one.added, "seen": one.seen }))
            .collect()
    }

    /// `false` when there is no such device.
    pub fn remove(&self, id: &str) -> std::io::Result<bool> {
        self.change(|saved| {
            let before = saved.devices.len();
            saved.devices.retain(|one| one.id != id);
            saved.devices.len() < before
        })
    }
}
