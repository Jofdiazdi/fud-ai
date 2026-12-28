//! `fud-ai devices`: who may use the home server.
use fud_types::{json, t};

use crate::{Done, args::Devices, problem, style};

pub fn run(is_json: bool, action: Option<Devices>) -> Done {
    let devices = fud_web::devices();
    match action.unwrap_or(Devices::List) {
        Devices::List => {
            let all = devices.list();
            if is_json {
                println!("{}", json!({ "devices": all }));
            } else if all.is_empty() {
                println!(
                    "{}",
                    t!("No devices yet. “fud-ai devices add” gives a code.")
                );
            }
            if !is_json {
                for one in all {
                    let text = |name: &str| one[name].as_str().unwrap_or_default().to_owned();
                    let seen = one["seen"]
                        .as_i64()
                        .and_then(|seen| chrono::DateTime::from_timestamp(seen, 0))
                        .map(|seen| {
                            seen.with_timezone(&chrono::Local)
                                .format("%Y-%m-%d")
                                .to_string()
                        })
                        .unwrap_or_default();
                    println!(
                        "{}  {}  {}",
                        text("id"),
                        text("name"),
                        style::dim(t!("used {seen}"))
                    );
                }
            }
        }
        Devices::Add => {
            let code = devices.new_code()?;
            if is_json {
                println!("{}", json!({ "code": code, "minutes": 10 }));
            } else {
                println!("{code}");
                println!(
                    "{}",
                    t!("Type it on the new device. It works once, for 10 minutes.")
                );
            }
        }
        Devices::Remove { id } => {
            if !devices.remove(&id)? {
                return Err(problem(t!(
                    "There is no such device. “fud-ai devices” shows them."
                )));
            }
            if is_json {
                println!("{}", json!({ "ok": true }));
            } else {
                println!(
                    "{}",
                    t!("Removed. That device can't use your server any more.")
                );
            }
        }
    }
    Ok(())
}
