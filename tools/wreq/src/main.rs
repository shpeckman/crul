//! Replays wreq-util emulation profiles against a curl_impersonate capture
//! server, so the capture records their fingerprints.
//!
//!     wreq-capture list
//!     wreq-capture BASE_URL PLATFORM PROFILE...
//!
//! Each profile requests BASE_URL+PROFILE twice, on two connections, so the
//! capture can tell whether the profile permutes its TLS extensions.

use serde_json::Value;
use wreq_util::{Emulation, Platform, Profile};

type Error = Box<dyn std::error::Error>;

#[tokio::main]
async fn main() {
    if let Err(error) = run(std::env::args().skip(1).collect()).await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

async fn run(args: Vec<String>) -> Result<(), Error> {
    if args.len() == 1 && args[0] == "list" {
        for profile in Profile::VARIANTS {
            println!("{}", serde_json::to_value(profile)?.as_str().unwrap_or_default());
        }
        return Ok(());
    }
    let [base, platform, names @ ..] = args.as_slice() else {
        return Err("usage: wreq-capture list | wreq-capture BASE_URL PLATFORM PROFILE...".into());
    };
    if names.is_empty() {
        return Err("no profile given".into());
    }
    let platform: Platform = serde_json::from_value(Value::String(platform.clone()))
        .map_err(|_| format!("unknown wreq-util platform: {platform}"))?;
    for name in names {
        let profile: Profile = serde_json::from_value(Value::String(name.clone()))
            .map_err(|_| format!("unknown wreq-util profile: {name}"))?;
        for _ in 0..2 {
            let client = wreq::Client::builder()
                .emulation(Emulation::builder().profile(profile).platform(platform).build())
                .tls_cert_verification(false)
                .build()?;
            client.get(format!("{base}{name}")).send().await?.bytes().await?;
        }
    }
    Ok(())
}
