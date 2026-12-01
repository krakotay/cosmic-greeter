// SPDX-License-Identifier: GPL-3.0-only

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::process::Stdio;
use std::time::Duration;

const PAM_SERVICE: &str = "nectarlink-phone-lock";
const UNAVAILABLE: i32 = 2;
pub const WORKER_ARG: &str = "--phone-unlock-pam";

#[derive(Clone, Copy, Debug)]
pub enum Result {
    Authenticated,
    Unavailable,
    Failed,
}

pub fn configured(uid: u32) -> bool {
    fn trusted_file(path: &str) -> bool {
        fs::symlink_metadata(path)
            .is_ok_and(|meta| meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
    }

    uid != 0
        && trusted_file("/etc/pam.d/nectarlink-phone-lock")
        && trusted_file(&format!("/etc/nectarlink/phone-unlock/{uid}.json"))
}

/// Run PAM in a separate process so dropping the request also closes the
/// PAM module's connection to NectarLink.
pub async fn authenticate() -> Result {
    let status = tokio::time::timeout(
        Duration::from_secs(32),
        tokio::process::Command::new("/proc/self/exe")
            .arg(WORKER_ARG)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await;

    match status {
        Ok(Ok(status)) if status.success() => Result::Authenticated,
        Ok(Ok(status)) if status.code() == Some(UNAVAILABLE) => Result::Unavailable,
        Ok(Err(err)) => {
            tracing::warn!(%err, "could not run phone unlock PAM worker");
            Result::Failed
        }
        _ => Result::Failed,
    }
}

pub fn run_worker() -> i32 {
    let Some(user) = pwd::Passwd::current_user() else {
        return UNAVAILABLE;
    };
    if user.name == "cosmic-greeter" || !configured(user.uid) {
        return UNAVAILABLE;
    }

    use pam_client::{Context, ErrorCode, Flag, conv_null};
    let result = Context::new(
        PAM_SERVICE,
        Some(&user.name),
        conv_null::Conversation::new(),
    )
    .and_then(|mut context| {
        context.authenticate(Flag::NONE)?;
        context.acct_mgmt(Flag::NONE)
    });

    match result {
        Ok(()) => 0,
        Err(err) if err.code() == ErrorCode::AUTHINFO_UNAVAIL => UNAVAILABLE,
        Err(_) => 1,
    }
}
