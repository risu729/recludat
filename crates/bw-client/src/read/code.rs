//! The code of an authenticator key at one time.

use bitwarden_vault::generate_totp;
use chrono::DateTime;
use recludat_core::error::Denied;
use serde::Serialize;
use wire_types::Outcome;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CurrentCode {
    pub(super) value: String,
    pub(super) period: u32,
    valid_until_ms: i64,
}

pub(crate) fn current_code(value: &str, now_ms: f64) -> Result<CurrentCode, Denied> {
    if value.is_empty()
        || value.len() > 8192
        || !now_ms.is_finite()
        || now_ms.fract() != 0.0
        || !(0.0..=8_640_000_000_000_000.0).contains(&now_ms)
    {
        return Err(Denied);
    }
    let now = now_ms as i64;
    let time = DateTime::from_timestamp_millis(now).ok_or(Denied)?;
    let otp = generate_totp(value.to_owned(), Some(time)).map_err(|_| Denied)?;
    let period = i64::from(otp.period) * 1000;
    if period == 0 {
        return Err(Denied);
    }
    Ok(CurrentCode {
        value: otp.code,
        period: otp.period,
        valid_until_ms: (now / period + 1) * period,
    })
}

pub(super) fn code_value(value: &str, now_ms: f64) -> Result<Outcome, Denied> {
    let otp = current_code(value, now_ms)?;
    Ok(Outcome::Otp {
        value: otp.value,
        period: otp.period,
        valid_until_ms: otp.valid_until_ms.try_into().map_err(|_| Denied)?,
    })
}
