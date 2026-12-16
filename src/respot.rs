// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dan Muntz (WD4DAN)
//! Respotting an activator to pota.app after a logged QSO.

use std::time::Duration;

use serde_json::{json, Value};

use crate::pota_auth::{FetchError, USER_AGENT};
use crate::pota_spots::Spot;
use crate::wsjtx_udp::QsoLogged;

pub const SPOT_URL: &str = "https://api.pota.app/spot";

/// The placeholders a respot message may contain, with what each stands for.
pub const PLACEHOLDERS: &[(&str, &str)] = &[
    ("{RST_RCVD}", "report you received (from the logged QSO)"),
    ("{RST_SENT}", "report you sent"),
    ("{CALL}", "the activator's call"),
    ("{PARK}", "park reference"),
    ("{FREQ}", "frequency in kHz"),
    ("{BAND}", "band"),
    ("{MODE}", "mode"),
    ("{MY_CALL}", "your call"),
    ("{APP_VERSION}", "this program's version"),
];

pub fn source() -> String {
    format!("POTA FT-Hunter {}", env!("CARGO_PKG_VERSION"))
}

/// The frequency to respot, in Hz: the one the activator's spot already has, whatever our
/// Tx offset. `spots` are their spots on the QSO's band and mode; the one for `reference`
/// wins. With no spot left, the dial (unless it has moved off the QSO), then `tx_freq`.
pub fn spot_hz(spots: &[&Spot], reference: &str, tx_freq: u64, dial: u64) -> u64 {
    let spot = spots.iter().find(|s| s.reference.eq_ignore_ascii_case(reference)).or(spots.first());
    match spot {
        Some(s) if s.frequency_khz > 0.0 => (s.frequency_khz * 1000.0).round() as u64,
        _ if dial != 0 && (dial..=dial + 6000).contains(&tx_freq) => dial,
        _ => tx_freq,
    }
}

/// What goes into one respot.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Respot {
    pub activator: String,
    pub spotter: String,
    pub reference: String,
    pub freq_khz: String,
    pub mode: String,
    pub band: String,
    pub rst_sent: String,
    pub rst_rcvd: String,
}

impl Respot {
    pub fn new(q: &QsoLogged, freq_hz: u64, my_call: &str, reference: &str, band: &str) -> Self {
        let khz = freq_hz as f64 / 1000.0;
        Respot {
            activator: q.dx_call.to_uppercase(),
            spotter: if q.my_call.is_empty() { my_call } else { &q.my_call }.to_uppercase(),
            reference: reference.to_string(),
            freq_khz: if khz.fract() == 0.0 { format!("{khz:.0}") } else { format!("{khz:.1}") },
            mode: q.mode.to_uppercase(),
            band: band.to_string(),
            rst_sent: q.report_sent.trim().to_string(),
            rst_rcvd: q.report_rcvd.trim().to_string(),
        }
    }

    pub fn comments(&self, template: &str) -> String {
        let subs = [
            ("{RST_RCVD}", &self.rst_rcvd),
            ("{RST_SENT}", &self.rst_sent),
            ("{CALL}", &self.activator),
            ("{PARK}", &self.reference),
            ("{FREQ}", &self.freq_khz),
            ("{BAND}", &self.band),
            ("{MODE}", &self.mode),
            ("{MY_CALL}", &self.spotter),
            ("{APP_VERSION}", &env!("CARGO_PKG_VERSION").to_string()),
        ];
        let mut out = template.to_string();
        for (k, v) in subs {
            out = out.replace(k, v);
        }
        out.trim().to_string()
    }

    pub fn body(&self, template: &str) -> Value {
        json!({
            "activator": self.activator,
            "spotter": self.spotter,
            "frequency": self.freq_khz,
            "reference": self.reference,
            "mode": self.mode,
            "source": source(),
            "comments": self.comments(template),
        })
    }
}

pub fn post(id_token: &str, body: &Value) -> Result<(), FetchError> {
    ureq::post(SPOT_URL)
        .set("Authorization", id_token)
        .set("Content-Type", "application/json")
        .set("User-Agent", USER_AGENT)
        .timeout(Duration::from_secs(20))
        .send_string(&body.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frequency_is_the_spots() {
        let t = crate::pota_spots::SpotTable::new(&[
            json!({"activator": "W1ABC", "frequency": "14074", "mode": "FT8", "reference": "US-1234"}),
            json!({"activator": "W1ABC", "frequency": "14090.5", "mode": "FT8", "reference": "US-5678"}),
        ], 0.0);
        let spots = t.spots_for_mode("W1ABC", "20m", "FT8");
        assert_eq!(spot_hz(&spots, "US-1234", 14_075_523, 14_074_000), 14_074_000);
        assert_eq!(spot_hz(&spots, "US-5678", 14_075_523, 14_074_000), 14_090_500);
        assert_eq!(spot_hz(&spots, "US-9999", 14_075_523, 14_074_000), 14_074_000);
        // the spot is gone: the dial, unless that has moved or isn't known
        assert_eq!(spot_hz(&[], "US-1234", 14_075_523, 14_074_000), 14_074_000);
        assert_eq!(spot_hz(&[], "US-1234", 14_075_523, 7_074_000), 14_075_523);
        assert_eq!(spot_hz(&[], "US-1234", 14_075_523, 0), 14_075_523);
    }

    #[test]
    fn placeholders_and_source() {
        let q = QsoLogged { dx_call: "w1abc".into(), tx_freq: 14_074_000, mode: "FT8".into(),
                            report_sent: "-05".into(), report_rcvd: " -10 ".into(), my_call: "WD4DAN".into(), ..Default::default() };
        let r = Respot::new(&q, q.tx_freq, "", "US-1234", "20m");
        let b = r.body("Heard you {RST_RCVD}, sent {RST_SENT} on {BAND} {MODE} {FREQ} ({APP_VERSION})");
        assert_eq!(b["activator"], "W1ABC");
        assert_eq!(b["spotter"], "WD4DAN");
        assert_eq!(b["frequency"], "14074");
        assert_eq!(b["reference"], "US-1234");
        assert_eq!(b["source"], format!("POTA FT-Hunter {}", env!("CARGO_PKG_VERSION")));
        let c = b["comments"].as_str().unwrap();
        assert!(c.starts_with("Heard you -10, sent -05 on 20m FT8 14074 ("), "{c}");
        assert!(!c.contains('{'));
    }
}
