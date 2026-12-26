// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Dan Muntz (WD4DAN)
//! N3FJP ACLog TCP API client (ACLog: Settings > Application Program Interface).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;

use crate::events::{Event, Post};
use crate::hunter::{Tag, WorkedEntry};
use crate::wsjtx_udp::QsoLogged;

pub const SIG_INFO_TITLE: &str = "SIG_INFO";

/// ACLog parses tags, so a stray < or > in a value would break the command.
fn clean(value: &str) -> String {
    value.replace(['<', '>'], "").trim().to_string()
}

/// "20m" -> "20" (ACLog's band format).
pub fn aclog_band(band: &str) -> &str {
    band.strip_suffix('m').unwrap_or(band)
}

/// ADDDIRECT command for a WSJT-X QsoLogged message plus park info.
pub fn build_add_command(q: &QsoLogged, entry: &WorkedEntry, park_field: Option<&str>) -> String {
    let (t_on, t_off) = crate::loggers::qso_times(q, entry);
    let (call, comments, freq) = (crate::loggers::qso_call(q, entry), crate::loggers::qso_comment(q, entry), crate::loggers::qso_freq_mhz(q));
    let mut fields: Vec<(&str, String)> = vec![
        ("fldCall", call), // as WSJT-X logged it, /M and all
        ("fldDateStr", t_on.format("%Y/%m/%d").to_string()),
        ("fldTimeOnStr", t_on.format("%H:%M:%S").to_string()),
        ("fldTimeOffStr", t_off.format("%H:%M:%S").to_string()),
        ("fldBand", aclog_band(&entry.band).to_string()),
        ("fldMode", entry.mode.clone()),
        ("fldModeContest", "DIG".into()),
        ("fldFrequency", freq),
        ("fldRstS", q.report_sent.clone()),
        ("fldRstR", q.report_rcvd.clone()),
        ("fldGridR", q.dx_grid.clone()),
        ("fldPower", q.tx_power.clone()),
        ("fldNameR", q.name.clone()),
        ("fldComments", comments),
    ];
    if let Some(f) = park_field.filter(|f| !f.is_empty()) {
        if !entry.ref_.is_empty() {
            fields.push((f, entry.ref_.clone()));
        }
    }
    let body: String = fields
        .iter()
        .map(|(k, v)| (k, clean(v)))
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("<{k}>{v}</{k}>"))
        .collect();
    format!("<CMD><ADDDIRECT><EXCLUDEDUPES>TRUE</EXCLUDEDUPES><STAYOPEN>FALSE</STAYOPEN>{body}</CMD>")
}

/// Does a SEARCH reply hold this QSO? ACLog may leave ":00" seconds off a time.
fn has_record(reply: &str, call: &str, date: &str, time_on: &str) -> bool {
    let tag = |record: &str, name: &str| {
        let after = record.split_once(&format!("<{name}>")).map_or("", |x| x.1);
        after.split_once(&format!("</{name}>")).map_or("", |x| x.0).trim().to_string()
    };
    let minutes = |t: &str| if t.len() == 8 { t.strip_suffix(":00").unwrap_or(t).to_string() } else { t.to_string() };
    reply.split("</CMD>").filter(|r| r.contains("<SEARCHRESPONSE>")).any(|r| {
        tag(r, "CALL").eq_ignore_ascii_case(call) && tag(r, "DATE") == date && minutes(&tag(r, "TIMEON")) == minutes(time_on)
    })
}

/// "txtEntryOther1: SIG_INFO" lines -> {"SIG_INFO": "fldOther1", ...}.
pub fn parse_other_titles(response: &str) -> std::collections::HashMap<String, String> {
    let re = Regex::new(r"(?i)txtEntryOther(\d)\s*:\s*([^\r\n<]*)").unwrap();
    re.captures_iter(response)
        .map(|c| (c[2].trim().to_uppercase(), format!("fldOther{}", &c[1])))
        .collect()
}

/// Sends QSOs to ACLog on worker threads; results are posted as `Event::Aclog`.
#[derive(Clone)]
pub struct AclogClient {
    post: Post,
    addr: Arc<Mutex<(String, u16)>>,
    park_field: Arc<Mutex<Option<String>>>,
    lock: Arc<Mutex<()>>,
}

impl AclogClient {
    pub fn new(post: Post, host: &str, port: u16) -> Self {
        AclogClient {
            post,
            addr: Arc::new(Mutex::new((host.to_string(), port))),
            park_field: Arc::new(Mutex::new(None)),
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn set_addr(&self, host: &str, port: u16) {
        *self.addr.lock().unwrap() = (host.to_string(), port);
    }

    fn where_(&self) -> String {
        let (h, p) = self.addr.lock().unwrap().clone();
        format!("{h}:{p}")
    }

    /// One command on its own connection, and ACLog's reply to it.
    fn ask(&self, command: &str) -> std::io::Result<String> {
        let (host, port) = self.addr.lock().unwrap().clone();
        let addr = (host.as_str(), port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::other("no address"))?;
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        s.write_all(format!("{command}\r\n").as_bytes())?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            if buf.trim_ascii_end().ends_with(b"</CMD>") {
                break;
            }
            match s.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break, // timeout
            }
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn find_park_field(&self) -> std::io::Result<String> {
        if let Some(f) = self.park_field.lock().unwrap().clone() {
            return Ok(f);
        }
        let reply = self.ask("<CMD><GETOTHERFIELDTITLES></CMD>")?;
        let f = parse_other_titles(&reply).get(SIG_INFO_TITLE).cloned().unwrap_or_default();
        *self.park_field.lock().unwrap() = Some(f.clone());
        Ok(f)
    }

    pub fn log_qso(&self, q: QsoLogged, entry: WorkedEntry) {
        let me = self.clone();
        std::thread::Builder::new().name("aclog".into()).spawn(move || me.do_log_qso(&q, &entry)).ok();
    }

    /// Add the QSO once and search ACLog for it on the same connection (ACLog does not
    /// acknowledge an add). false: ACLog doesn't show it. That does not prove it was lost
    /// (ACLog has been seen to save records its own search never returned), so the add is
    /// never repeated: that would make duplicates.
    fn add_and_confirm(&self, command: &str, call: &str, date: &str, time_on: &str) -> std::io::Result<bool> {
        let (host, port) = self.addr.lock().unwrap().clone();
        let addr = (host.as_str(), port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::other("no address"))?;
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        s.set_read_timeout(Some(Duration::from_millis(250)))?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        s.write_all(format!("{command}\r\n<CMD><CHECKLOG></CMD>\r\n").as_bytes())?;
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(300));
            buf.clear();
            s.write_all(format!("<CMD><SEARCH><CALL>{call}</CALL></CMD>\r\n").as_bytes())?;
            let until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < until {
                match s.read(&mut chunk) {
                    Ok(0) => return Err(std::io::Error::other("ACLog closed the connection")),
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if has_record(&String::from_utf8_lossy(&buf), call, date, time_on) {
                            return Ok(true);
                        }
                    }
                    // quiet after a complete reply: it is all here
                    Err(_) if buf.trim_ascii_end().ends_with(b"</CMD>") => break,
                    Err(_) => {}
                }
            }
        }
        Ok(false)
    }

    fn do_log_qso(&self, q: &QsoLogged, entry: &WorkedEntry) {
        let _g = self.lock.lock().unwrap();
        let result = (|| -> std::io::Result<(String, bool)> {
            let park_field = self.find_park_field()?;
            let (t_on, _) = crate::loggers::qso_times(q, entry);
            let saved = self.add_and_confirm(
                &build_add_command(q, entry, Some(&park_field)),
                &clean(&crate::loggers::qso_call(q, entry)),
                &t_on.format("%Y/%m/%d").to_string(),
                &t_on.format("%H:%M:%S").to_string(),
            )?;
            Ok((park_field, saved))
        })();
        let what = format!("{} {} {}", entry.call, entry.band, entry.mode);
        let (text, tag) = match result {
            Ok((field, true)) => {
                let where_ = if entry.ref_.is_empty() {
                    String::new()
                } else {
                    let f = if field.is_empty() { "comments" } else { &field };
                    format!(" ({} in {f})", entry.ref_)
                };
                (format!("ACLog: saved {what}{where_}"), Tag::Worked)
            }
            Ok((_, false)) => (format!("ACLog was sent {what} but doesn't show it; check ACLog (restart it if missing)"), Tag::Error),
            Err(e) => (format!("ACLog at {}: could not log {what}: {e}", self.where_()), Tag::Error),
        };
        (self.post)(Event::Aclog(text, tag));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    #[test]
    fn add_command() {
        let off = Utc.with_ymd_and_hms(2026, 10, 24, 17, 5, 30).unwrap();
        let q = QsoLogged {
            id: "WSJT-X".into(), time_off: Some(off), dx_call: "K1ABC/P".into(), dx_grid: "FN42".into(),
            tx_freq: 14_075_500, mode: "FT8".into(), report_sent: "-10".into(), report_rcvd: "-12".into(),
            tx_power: "100".into(), time_on: Some(off - chrono::Duration::minutes(2)), ..Default::default()
        };
        let e = WorkedEntry::new("K1ABC/P", "20m", "FT8", Some(off), "US-1234", "Test <State> Park");
        let cmd = build_add_command(&q, &e, Some("fldOther1"));
        assert!(cmd.starts_with("<CMD><ADDDIRECT><EXCLUDEDUPES>TRUE</EXCLUDEDUPES>"));
        for part in ["<fldCall>K1ABC/P</fldCall>", "<fldDateStr>2026/10/24</fldDateStr>",
                     "<fldTimeOnStr>17:03:30</fldTimeOnStr>", "<fldTimeOffStr>17:05:30</fldTimeOffStr>",
                     "<fldBand>20</fldBand>", "<fldMode>FT8</fldMode>",
                     "<fldFrequency>14.075500</fldFrequency>", "<fldGridR>FN42</fldGridR>",
                     "<fldOther1>US-1234</fldOther1>",
                     "<fldComments>POTA US-1234 Test State Park</fldComments>"] {
            assert!(cmd.contains(part), "{part} missing from {cmd}");
        }
        assert!(!cmd.contains("fldNameR"));
    }

    #[test]
    fn call_keeps_the_suffix_wsjtx_logged() {
        let off = Utc.with_ymd_and_hms(2026, 10, 24, 17, 5, 30).unwrap();
        let q = QsoLogged { id: "WSJT-X".into(), time_off: Some(off), dx_call: "N1KM/M".into(),
                            tx_freq: 7_074_000, mode: "FT8".into(), ..Default::default() };
        let e = WorkedEntry::new("N1KM", "40m", "FT8", Some(off), "", "");
        assert!(build_add_command(&q, &e, None).contains("<fldCall>N1KM/M</fldCall>"));
    }

    /// A stand-in ACLog on a free local port that does not show a record until it has had more than `hidden` adds.
    /// Returns what the client posted and how many adds arrived.
    fn log_to_fake(hidden: usize) -> (String, usize) {
        use std::io::{BufRead, BufReader};
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let adds = Arc::new(Mutex::new(0));
        let seen = adds.clone();
        std::thread::spawn(move || {
            for conn in server.incoming() {
                let mut out = conn.unwrap();
                for line in BufReader::new(out.try_clone().unwrap()).lines().map_while(Result::ok) {
                    if line.contains("<ADDDIRECT>") {
                        *seen.lock().unwrap() += 1;
                    } else if line.contains("<SEARCH>") {
                        let found = if *seen.lock().unwrap() > hidden {
                            "<CALL>K1ABC</CALL><DATE>2026/10/24</DATE><TIMEON>17:05</TIMEON>"
                        } else {
                            ""
                        };
                        let _ = write!(out, "<CMD><SEARCHRESPONSE>{found}</SEARCHRESPONSE></CMD>\r\n");
                    } else if line.contains("<GETOTHERFIELDTITLES>") {
                        let _ = write!(out, "<CMD><OTHERFIELDTITLESRESPONSE></CMD>\r\n");
                    }
                }
            }
        });
        let (tx, rx) = std::sync::mpsc::channel();
        let post: Post = Arc::new(move |e| {
            if let Event::Aclog(text, _) = e {
                tx.send(text).unwrap();
            }
        });
        let time = Utc.with_ymd_and_hms(2026, 10, 24, 17, 5, 0).unwrap();
        let q = QsoLogged { dx_call: "K1ABC".into(), time_on: Some(time), tx_freq: 14_075_000, mode: "FT8".into(), ..Default::default() };
        let e = WorkedEntry::new("K1ABC", "20m", "FT8", Some(time), "", "");
        AclogClient::new(post, "127.0.0.1", port).do_log_qso(&q, &e);
        let n = *adds.lock().unwrap();
        (rx.recv().unwrap(), n)
    }

    #[test]
    fn a_shown_record_is_reported_saved() {
        assert_eq!(log_to_fake(0), ("ACLog: saved K1ABC 20m FT8".to_string(), 1));
    }

    #[test]
    fn a_record_aclog_does_not_show_is_reported_and_not_resent() {
        let text = "ACLog was sent K1ABC 20m FT8 but doesn't show it; check ACLog (restart it if missing)";
        assert_eq!(log_to_fake(9), (text.to_string(), 1));
    }

    #[test]
    fn other_titles() {
        let reply = "<CMD><OTHERFIELDTITLESRESPONSE><VALUE>\ntxtEntryOther1: SIG_INFO\n\
                     txtEntryOther2: MY_SIG_INFO\ntxtEntryOther4: Other4\n</VALUE></CMD>";
        let t = parse_other_titles(reply);
        assert_eq!(t["SIG_INFO"], "fldOther1");
        assert_eq!(t["MY_SIG_INFO"], "fldOther2");
    }
}
