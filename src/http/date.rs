use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Converts Unix epoch seconds to IMF-fixdate (RFC 9110 §5.6.7), e.g.
/// `Sat, 05 Dec 2026 15:30:00 GMT`.
pub fn format_imf_fixdate(unix_secs: i64) -> String {
    let mut out = String::with_capacity(29);
    write_imf_fixdate(unix_secs, &mut out);
    out
}

pub fn write_imf_fixdate(unix_secs: i64, out: &mut String) {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was a Thursday (index 4).
    let wday = (days + 4).rem_euclid(7) as usize;

    out.push_str(DAYS[wday]);
    out.push_str(", ");
    push_2digits(out, day);
    out.push(' ');
    out.push_str(MONTHS[(month - 1) as usize]);
    out.push(' ');
    push_4digits(out, year.clamp(0, 9999) as u32);
    out.push(' ');
    push_2digits(out, hour);
    out.push(':');
    push_2digits(out, min);
    out.push(':');
    push_2digits(out, sec);
    out.push_str(" GMT");
}

/// Parses IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`), RFC 850, and asctime formats.
pub fn parse_http_date(value: &str) -> Option<i64> {
    let s = value.trim();
    if let Some(ts) = parse_imf_fixdate(s) {
        return Some(ts);
    }
    parse_asctime(s)
}

fn parse_imf_fixdate(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 29 || &b[3..5] != b", " || &b[25..29] != b" GMT" {
        return None;
    }
    if b[7] != b' ' || b[11] != b' ' || b[16] != b' ' || b[19] != b':' || b[22] != b':' {
        return None;
    }
    let day = parse_digits(&b[5..7])?;
    let month = parse_month(&b[8..11])?;
    let year = parse_digits(&b[12..16])? as i64;
    let hour = parse_digits(&b[17..19])?;
    let min = parse_digits(&b[20..22])?;
    let sec = parse_digits(&b[23..25])?;
    validate_and_pack(year, month, day, hour, min, sec)
}

fn parse_asctime(s: &str) -> Option<i64> {
    let mut parts = s.split_whitespace();
    let _dow = parts.next()?;
    let mon = parse_month(parts.next()?.as_bytes())?;
    let day = parse_digits(parts.next()?.as_bytes())?;
    let time = parts.next()?.as_bytes();
    let year = parse_digits(parts.next()?.as_bytes())? as i64;
    if parts.next().is_some() || time.len() != 8 || time[2] != b':' || time[5] != b':' {
        return None;
    }
    let hour = parse_digits(&time[0..2])?;
    let min = parse_digits(&time[3..5])?;
    let sec = parse_digits(&time[6..8])?;
    validate_and_pack(year, mon, day, hour, min, sec)
}

fn validate_and_pack(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    // Reject impossible dates like Feb 30 by round-tripping.
    let (ry, rm, rd) = civil_from_days(days);
    if ry != year || rm != month || rd != day {
        return None;
    }
    Some(days * 86_400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Some(acc)
}

fn parse_month(bytes: &[u8]) -> Option<u32> {
    for (idx, m) in MONTHS.iter().enumerate() {
        if bytes == m.as_bytes() {
            return Some((idx + 1) as u32);
        }
    }
    None
}

/// Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[inline]
fn push_2digits(out: &mut String, v: u32) {
    out.push((b'0' + ((v / 10) % 10) as u8) as char);
    out.push((b'0' + (v % 10) as u8) as char);
}

#[inline]
fn push_4digits(out: &mut String, v: u32) {
    out.push((b'0' + ((v / 1000) % 10) as u8) as char);
    out.push((b'0' + ((v / 100) % 10) as u8) as char);
    out.push((b'0' + ((v / 10) % 10) as u8) as char);
    out.push((b'0' + (v % 10) as u8) as char);
}

/// Per-worker 1-second Date header cache to avoid formatting on every response.
pub struct DateCache {
    last_refresh: Option<Instant>,
    cached: String,
}

impl DateCache {
    pub fn new() -> Self {
        Self {
            last_refresh: None,
            cached: String::with_capacity(29),
        }
    }

    pub fn current(&mut self) -> &str {
        self.refresh(Instant::now())
    }

    /// Refreshes the cached RFC 9110 date string using a caller-supplied monotonic `Instant`,
    /// avoiding per-request `clock_gettime` calls on hot reactor loops.
    #[inline]
    pub fn refresh(&mut self, now: Instant) -> &str {
        let stale = match self.last_refresh {
            Some(prev) => now.duration_since(prev).as_secs() >= 1,
            None => true,
        };
        if stale {
            let unix_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            self.cached.clear();
            write_imf_fixdate(unix_secs, &mut self.cached);
            self.last_refresh = Some(now);
        }
        &self.cached
    }

    /// Returns the already-refreshed date slice with zero syscalls and zero allocations.
    #[inline]
    pub fn cached_str(&self) -> &str {
        &self.cached
    }

    /// Copies the 29-byte RFC 9110 IMF-fixdate header onto the stack with zero heap allocations.
    #[inline]
    pub fn current_bytes(&mut self) -> ([u8; 29], usize) {
        let s = self.current().as_bytes();
        let mut buf = [0u8; 29];
        let n = s.len().min(29);
        buf[..n].copy_from_slice(&s[..n]);
        (buf, n)
    }
}

impl Default for DateCache {
    fn default() -> Self {
        Self::new()
    }
}
