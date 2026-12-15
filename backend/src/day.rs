//! Calendar days, as Tidemark stores and sends them (`2026-12-15`).
//!
//! Day strings are stored, compared as text and bound into each entry's
//! encryption (`entries::entry_aad`), so they must never change. Formatting and
//! parsing here follow chrono's `NaiveDate`, which Tidemark used before, byte
//! for byte: `compat_tests.rs` pins them with what chrono produced. The
//! calendar arithmetic is `time`'s; the server's time zone comes from jiff.

use std::{fmt, str::FromStr};

use time::{Date, Duration, Month};

/// chrono's range, so exactly the days it accepted are accepted.
const MIN_YEAR: i64 = -262_143;
const MAX_YEAR: i64 = 262_142;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Day(Date);

impl Day {
    pub fn from_ymd(year: i64, month: u8, day: u8) -> Option<Self> {
        if !(MIN_YEAR..=MAX_YEAR).contains(&year) {
            return None;
        }
        let month = Month::try_from(month).ok()?;
        Date::from_calendar_date(i32::try_from(year).ok()?, month, day)
            .ok()
            .map(Self)
    }

    /// Today in the server's time zone (`TZ`, else `/etc/localtime`, else UTC),
    /// as chrono's `Local` counted it.
    pub fn today() -> Self {
        Self::now().0
    }

    /// Today as [`Day::today`], and the time there as `HH:MM`.
    pub fn now() -> (Self, String) {
        let d = jiff::ZonedDateTime::now();
        let day = Self::from_ymd(
            i64::from(d.year()),
            d.month().unsigned_abs(),
            d.day().unsigned_abs(),
        )
        .expect("jiff's dates are all in range");
        (day, format!("{:02}:{:02}", d.hour(), d.minute()))
    }

    /// `YYYY-MM-DD`, as chrono's `NaiveDate::parse_from_str(s, "%Y-%m-%d")`
    /// read it: leading whitespace, whitespace after each `-`, one-digit
    /// months and days, and a signed year of any length are accepted; nothing
    /// may follow the day.
    pub fn parse(s: &str) -> Option<Self> {
        parse(s, false)
    }

    /// `n` days later (earlier if negative).
    ///
    /// # Panics
    /// Past the end of the calendar, as chrono did.
    pub fn plus_days(self, n: i64) -> Self {
        Self(
            self.0
                .checked_add(Duration::days(n))
                .expect("day out of range"),
        )
    }

    pub fn minus_days(self, n: i64) -> Self {
        self.plus_days(-n)
    }

    /// Whole days from `earlier` to `self` (negative if `earlier` is later).
    pub fn days_since(self, earlier: Self) -> i64 {
        (self.0 - earlier.0).whole_days()
    }

    /// 0 for Monday … 6 for Sunday.
    pub fn weekday_from_monday(self) -> u8 {
        self.0.weekday().number_days_from_monday()
    }

    /// `Monday` … `Sunday`, as chrono's `%A`.
    pub fn weekday_name(self) -> &'static str {
        const NAMES: [&str; 7] = [
            "Monday",
            "Tuesday",
            "Wednesday",
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
        ];
        NAMES[usize::from(self.weekday_from_monday())]
    }
}

impl fmt::Display for Day {
    /// Four-digit years for 0 to 9999, otherwise a sign and at least four
    /// digits (`+10000-01-01`, `-0001-01-01`), as chrono wrote them.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let year = self.0.year();
        if (0..=9999).contains(&year) {
            write!(f, "{year:04}")?;
        } else {
            write!(f, "{year:+05}")?;
        }
        write!(f, "-{:02}-{:02}", u8::from(self.0.month()), self.0.day())
    }
}

/// chrono's `NaiveDate::from_str`: like [`Day::parse`], and whitespace is also
/// allowed before each `-` and at the end.
impl FromStr for Day {
    type Err = InvalidDay;

    fn from_str(s: &str) -> Result<Self, InvalidDay> {
        parse(s, true).ok_or(InvalidDay)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDay;

impl fmt::Display for InvalidDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a date (expected YYYY-MM-DD)")
    }
}

impl std::error::Error for InvalidDay {}

/// chrono's `format::parse` for `%Y-%m-%d`, or with `spaces` for the items of
/// its `FromStr` (`Space` before each `-` and at the end).
fn parse(s: &str, spaces: bool) -> Option<Day> {
    fn skip(s: &str, spaces: bool) -> &str {
        if spaces { s.trim_start() } else { s }
    }

    let s = s.trim_start();
    let (year, s) = if let Some(rest) = s.strip_prefix('-') {
        let (n, rest) = digits(rest, usize::MAX)?;
        (n.checked_neg()?, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        digits(rest, usize::MAX)?
    } else {
        digits(s, 4)?
    };
    let s = skip(s, spaces).strip_prefix('-')?;
    let (month, s) = digits(s.trim_start(), 2)?;
    let s = skip(s, spaces).strip_prefix('-')?;
    let (day, s) = digits(s.trim_start(), 2)?;
    if !skip(s, spaces).is_empty() {
        return None;
    }
    Day::from_ymd(year, u8::try_from(month).ok()?, u8::try_from(day).ok()?)
}

/// One to `max` ASCII digits (chrono's `scan::number`).
fn digits(s: &str, max: usize) -> Option<(i64, &str)> {
    let len = s.bytes().take(max).take_while(u8::is_ascii_digit).count();
    if len == 0 {
        return None;
    }
    let mut n: i64 = 0;
    for b in s[..len].bytes() {
        n = n.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
    }
    Some((n, &s[len..]))
}

/// The current time as chrono's `Utc::now().to_rfc3339()` wrote it: no
/// fraction, or 3, 6 or 9 digits of one, and `+00:00`.
pub fn now_rfc3339() -> String {
    rfc3339(time::OffsetDateTime::now_utc())
}

fn rfc3339(t: time::OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    let date = Day(t.date());
    let (h, m, s, ns) = t.time().as_hms_nano();
    let fraction = if ns == 0 {
        String::new()
    } else if ns % 1_000_000 == 0 {
        format!(".{:03}", ns / 1_000_000)
    } else if ns % 1_000 == 0 {
        format!(".{:06}", ns / 1_000)
    } else {
        format!(".{ns:09}")
    };
    format!("{date}T{h:02}:{m:02}:{s:02}{fraction}+00:00")
}

#[cfg(test)]
pub(crate) fn rfc3339_at(unix_seconds: i64, nanos: u32) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(unix_seconds).unwrap()
        + Duration::nanoseconds(i64::from(nanos));
    rfc3339(t)
}
