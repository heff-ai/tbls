//! The Windows system time zone as `GetTimeZoneInformation` reports it: what the Microsoft C
//! runtime's `_tzset` reads when `TZ` is not set (msvcrt / UCRT `localtime`, which SQLite's
//! `localtime` modifier calls through go-sqlite3 on Windows). The conversion rules
//! themselves (`_isindst`, `cvtdate`) are the caller's; this module only reads the OS data.
//! The `unsafe` FFI is confined here.

/// `SYSTEMTIME` as a transition date of `TIME_ZONE_INFORMATION`: with `year == 0`, the
/// "day-in-month" form (`day` is the week, 1..5 where 5 is the last, `day_of_week` 0 =
/// Sunday); otherwise an absolute date.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransitionDate {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

/// `TIME_ZONE_INFORMATION` without the names (biases in minutes, UTC = local + bias).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimeZoneInformation {
    pub bias: i32,
    pub standard_date: TransitionDate,
    pub standard_bias: i32,
    pub daylight_date: TransitionDate,
    pub daylight_bias: i32,
}

/// `GetTimeZoneInformation` of the running Windows system (the current year's rules, as the
/// C runtime sees them); None when the call fails (`TIME_ZONE_ID_INVALID`) or off Windows.
#[cfg(windows)]
pub fn time_zone_information() -> Option<TimeZoneInformation> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    const TIME_ZONE_ID_INVALID: u32 = 0xFFFF_FFFF;
    let mut tzi = TIME_ZONE_INFORMATION::default();
    // SAFETY: `tzi` is a valid, writable TIME_ZONE_INFORMATION; the call only writes to it.
    #[allow(unsafe_code)]
    let rc = unsafe { GetTimeZoneInformation(&mut tzi) };
    if rc == TIME_ZONE_ID_INVALID {
        return None;
    }
    let date = |s: SYSTEMTIME| TransitionDate {
        year: s.wYear,
        month: s.wMonth,
        day_of_week: s.wDayOfWeek,
        day: s.wDay,
        hour: s.wHour,
        minute: s.wMinute,
        second: s.wSecond,
        milliseconds: s.wMilliseconds,
    };
    Some(TimeZoneInformation {
        bias: tzi.Bias,
        standard_date: date(tzi.StandardDate),
        standard_bias: tzi.StandardBias,
        daylight_date: date(tzi.DaylightDate),
        daylight_bias: tzi.DaylightBias,
    })
}

/// Off Windows there is no system time zone record of this kind.
#[cfg(not(windows))]
pub fn time_zone_information() -> Option<TimeZoneInformation> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(windows))]
    fn none_off_windows() {
        assert_eq!(time_zone_information(), None);
    }

    #[test]
    #[cfg(windows)]
    fn reads_the_system_zone() {
        let z = time_zone_information().expect("GetTimeZoneInformation");
        // Biases are within a day and transition months are 0 (none) or 1..=12.
        assert!(z.bias.abs() <= 24 * 60);
        assert!(z.standard_date.month <= 12 && z.daylight_date.month <= 12);
    }
}
