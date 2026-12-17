// SPDX-License-Identifier: GPL-2.0-only

//! Pure parsers and bounds checks for `/proc/<pid>` files read by the root
//! companion. Keeping them free of syscalls makes the validation rules unit
//! testable on the host.

pub const PROTO_HIDE_MIN_UID: u32 = 10_000;
pub const USER_ADDR_LIMIT: u64 = 1 << 56;

/// Field 22 (`starttime`) of `/proc/<pid>/stat`, after the last `)`.
pub fn parse_start_time(stat: &str) -> Option<u64> {
    let tail = &stat[stat.rfind(')')? + 1..];
    tail.split_whitespace().nth(19)?.parse().ok()
}

/// Effective UID of `/proc/<pid>/status` (`Uid:` line, second value).
pub fn parse_effective_uid(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            return fields.next()?.parse().ok();
        }
    }
    None
}

/// True when `[addr, addr + len)` lies entirely inside a writable mapping.
pub fn writable_range_contains(maps: &str, addr: u64, len: u64) -> bool {
    if addr == 0 || addr >= USER_ADDR_LIMIT || len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if end > USER_ADDR_LIMIT {
        return false;
    }
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let Some(range) = fields.next() else {
            continue;
        };
        let Some(perms) = fields.next() else {
            continue;
        };
        let Some((start, stop)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(stop)) = (
            u64::from_str_radix(start, 16),
            u64::from_str_radix(stop, 16),
        ) else {
            continue;
        };
        if perms.contains('w') && start <= addr && end <= stop {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_time_uses_field_22_and_handles_parens_and_spaces() {
        let mut stat = String::from("4321 (com.example (svc))");
        for field in 3..=25usize {
            stat.push(' ');
            stat.push_str(&(field * 10).to_string());
        }
        stat.push('\n');
        assert_eq!(parse_start_time(&stat), Some(220));
        assert_eq!(parse_start_time("no paren"), None);
        assert_eq!(parse_start_time("1 (x) S 1 2"), None);
    }

    #[test]
    fn effective_uid_is_second_value() {
        let status =
            "Name:\tapp\nUid:\t10123\t10123\t10123\t10123\nGid:\t10123\t10123\t10123\t10123\n";
        assert_eq!(parse_effective_uid(status), Some(10_123));
        assert_eq!(parse_effective_uid("Uid:\t0\t0\t0\t0\n"), Some(0));
        assert_eq!(parse_effective_uid("Uid:\t10123\n"), None);
        assert_eq!(parse_effective_uid("Name:\tx\n"), None);
    }

    #[test]
    fn writable_range_requires_full_containment_and_w_permission() {
        let maps = "\
7f0000000000-7f0000001000 r--p 00000000 00:00 0 /x
7f0000001000-7f0000004000 rw-p 00000000 00:00 0 /y
7f0000004000-7f0000008000 r-xp 00000000 00:00 0 /z
";
        assert!(writable_range_contains(maps, 0x7f00_0000_1000, 8));
        assert!(writable_range_contains(maps, 0x7f00_0000_3ff8, 8));
        assert!(!writable_range_contains(maps, 0x7f00_0000_3ffc, 8));
        assert!(!writable_range_contains(maps, 0x7f00_0000_0000, 8));
        assert!(!writable_range_contains(maps, 0x7f00_0000_5000, 8));
        assert!(!writable_range_contains(maps, 0, 8));
        assert!(!writable_range_contains(maps, 0x7f00_0000_1000, 0));
        assert!(!writable_range_contains(maps, u64::MAX - 3, 8));
        assert!(!writable_range_contains("bad-line\n", 0x1000, 8));
    }
}
