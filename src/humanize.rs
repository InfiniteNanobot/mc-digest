/// Format an integer with comma separators (e.g. 1000 -> "1,000").
pub fn int_comma(v: i64) -> String {
    let s = v.to_string();
    divide_comma(s.as_bytes())
}

/// Format an unsigned 32-bit integer with comma separators.
pub fn uint32_comma(v: u32) -> String {
    let s = v.to_string();
    divide_comma(s.as_bytes())
}

/// Format an unsigned 64-bit integer with comma separators.
pub fn uint64_comma(v: u64) -> String {
    let s = v.to_string();
    divide_comma(s.as_bytes())
}

fn divide_comma(s: &[u8]) -> String {
    let len = s.len();
    if len <= 3 {
        return String::from_utf8_lossy(s).into_owned();
    }

    let first_group = {
        let r = len % 3;
        if r == 0 {
            3
        } else {
            r
        }
    };

    let mut result = Vec::with_capacity(len + (len - 1) / 3);
    for (i, &b) in s.iter().enumerate() {
        if i > 0 && i >= first_group && (i - first_group) % 3 == 0 {
            result.push(b',');
        }
        result.push(b);
    }

    String::from_utf8(result).unwrap()
}

const SI_K: i64 = 1_000;
const SI_M: i64 = 1_000_000;
const SI_G: i64 = 1_000_000_000;
const SI_T: i64 = 1_000_000_000_000;

const SI_UNITS: &[(&str, i64)] = &[("k", SI_K), ("M", SI_M), ("G", SI_G), ("T", SI_T)];

/// Format an i64 with SI prefix (e.g. 1000 -> "1.00k").
pub fn int64_si(v: i64) -> String {
    let mut res = String::new();
    for &(prefix, unit) in SI_UNITS {
        let ratio = v / unit;
        if ratio > 1000 {
            continue;
        }
        if ratio < 1 {
            break;
        }
        res = format!("{:.2}{}", v as f64 / unit as f64, prefix);
    }
    if res.is_empty() {
        format!("{}", v)
    } else {
        res
    }
}

/// Format a u32 with SI prefix.
///
/// Delegates to `int64_si` (every u32 fits an i64) instead of keeping a copy
/// of the loop: the copy computed `v as f32 / unit as f32`, and f32 has a
/// 24-bit mantissa, so sizes above 16,777,216 were rounded before formatting.
pub fn uint32_si(v: u32) -> String {
    int64_si(i64::from(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_int_comma() {
        let cases: &[(i64, &str)] = &[
            (1, "1"),
            (10, "10"),
            (100, "100"),
            (1000, "1,000"),
            (10000, "10,000"),
            (100000, "100,000"),
            (1000000, "1,000,000"),
            (10000000, "10,000,000"),
            (100000000, "100,000,000"),
            (1000000000, "1,000,000,000"),
        ];
        for &(input, expected) in cases {
            assert_eq!(int_comma(input), expected, "input: {}", input);
        }
    }

    #[test]
    fn test_int64_si() {
        let cases: &[(i64, &str)] = &[
            (999, "999"),
            (1000, "1.00k"),
            (1001, "1.00k"),
            (1999, "2.00k"),
            (2000, "2.00k"),
            (999999, "1000.00k"),
            (1000000, "1.00M"),
            (999999999, "1000.00M"),
            (1000000000, "1.00G"),
            (999999999999, "1000.00G"),
            (1000000000000, "1.00T"),
            (999999999999999, "1000.00T"),
        ];
        for &(input, expected) in cases {
            assert_eq!(int64_si(input), expected, "input: {}", input);
        }
    }

    #[test]
    fn uint32_si_agrees_with_int64_si_across_the_u32_range() {
        for v in [
            0,
            1,
            999,
            1000,
            1999,
            999_999,
            1_000_000,
            16_777_217,
            123_456_789,
            u32::MAX,
        ] {
            assert_eq!(uint32_si(v), int64_si(i64::from(v)), "input: {}", v);
        }
    }

    #[test]
    fn uint32_si_keeps_two_decimals_where_f32_would_round() {
        // 16,777,217 is the first integer an f32 cannot represent.
        assert_eq!(uint32_si(16_777_217), "16.78M");
        assert_eq!(uint32_si(u32::MAX), "4.29G");
    }

    #[test]
    fn values_below_one_thousand_have_no_prefix() {
        assert_eq!(uint32_si(0), "0");
        assert_eq!(uint32_si(999), "999");
    }
}
