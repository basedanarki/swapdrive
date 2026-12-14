use anyhow::{bail, Result};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Byte count that deserializes from either raw integer bytes or human strings
/// like `"16GiB"`, `"12Gi"`, `"500MB"`, `"32M"`, `"1.5GB"`, `"25000000000"`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ByteSize(pub u64);

impl ByteSize {
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    pub const fn kib(n: u64) -> Self {
        Self(n * 1024)
    }

    pub const fn mib(n: u64) -> Self {
        Self(n * 1024 * 1024)
    }

    pub const fn gib(n: u64) -> Self {
        Self(n * 1024 * 1024 * 1024)
    }

    pub const fn tib(n: u64) -> Self {
        Self(n * 1024 * 1024 * 1024 * 1024)
    }

    pub const fn gb(n: u64) -> Self {
        Self(n * 1_000_000_000)
    }

    pub fn format_binary(bytes: u64) -> String {
        const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
        if bytes < 1024 {
            return format!("{bytes} B");
        }
        let mut v = bytes as f64;
        let mut idx = 0;
        while v >= 1024.0 && idx < UNITS.len() - 1 {
            v /= 1024.0;
            idx += 1;
        }
        format!("{v:.2} {}", UNITS[idx])
    }

    pub fn to_compact_toml(self) -> String {
        let b = self.0;
        if b == 0 {
            return "0B".to_string();
        }
        for (unit, div) in [
            ("TiB", 1u64 << 40),
            ("GiB", 1u64 << 30),
            ("MiB", 1u64 << 20),
            ("KiB", 1u64 << 10),
        ] {
            if b.is_multiple_of(div) {
                return format!("{}{unit}", b / div);
            }
        }
        for (unit, div) in [
            ("TB", 1_000_000_000_000u64),
            ("GB", 1_000_000_000u64),
            ("MB", 1_000_000u64),
            ("KB", 1_000u64),
        ] {
            if b.is_multiple_of(div) {
                return format!("{}{unit}", b / div);
            }
        }
        format!("{b}B")
    }
}

impl From<u64> for ByteSize {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&Self::format_binary(self.0))
    }
}

impl FromStr for ByteSize {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        let s = raw.trim().replace('_', "");
        if s.is_empty() {
            bail!("empty byte size");
        }
        let split = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        let (num_part, unit_part) = s.split_at(split);
        if num_part.is_empty() {
            bail!("invalid byte size {raw:?}: missing number");
        }
        let unit = unit_part.trim().to_ascii_lowercase();
        let mult: u64 = match unit.as_str() {
            "" | "b" => 1,
            "k" | "ki" | "kib" => 1 << 10,
            "m" | "mi" | "mib" => 1 << 20,
            "g" | "gi" | "gib" => 1 << 30,
            "t" | "ti" | "tib" => 1 << 40,
            "p" | "pi" | "pib" => 1 << 50,
            "kb" => 1_000,
            "mb" => 1_000_000,
            "gb" => 1_000_000_000,
            "tb" => 1_000_000_000_000,
            "pb" => 1_000_000_000_000_000,
            other => bail!("unknown byte size unit {other:?} in {raw:?}"),
        };
        if !num_part.contains('.') {
            let n: u64 = num_part
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid integer in byte size {raw:?}"))?;
            let out = n
                .checked_mul(mult)
                .ok_or_else(|| anyhow::anyhow!("byte size overflow in {raw:?}"))?;
            return Ok(Self(out));
        }
        let f: f64 = num_part
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid float in byte size {raw:?}"))?;
        if !f.is_finite() || f < 0.0 {
            bail!("byte size must be finite and non-negative: {raw:?}");
        }
        let scaled = (f * mult as f64).round();
        if scaled > u64::MAX as f64 {
            bail!("byte size overflow in {raw:?}");
        }
        Ok(Self(scaled as u64))
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_compact_toml())
        } else {
            serializer.serialize_u64(self.0)
        }
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ByteSize;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative integer byte count or size string like \"16GiB\" or \"500MB\"")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(ByteSize(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v < 0 {
                    return Err(E::custom("byte size must be non-negative"));
                }
                Ok(ByteSize(v as u64))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                ByteSize::from_str(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::ByteSize;
    use std::str::FromStr;

    #[test]
    fn parses_binary_and_decimal_units() {
        assert_eq!(ByteSize::from_str("0").unwrap().0, 0);
        assert_eq!(ByteSize::from_str("65536").unwrap().0, 65536);
        assert_eq!(ByteSize::from_str("16GiB").unwrap().0, 16 << 30);
        assert_eq!(ByteSize::from_str("12Gi").unwrap().0, 12 << 30);
        assert_eq!(ByteSize::from_str("32M").unwrap().0, 32 << 20);
        assert_eq!(ByteSize::from_str("25GB").unwrap().0, 25_000_000_000);
        assert_eq!(ByteSize::from_str("500MB").unwrap().0, 500_000_000);
        assert_eq!(ByteSize::from_str("1.5GiB").unwrap().0, (3u64 << 29));
        assert_eq!(ByteSize::from_str("1_048_576").unwrap().0, 1_048_576);
        assert!(ByteSize::from_str("-5GiB").is_err());
        assert!(ByteSize::from_str("12ZB").is_err());
    }

    #[test]
    fn roundtrips_compact_toml() {
        assert_eq!(ByteSize::gib(16).to_compact_toml(), "16GiB");
        assert_eq!(ByteSize::gb(25).to_compact_toml(), "25GB");
        assert_eq!(ByteSize(12345).to_compact_toml(), "12345B");
    }
}
