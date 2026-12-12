//! Windows build numbers such as `10.0.26100.9974`: major, minor, build and the update
//! build revision (UBR). Compared number by number, never as text.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Build(pub [u32; 4]);

impl Build {
    /// Parses exactly four dot-separated whole numbers. Anything else, such as
    /// `Patch 9` or `10.0.26100`, is not a build number.
    pub fn parse(s: &str) -> Option<Build> {
        let mut out = [0u32; 4];
        let mut parts = s.trim().split('.');
        for slot in &mut out {
            let p = parts.next()?;
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.len() > 9 {
                return None;
            }
            *slot = p.parse().ok()?;
        }
        parts.next().is_none().then_some(Build(out))
    }

    /// Major, minor and build: `10.0.26100`. Updates for one Windows version share it.
    pub fn branch(&self) -> [u32; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }

    pub fn same_branch(&self, other: &Build) -> bool {
        self.branch() == other.branch()
    }

    /// The base version Microsoft lists products under: `10.0.26100.0`.
    pub fn base(&self) -> String {
        format!("{}.{}.{}.0", self.0[0], self.0[1], self.0[2])
    }
}

impl fmt::Display for Build {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

impl Serialize for Build {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Build {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Build, D::Error> {
        let s = String::deserialize(d)?;
        Build::parse(&s).ok_or_else(|| {
            serde::de::Error::custom(format!("'{s}' is not a build number like 10.0.26100.1234"))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_four_numbers() {
        assert_eq!(
            Build::parse("10.0.26100.9974"),
            Some(Build([10, 0, 26100, 9974]))
        );
        assert_eq!(Build::parse(" 10.0.1.2 "), Some(Build([10, 0, 1, 2])));
        for bad in [
            "Patch 9",
            "10.0.26100",
            "10.0.26100.1.2",
            "10.0.x.1",
            "",
            "10..0.1",
            "-1.0.0.0",
            "10.0.26100.99999999999",
        ] {
            assert_eq!(Build::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn compares_numbers_not_text() {
        // as text, "9974" > "10248"; as numbers it is older
        assert!(
            Build::parse("10.0.26300.9974").unwrap() < Build::parse("10.0.26300.10248").unwrap()
        );
        assert!(
            Build::parse("10.0.26100.9974")
                .unwrap()
                .same_branch(&Build::parse("10.0.26100.1").unwrap())
        );
        assert!(
            !Build::parse("10.0.26100.9974")
                .unwrap()
                .same_branch(&Build::parse("10.0.26200.9974").unwrap())
        );
        assert_eq!(
            Build::parse("10.0.26100.9974").unwrap().base(),
            "10.0.26100.0"
        );
    }
}
