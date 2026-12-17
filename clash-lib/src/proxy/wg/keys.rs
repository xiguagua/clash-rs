use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};

/// A WireGuard key, written as hex or as base64 with or without padding.
#[derive(Clone, Copy)]
pub struct KeyBytes(pub [u8; 32]);

impl std::fmt::Display for KeyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&STANDARD.encode(self.0))
    }
}

impl std::str::FromStr for KeyBytes {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = match s.len() {
            64 => hex::decode(s).map_err(|_| "illegal character in key")?,
            43 | 44 => STANDARD_NO_PAD
                .decode(s.strip_suffix('=').unwrap_or(s))
                .map_err(|_| "illegal character in key")?,
            _ => return Err("illegal key size"),
        };
        bytes.try_into().map(Self).map_err(|_| "illegal key size")
    }
}

#[cfg(test)]
mod tests {
    use super::KeyBytes;

    const KEY: &str = "KIlDUePHyYwzjgn18przw/ZwPioJhh2aEyhxb/dtCXI=";

    #[test]
    fn every_spelling_gives_the_same_key() -> Result<(), &'static str> {
        let key = KEY.parse::<KeyBytes>()?;
        assert_eq!(key.to_string(), KEY);
        let key = key.0;
        assert_ne!(key, [0; 32]);
        assert_eq!(KEY.trim_end_matches('=').parse::<KeyBytes>()?.0, key);
        assert_eq!(hex::encode(key).parse::<KeyBytes>()?.0, key);
        Ok(())
    }

    #[test]
    fn bad_keys_are_errors() {
        for key in [
            String::new(),
            KEY.replace('K', "!"),
            "z".repeat(64),
            // 64 bytes, with characters across the hex digit pairs.
            format!("a{}b", "é".repeat(31)),
        ] {
            assert!(key.parse::<KeyBytes>().is_err(), "{key}");
        }
    }
}
