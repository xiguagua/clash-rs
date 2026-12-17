//! YAML parsing with errors that show the offending lines.

use std::fmt;

use serde::{
    Deserializer,
    de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_yaml::{Location, Mapping, Value};

use super::def::Config;
use crate::Error;

/// Lines shown before and after the offending one.
const CONTEXT: usize = 2;

/// Characters shown of a long line.
const WIDTH: usize = 80;

/// Parse YAML and resolve its merge keys.
pub fn parse(input: impl AsRef<[u8]>) -> Result<Value, Error> {
    let input = input.as_ref();
    serde_yaml::from_slice(input)
        .and_then(|mut value: Value| {
            // Such as a base64 subscription; serde's error would quote it all.
            if value.is_string() {
                return Err(serde_yaml::Error::custom(
                    "expected a mapping, found a string",
                ));
            }
            value.apply_merge()?;
            Ok(value)
        })
        .map_err(|e| {
            let text = String::from_utf8_lossy(input);
            describe(&text, &e.to_string(), e.location())
        })
}

/// Describe why `value`, parsed from `text`, is not a valid config. A `Value`
/// has no positions, so find the part that fails and look it up in `text`.
pub fn value_error(text: &str, value: &Value, error: serde_yaml::Error) -> Error {
    let error = error.to_string();
    let mut path = Vec::new();
    narrow(value, &|part| part, &error, &mut path);
    match locate(text, &path) {
        Some(at) => describe(
            text,
            &format!("{error} at line {} column {}", at.line(), at.column()),
            Some(at),
        ),
        None => describe(text, &error, None),
    }
}

/// Extend `path` to the deepest part of `value` that fails with `error` when
/// the config holds nothing else. `wrap` puts a part back at its place.
fn narrow(
    value: &Value,
    wrap: &dyn Fn(Value) -> Value,
    error: &str,
    path: &mut Vec<Value>,
) {
    let fails = |part: Value| {
        serde_yaml::from_value::<Config>(wrap(part))
            .is_err_and(|e| e.to_string() == error)
    };
    match value {
        Value::Mapping(map) => {
            for (key, child) in map {
                let only =
                    |v| Value::Mapping(Mapping::from_iter([(key.clone(), v)]));
                if fails(only(child.clone())) {
                    path.push(key.clone());
                    return narrow(child, &|v| wrap(only(v)), error, path);
                }
            }
        }
        Value::Sequence(items) => {
            let only = |v| Value::Sequence(vec![v]);
            for (index, child) in items.iter().enumerate() {
                if fails(only(child.clone())) {
                    path.push(index.into());
                    return narrow(child, &|v| wrap(only(v)), error, path);
                }
            }
        }
        _ => {}
    }
}

/// Position of the node at `path`, or of its closest parent when a merge key
/// supplied it. `None` for the whole document.
fn locate(text: &str, path: &[Value]) -> Option<Location> {
    if path.is_empty() {
        return None;
    }
    Locate(path)
        .deserialize(serde_yaml::Deserializer::from_str(text))
        .err()?
        .location()
}

/// Walks to a node and fails there, as only errors carry a position.
struct Locate<'a>(&'a [Value]);

impl<'de> DeserializeSeed<'de> for Locate<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Locate<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a parent of the node")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if let Some((target, rest)) = self.0.split_first() {
            while let Some(key) = map.next_key::<Value>()? {
                if key == *target {
                    return map.next_value_seed(Locate(rest));
                }
                map.next_value::<IgnoredAny>()?;
            }
        }
        Err(A::Error::custom("here"))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if let Some((target, rest)) = self.0.split_first() {
            for _ in 0..target.as_u64().unwrap_or_default() {
                seq.next_element::<IgnoredAny>()?;
            }
            seq.next_element_seed(Locate(rest))?;
        }
        Err(A::Error::custom("here"))
    }
}

/// `error` followed by the lines of `text` around `at`.
fn describe(text: &str, error: &str, at: Option<Location>) -> Error {
    let mut message = format!("could not parse config content: {error}");
    if let Some(at) = at {
        let count = text.lines().count();
        // An unexpected end of file is reported past the last line.
        let line = at.line().min(count);
        let width = (line + CONTEXT).min(count).to_string().len();
        let first = line.saturating_sub(CONTEXT).max(1);
        // Cut long lines around the error: the whole file can be one line.
        let skip = at.column().saturating_sub(WIDTH / 2);
        let skip = match text.lines().nth(line.saturating_sub(1)) {
            Some(content) if content.chars().nth(WIDTH).is_some() => skip,
            _ => 0,
        };
        for (n, content) in (1..)
            .zip(text.lines())
            .skip(first - 1)
            .take(line + CONTEXT + 1 - first)
        {
            let marker = if n == line { '>' } else { ' ' };
            let content: String = content.chars().skip(skip).take(WIDTH).collect();
            message += &format!("\n{marker} {n:>width$} | {content}");
            if n == at.line() {
                let column = at.column() - skip;
                message += &format!("\n  {:width$} | {:>column$}", "", '^');
            }
        }
    }
    Error::InvalidConfig(message)
}

#[cfg(test)]
mod tests {
    use crate::config::def::{Config, check_unknown_fields};

    fn assert_error(config: &str, expected: &str) {
        for parsed in [config.parse::<Config>(), check_unknown_fields(config)] {
            let error = parsed.err().map(|e| e.to_string()).unwrap_or_default();
            assert!(error.ends_with(expected), "{error}");
        }
    }

    #[test]
    fn unquoted_ipv6_may_end_with_colons() -> Result<(), crate::Error> {
        let value = super::parse("[{a: 2001:db8::, b: 1}, {a: 2001:db8::}]")?;
        for item in [&value[0], &value[1]] {
            assert_eq!(item["a"], "2001:db8::");
        }
        assert_eq!(value[0]["b"], 1);
        Ok(())
    }

    #[test]
    fn syntax_error_shows_the_line() {
        assert_error(
            "port: 1\nproxies:\n  - name: a\n    type: ss\n   server: x\n",
            "at line 5 column 4, while parsing a block collection at line 3 column \
             3\n  3 |   - name: a\n  4 |     type: ss\n> 5 |    server: x\n    |    \
             ^",
        );
        assert_error(
            "a: \"x\nb: 1\n",
            "at line 1 column 4\n  1 | a: \"x\n> 2 | b: 1",
        );
    }

    #[test]
    fn value_error_shows_the_value() {
        assert_error(
            "# comment\nport: 1\nsocks-port: abc\n",
            "invalid digit found in string at line 3 column 13\n  1 | # comment\n  \
             2 | port: 1\n> 3 | socks-port: abc\n    |             ^",
        );
        assert_error(
            "dns:\n  ipv6: false\n  enable: maybe\n",
            "line 3 column 11\n  1 | dns:\n  2 |   ipv6: false\n> 3 |   enable: \
             maybe\n    |           ^",
        );
    }

    #[test]
    fn list_error_points_at_the_bad_item() {
        assert_error(
            "proxies:\n  - {name: a, type: direct}\n  - {name: b, type: trojan, \
             server: x, port: 443}\n",
            "missing field `password` at line 3 column 21\n  1 | proxies:\n  2 |   \
             - {name: a, type: direct}\n> 3 |   - {name: b, type: trojan, server: \
             x, port: 443}\n    |                     ^",
        );
    }

    #[test]
    fn value_from_a_merge_key_points_at_its_user() {
        assert_error(
            "base: &b {port: x}\nproxies:\n  - <<: *b\n    name: c\n    type: \
             trojan\n    server: x\n    password: y\n",
            "expected u16 at line 3 column 5\n  1 | base: &b {port: x}\n  2 | \
             proxies:\n> 3 |   - <<: *b\n    |     ^\n  4 |     name: c\n  5 |     \
             type: trojan",
        );
    }

    #[test]
    fn long_line_is_cut_around_the_error() {
        // Past the widest padding that `format!` accepts.
        let before = "a, ".repeat(30_000);
        assert_error(
            &format!("proxies: [{before}\"x\" y, {before}]"),
            "\n> 1 | , a, a, a, a, a, a, a, a, a, a, a, \"x\" y, a, a, a, a, a, a, \
             a, a, a, a, a, a, a,\n    |                                        ^",
        );
    }

    #[test]
    fn text_that_is_not_a_mapping_is_not_quoted() {
        assert_error("c3M6Ly9", "content: expected a mapping, found a string");
    }
}
