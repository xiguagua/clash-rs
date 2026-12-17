mod headers;

pub use headers::HttpHeaders;

pub const DEFAULT_USER_AGENT: &str = concat!("clash-rs/", env!("CARGO_PKG_VERSION"));
