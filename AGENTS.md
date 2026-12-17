# ClashRS Development Guide

## Project Overview

ClashRS is a custom protocol, rule-based network proxy software written in Rust. It's a high-performance proxy with support for multiple protocols (Shadowsocks/SS2022, Trojan, VMess, VLESS, WireGuard, Tor, TUIC, Hysteria2, ShadowQUIC, AnyTLS, SSH, Tailscale, Socks5), flexible routing rules, DNS anti-spoofing, and cross-platform support.

## Workspace Structure

This is a Rust workspace with six main crates:
- `clash-bin/` - Main binary executable
- `clash-lib/` - Core library containing all proxy logic
- `clash-doc/` - Documentation generation
- `clash-ffi/` - FFI bindings for mobile platforms (retained on `apple` branch)
- `clash-dns/` - DNS resolution components
- `clash-netstack/` - Network stack implementation

## Common Commands

### Build
```bash
cargo build                    # Debug build
cargo build --release          # Release build
cargo build --features plus    # Build with all features including Tor
```

### Testing
```bash
cargo test --all --all-features                    # Run all tests
CLASH_RS_CI=true cargo test --all --all-features  # Run tests in CI mode
make test-no-docker                                # Run tests without Docker
```

### Documentation
```bash
make docs                      # Generate documentation
cargo doc -p clash_doc --no-deps  # Generate config docs only
```

### Running
```bash
./target/debug/clash-rs -c config.yaml  # Run with config file
./target/debug/clash-rs -t               # Test configuration
./target/debug/clash-rs -h               # Show help
./target/debug/clash-rs -l logfile.log   # Additionally log to file
```

### Development Setup
```bash
# Install pre-commit hooks for code quality
pipx install pre-commit
pre-commit install

# Install required dependencies
# - cmake (3.29 or newer)
# - libclang (LLVM)
# - nasm (Windows only)
# - protoc (for geodata proto generation)
```

## Architecture

### Core Components

**clash_lib/src/app/** - Main application modules:
- `api/` - REST API handlers for web dashboard
- `dispatcher/` - Traffic routing and connection management
- `dns/` - DNS resolution with anti-spoofing
- `inbound/` - Inbound connection handling
- `outbound/` - Outbound proxy connections
- `router/` - Rule-based routing logic

**clash_lib/src/proxy/** - Protocol implementations:
- `shadowsocks/`, `trojan/`, `vmess/`, `vless/`, `socks/` - Core proxy protocols
- `hysteria2/`, `tuic/`, `shadowquic/` - QUIC-based protocols
- `anytls/` - AnyTLS protocol (inbound + outbound)
- `wg/` - WireGuard via boringtun
- `ssh/` - SSH tunneling
- `tailscale/` - Tailscale integration
- `tor/` - Tor onion routing
- `group/` - Proxy group types (selector, fallback, load balance)
- `transport/` - Underlying transports (TLS, WebSocket, gRPC, H2, ShadowTLS)
- `tun/`, `tproxy/`, `redir/` - Transparent proxy / TUN device support

**clash_lib/src/config/** - Configuration parsing and validation

### Key Design Patterns

- **Async/await**: Heavy use of Tokio for async networking
- **Trait-based**: Extensible proxy system using traits
- **Error handling**: Comprehensive error types with `thiserror`
- **Feature flags**: Conditional compilation for different protocols
- **Zero-copy**: Optimized data paths where possible
- **Workspace structure**: Uses Rust 2024 edition with resolver = "3"
- **Release optimization**: Configured for size optimization with LTO and strip

## Testing

Tests are located in `clash_lib/tests/` and include:
- `smoke_tests.rs` - Basic functionality tests
- `api_tests.rs` - API endpoint tests (run with `--all-features`; requires `shadowsocks` feature for SS proxies)
- Integration tests with Docker containers for various proxy protocols

Set `CLASH_RS_CI=true` environment variable when running tests to enable CI-specific behavior.

### QEMU guest tests

Use `qemu-test` to verify changes that depend on native TUN interfaces, routes, DNS, or driver installation in the affected Windows x64, Windows ARM64, or macOS x64 guest. Keep ClashRS probes and assertions in `tests/qemu/`; the shared `qemu-test` library handles guest access and lifecycle. For setup, platform commands, and expected results, see the [QEMU testing guide](.github/docs/qemu/README.md).

## Version Building

The version string is set at compile time via `CLASH_VERSION_OVERRIDE`:
- **Master branch builds**: `{cargo_version}-alpha+sha.{short_sha}` (e.g. `0.10.2-alpha+sha.abc1234`)
- **Tagged/release builds**: `{cargo_version}` (e.g. `0.10.2`)

The commit SHA is also emitted separately as `CLASH_GIT_SHA_SHORT` and exposed via the `/version` API endpoint as a `commit` field (present only when non-empty).

## Platform-Specific Notes

- **iOS/macOS**: Use `scripts/build_apple.sh` to build XCFramework
- **Windows**: TUN embeds Wintun on x86, x64, and ARM64 MSVC targets. Other Windows targets load `wintun.dll` through `tun-rs`.
- **Linux**: Enhanced with platform-specific UDP socket optimizations

## Feature Flags

Key features that can be enabled:
- `shadowsocks` - Shadowsocks/SS2022 protocol support
- `tuic` - TUIC protocol support
- `ssh` - SSH tunnel support
- `onion` - Tor support
- `shadowquic` - ShadowQUIC protocol support
- `wireguard` - WireGuard support via boringtun
- `tailscale` - Tailscale integration
- `tun` - TUN device / transparent proxy
- `tproxy` - Linux and Android TPROXY support
- `redir` - TCP redirect support
- `telemetry` - OpenTelemetry tracing
- `dashboard` - Embedded web dashboard (default on)
- `tokio-console` - Tokio console debugging
- `bench` - Benchmarking tools

## Configuration

The project uses YAML configuration files. Sample configs are in `clash/tests/data/config/`.

Main configuration sections:
- `port` - HTTP/SOCKS proxy port
- `dns` - DNS server settings
- `rules` - Traffic routing rules
- `proxies` - Outbound proxy definitions
- `proxy-groups` - Proxy group configurations

## Code Changes

- Before adding a function or type, search for one that already does the job, and extend it instead of adding a second version.
- When new code replaces old code, remove the old path in the same PR.
- Do not add code, options, or parameters that nothing uses yet.
- Give a type one `new`. When a function needs many parameters, or callers pass several `None`s or `bool`s, take an options struct.
- Do not add `.unwrap()` or `.expect()`, including in tests. Return a `Result` and use `?`. Input from configs, subscriptions, and the network must never cause a panic.
- Keep the PR to what was asked. Leave unrelated code alone.
- Keep comments short, and only explain what the code cannot show.
- Before opening a PR, read your own diff again for duplicated or unused code, then run `cargo +nightly fmt --all` and `cargo clippy --workspace --all-features --all-targets`.

## Comments

Keep comments concise (1–2 lines) and write them **only** when the code alone cannot convey the reason:

- **Write comments for "why"**:
  - Non-obvious invariants, concurrency/fairness constraints, or intentional tradeoffs that someone might accidentally "optimize away".
  - Magic numbers and tuned thresholds (e.g. timeouts, burst sizes, buffer limits) where the rationale isn't self-evident.
  - Workarounds for platform, protocol, or dependency quirks.
- **Do not write comments for "what"**:
  - Skip doc comments on private helpers when the name and body already make the behavior obvious.
  - Do not restate what the next few lines do or enumerate obvious consequences that follow directly from the code.
  - Keep wording general and technical; avoid tying comments to specific third-party apps or temporary debugging scenarios.

## Git Workflow

**Never commit or push directly to `master`** — always create a PR branch and open a pull request.
