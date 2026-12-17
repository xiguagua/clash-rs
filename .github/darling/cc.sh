#!/bin/sh
# darwin-cc / darwin-c++: cargo-zigbuild translates clang arguments for Zig.
# Zig enables UBSan by default, but rustc does not link its runtime.
tool=${0##*darwin-}
[ "$tool" = cc ] || tool=c++
# cargo-zigbuild runs rustc, and sccache cannot run inside its own server.
unset RUSTC_WRAPPER
exec cargo-zigbuild zig "$tool" -- -target x86_64-macos -fno-sanitize=undefined "$@"
