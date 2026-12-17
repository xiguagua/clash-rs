#!/bin/sh
# rustc and netstack-lwip ask xcrun where the SDK is. Fail on anything else, so
# that callers use their defaults.
case "$*" in
  *--show-sdk-path*) echo /opt/darling/libexec/darling ;;
  *) exit 1 ;;
esac
