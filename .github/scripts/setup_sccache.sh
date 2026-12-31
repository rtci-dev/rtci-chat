#!/usr/bin/env bash
# Configure optional LAN sccache for non-tag self-hosted Rust/CMake builds.
#
# When CACHE_OFF=true or GITHUB_REF_TYPE=tag, always clear RUSTC_WRAPPER,
# CARGO_BUILD_RUSTC_WRAPPER, and CMAKE_*_COMPILER_LAUNCHER in GITHUB_ENV so
# release/FIPS builds stay hermetic even if a runner pre-sets them.
#
# Otherwise, on a self-hosted runner where `sccache` is on PATH and an
# SCCACHE_WEBDAV_ENDPOINT (runner env or VAR_SCCACHE_WEBDAV_ENDPOINT) is set
# and reachable, enable sccache. If the LAN cache server is unreachable (e.g.,
# on a remote VPS runner), log a notice and fail open so CI never breaks.
set -euo pipefail

: "${GITHUB_ENV:?}"

clear_wrappers() {
  {
    echo "RUSTC_WRAPPER="
    echo "CARGO_BUILD_RUSTC_WRAPPER="
    echo "CMAKE_C_COMPILER_LAUNCHER="
    echo "CMAKE_CXX_COMPILER_LAUNCHER="
  } >>"$GITHUB_ENV"
}

if [ "${CACHE_OFF:-}" = true ] || [ "${GITHUB_REF_TYPE:-}" = tag ]; then
  clear_wrappers
  echo "sccache: off (hermetic build)"
  exit 0
fi

endpoint="${SCCACHE_WEBDAV_ENDPOINT:-${VAR_SCCACHE_WEBDAV_ENDPOINT:-}}"
if [ "${RUNNER_ENVIRONMENT:-}" != self-hosted ] || [ -z "$endpoint" ]; then
  echo "sccache: off (${RUNNER_ENVIRONMENT:-unknown}, endpoint ${endpoint:+set}${endpoint:-unset})"
  exit 0
fi

if ! command -v sccache >/dev/null 2>&1; then
  echo "sccache: off (sccache not on PATH)"
  exit 0
fi

# Any HTTP status code (not 000) confirms TCP+HTTP reachability (WebDAV roots
# often reply 200, 204, 207, 401, 403, 404 or 405 to GET).
code=$(curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 4 "$endpoint" 2>/dev/null || true)
if [ -z "$code" ] || [ "$code" = 000 ]; then
  echo "::notice::sccache: WebDAV endpoint unreachable ($endpoint); building without sccache"
  clear_wrappers
  exit 0
fi

{
  echo "RUSTC_WRAPPER=sccache"
  echo "CARGO_BUILD_RUSTC_WRAPPER=sccache"
  echo "CMAKE_C_COMPILER_LAUNCHER=sccache"
  echo "CMAKE_CXX_COMPILER_LAUNCHER=sccache"
  echo "SCCACHE_WEBDAV_ENDPOINT=$endpoint"
  echo "CARGO_INCREMENTAL=0"
} >>"$GITHUB_ENV"
echo "sccache: enabled ($(sccache --version), endpoint $endpoint, HTTP $code)"
