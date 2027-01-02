#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

# Setup helper for the InTacht/xqua GitHub Action on Linux and macOS runners.
# Subcommands:
#   setup.sh resolve
#   setup.sh install

SEMVER_NUM='(0|[1-9][0-9]*)'
SEMVER_ID='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
SEMVER_RE="^${SEMVER_NUM}\\.${SEMVER_NUM}\\.${SEMVER_NUM}(-${SEMVER_ID}(\\.${SEMVER_ID})*)?$"
LOOPBACK_RE='^http://127\.0\.0\.1:[0-9]+(/[A-Za-z0-9._/-]*)?$'
SHA256_RE='^[0-9a-f]{64}$'

DEFAULT_API_URL='https://api.github.com'
DEFAULT_RELEASES_URL='https://github.com/InTacht/xqua/releases'
NEED_GLIBC='2.35'

TMP_DIR=''
STAGED_BIN=''

cleanup() {
  if [ -n "$STAGED_BIN" ] && [ -e "$STAGED_BIN" ]; then
    rm -f "$STAGED_BIN" 2>/dev/null || true
  fi
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR" 2>/dev/null || true
  fi
}
trap cleanup EXIT

die() {
  printf 'setup-xqua: %s\n' "$*" >&2
  exit 1
}

reject_newlines() {
  local label="$1"
  local value="$2"
  if [[ "$value" == *$'\n'* || "$value" == *$'\r'* ]]; then
    die "$label must not contain CR or LF characters"
  fi
}

validate_semver() {
  local label="$1"
  local value="$2"
  reject_newlines "$label" "$value"
  if ! [[ "$value" =~ $SEMVER_RE ]]; then
    die "$label '$value' is not a valid SemVer 2.0.0 version (without build metadata)"
  fi
}

validate_token() {
  local token="$1"
  if [ -z "$token" ]; then
    return 0
  fi
  reject_newlines "token" "$token"
  # Reject control chars, whitespace, non-ASCII, double quotes, and backslashes
  # so curl -K - header directives cannot be injected.
  local printable_re='^[!-~]+$'
  if ! [[ "$token" =~ $printable_re ]]; then
    die "token contains disallowed whitespace or control characters"
  fi
  if [[ "$token" == *'"'* || "$token" == *'\'* ]]; then
    die "token contains disallowed quote or backslash characters"
  fi
}

# Sets NORMALIZED_URL and URL_IS_LOOPBACK (1 for loopback test HTTP, 0 for HTTPS).
validate_origin_url() {
  local name="$1"
  local raw="$2"
  local official="$3"

  reject_newlines "$name" "$raw"
  if [ -z "$raw" ]; then
    die "$name must not be empty"
  fi

  if [ "$raw" = "$official" ] || [ "$raw" = "${official}/" ]; then
    NORMALIZED_URL="$official"
    URL_IS_LOOPBACK=0
    return 0
  fi

  if [[ "$raw" =~ $LOOPBACK_RE ]]; then
    NORMALIZED_URL="${raw%/}"
    URL_IS_LOOPBACK=1
    return 0
  fi

  die "$name '$raw' is not allowed (expected $official or http://127.0.0.1:<port>...)"
}

check_linux_glibc() {
  local have_glibc
  have_glibc="$( (getconf GNU_LIBC_VERSION 2>/dev/null || true) | awk '{ print $2 }' )"
  if [ -z "$have_glibc" ]; then
    die "Linux binaries require glibc ${NEED_GLIBC}+, but this system reports no glibc version (musl is unsupported)"
  fi
  if ! printf '%s %s\n' "$have_glibc" "$NEED_GLIBC" | awk '{
    if ($1 !~ /^[0-9]+\.[0-9]+/) exit 1
    split($1, have, "."); split($2, need, ".")
    exit !(have[1] + 0 > need[1] + 0 || (have[1] + 0 == need[1] + 0 && have[2] + 0 >= need[2] + 0))
  }'; then
    die "Linux binaries require glibc ${NEED_GLIBC}+; this system has glibc ${have_glibc}"
  fi
}

check_no_symlink_chain() {
  local target="$1"
  reject_newlines "install-dir" "$target"
  if [ -z "$target" ] || [[ "$target" != /* ]]; then
    die "install-dir must be an absolute path: '$target'"
  fi

  local cur="${target%/}"
  [ -n "$cur" ] || cur="/"

  if [ -L "$cur" ]; then
    die "install-dir must not be a symlink: '$cur'"
  fi
  if [ -e "$cur" ] && [ ! -d "$cur" ]; then
    die "install-dir exists and is not a directory: '$cur'"
  fi

  while [ "$cur" != "/" ] && [ -n "$cur" ]; do
    if [ -L "$cur" ]; then
      die "install-dir parent path must not be a symlink: '$cur'"
    fi
    local parent
    parent="$(dirname "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    cur="$parent"
  done
}

is_valid_binary() {
  local path="$1"
  [ ! -L "$path" ] && [ -f "$path" ] && [ -s "$path" ]
}

write_github_output() {
  local key="$1"
  local value="$2"
  [ -n "${GITHUB_OUTPUT:-}" ] || die "GITHUB_OUTPUT is not set"
  reject_newlines "output '$key'" "$value"
  printf '%s=%s\n' "$key" "$value" >> "$GITHUB_OUTPUT"
}

append_github_path() {
  local dir="$1"
  [ -n "${GITHUB_PATH:-}" ] || die "GITHUB_PATH is not set"
  reject_newlines "GITHUB_PATH entry" "$dir"
  printf '%s\n' "$dir" >> "$GITHUB_PATH"
}

validate_remote_cache() {
  local mode="$1"
  if [ "$mode" != "off" ] && [ "$mode" != "gha" ]; then
    die "invalid remote-cache input '${mode}' (expected 'off' or 'gha')"
  fi
}

configure_remote_cache() {
  local mode="$1"
  validate_remote_cache "$mode"
  if [ "$mode" = "gha" ]; then
    [ -n "${GITHUB_ENV:-}" ] || die "GITHUB_ENV is not set"
    printf 'XQUA_REMOTE_URL=gha://default\n' >> "$GITHUB_ENV"
  fi
}

sha256_of() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print $1 }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{ print $NF }'
  else
    die "no SHA-256 tool found (expected sha256sum, shasum, or openssl)"
  fi
}

parse_tag_name_json() {
  local file="$1"
  if command -v jq >/dev/null 2>&1; then
    jq -er 'if (.tag_name | type) == "string" and (.tag_name | length) > 0 then .tag_name else error("missing tag_name") end' "$file"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
doc = json.load(sys.stdin)
if not isinstance(doc, dict):
    raise SystemExit(1)
tag = doc.get("tag_name")
if not isinstance(tag, str) or not tag:
    raise SystemExit(1)
print(tag)
' < "$file"
  else
    die "neither jq nor python3 is available to parse GitHub API JSON"
  fi
}

make_tmp_dir() {
  local parent="${RUNNER_TEMP:-/tmp}"
  [ -d "$parent" ] || die "temp directory does not exist: '$parent'"
  TMP_DIR="$(mktemp -d "${parent%/}/xqua-setup.XXXXXX")"
}

resolve_latest_version() {
  local api_url="$1"
  local is_loopback="$2"
  local token="$3"

  make_tmp_dir
  local body_file="${TMP_DIR}/latest.json"
  local url="${api_url}/repos/InTacht/xqua/releases/latest"

  local -a proto_args=()
  local -a retry_args=(--retry 3 --retry-delay 2)
  if [ "$is_loopback" -eq 1 ]; then
    proto_args=(--proto '=http' --proto-redir '=http')
    if [ "${XQUA_TEST_NO_RETRY:-}" = "1" ] && [[ "$url" == http://127.0.0.1:* ]]; then
      retry_args=(--retry 0)
    fi
  else
    proto_args=(--proto '=https' --proto-redir '=https' --tlsv1.2)
  fi

  local http_code
  local curl_status=0
  if [ -n "$token" ]; then
    # Pass Authorization through curl -K - stdin so the token never appears in ps argv.
    # Never pass --location-trusted so curl strips Authorization on any redirect.
    http_code="$(
      printf 'header = "Authorization: Bearer %s"\n' "$token" | \
        curl "${proto_args[@]}" \
          --silent --show-error --location \
          --connect-timeout 15 --max-time 120 \
          "${retry_args[@]}" \
          -H 'Accept: application/vnd.github+json' \
          -H 'X-GitHub-Api-Version: 2022-11-28' \
          -H 'User-Agent: InTacht-xqua-action' \
          -K - \
          --output "$body_file" \
          --write-out '%{http_code}' \
          "$url"
    )" || curl_status=$?
  else
    http_code="$(
      curl "${proto_args[@]}" \
        --silent --show-error --location \
        --connect-timeout 15 --max-time 120 \
        "${retry_args[@]}" \
        -H 'Accept: application/vnd.github+json' \
        -H 'X-GitHub-Api-Version: 2022-11-28' \
        -H 'User-Agent: InTacht-xqua-action' \
        --output "$body_file" \
        --write-out '%{http_code}' \
        "$url"
    )" || curl_status=$?
  fi

  if [ "$curl_status" -ne 0 ]; then
    die "failed to query latest release from ${url} (curl exit ${curl_status})"
  fi

  if [ "$http_code" = "403" ] || [ "$http_code" = "429" ]; then
    die "GitHub API returned HTTP ${http_code} for ${url}; pass a GitHub token via the 'token' input or pin an explicit 'version'"
  fi
  if [ "$http_code" != "200" ]; then
    die "GitHub API returned HTTP ${http_code} for ${url}"
  fi

  local tag_name
  if ! tag_name="$(parse_tag_name_json "$body_file" 2>/dev/null)"; then
    die "GitHub API response from ${url} had malformed JSON or missing tag_name"
  fi
  reject_newlines "API tag_name" "$tag_name"

  local resolved="${tag_name#v}"
  validate_semver "resolved tag_name" "$resolved"
  RESOLVED_LATEST="$resolved"
}

download_release_file() {
  local url="$1"
  local is_loopback="$2"
  local dest="$3"

  local -a proto_args=()
  local -a retry_args=(--retry 3 --retry-delay 2)
  if [ "$is_loopback" -eq 1 ]; then
    proto_args=(--proto '=http' --proto-redir '=http')
    if [ "${XQUA_TEST_NO_RETRY:-}" = "1" ] && [[ "$url" == http://127.0.0.1:* ]]; then
      retry_args=(--retry 0)
    fi
  else
    proto_args=(--proto '=https' --proto-redir '=https' --tlsv1.2)
  fi

  local http_code
  local curl_status=0
  http_code="$(
    curl "${proto_args[@]}" \
      --silent --show-error --location \
      --connect-timeout 15 --max-time 120 \
      "${retry_args[@]}" \
      -H 'User-Agent: InTacht-xqua-action' \
      --output "$dest" \
      --write-out '%{http_code}' \
      "$url"
  )" || curl_status=$?

  if [ "$curl_status" -ne 0 ]; then
    die "failed to download ${url} (curl exit ${curl_status})"
  fi
  if [ "$http_code" != "200" ]; then
    die "download of ${url} failed with HTTP ${http_code}"
  fi
}

# Copies $src to $dir/$name through a rename, so a reader sees the old file or
# the new one, never a part of it.
place_binary() {
  local label="$1"
  local src="$2"
  local dir="$3"
  local name="$4"
  local dest="${dir}/${name}"

  mkdir -p "$dir"
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    die "${label} is not a real directory: '${dir}'"
  fi
  if [ ! -L "$dest" ] && [ -d "$dest" ]; then
    die "refusing to overwrite directory at '${dest}'"
  fi

  STAGED_BIN="${dir}/.${name}.tmp.$$"
  rm -f "$STAGED_BIN"
  cp -P "$src" "$STAGED_BIN"
  chmod 0755 "$STAGED_BIN"
  # Atomic rename replaces any regular file or symlink at $dest without
  # following the symlink.
  mv -f "$STAGED_BIN" "$dest"
  STAGED_BIN=''

  if ! is_valid_binary "$dest"; then
    die "installed binary failed post-install validation at '${dest}'"
  fi
}

# PATH is part of xqua's linker key, so the PATH entry must not contain the
# version. RUNNER_TEMP belongs to one runner and is emptied for every job; a
# tool cache can be shared by runners that need different versions.
# The copy is made on every call: a file already there is never trusted.
add_binary_to_path() {
  local bin_path="$1"
  local bin_name="$2"
  local parent="${RUNNER_TEMP:-${RUNNER_TOOL_CACHE:-}}"
  [[ "$parent" == /* ]] || die "RUNNER_TEMP must be an absolute path: '${parent}'"

  local path_dir="${parent%/}/xqua-bin"
  place_binary "PATH directory" "$bin_path" "$path_dir" "$bin_name"
  append_github_path "$path_dir"
}

phase_resolve() {
  local raw_version="${INPUT_VERSION-latest}"
  local raw_cache="${INPUT_CACHE-true}"
  local raw_remote_cache="${INPUT_REMOTE_CACHE-off}"
  local raw_token="${INPUT_TOKEN:-}"
  local runner_os="${RUNNER_OS:-}"
  local runner_arch="${RUNNER_ARCH:-}"

  if [ "$raw_cache" != "true" ] && [ "$raw_cache" != "false" ]; then
    die "invalid cache input '${raw_cache}' (expected 'true' or 'false')"
  fi

  validate_remote_cache "$raw_remote_cache"

  reject_newlines "version" "$raw_version"
  if [ -z "$raw_version" ]; then
    die "version input must not be empty"
  fi

  validate_token "$raw_token"

  local api_raw="${XQUA_API_URL:-$DEFAULT_API_URL}"
  validate_origin_url "XQUA_API_URL" "$api_raw" "$DEFAULT_API_URL"
  local api_url="$NORMALIZED_URL"
  local api_is_loopback="$URL_IS_LOOPBACK"

  local releases_raw="${XQUA_RELEASES_URL:-$DEFAULT_RELEASES_URL}"
  validate_origin_url "XQUA_RELEASES_URL" "$releases_raw" "$DEFAULT_RELEASES_URL"

  local triple bin_name
  case "${runner_os}:${runner_arch}" in
    Linux:X64)
      triple='x86_64-unknown-linux-gnu'
      bin_name='xqua'
      ;;
    Linux:ARM64)
      triple='aarch64-unknown-linux-gnu'
      bin_name='xqua'
      ;;
    macOS:ARM64)
      triple='aarch64-apple-darwin'
      bin_name='xqua'
      ;;
    macOS:X64)
      die "macOS x86_64 (Intel) is not supported; Apple Silicon (arm64) is required"
      ;;
    *)
      die "unsupported runner platform (${runner_os:-unset}/${runner_arch:-unset})"
      ;;
  esac

  if [ "$runner_os" = "Linux" ]; then
    check_linux_glibc
  fi

  local version
  if [ "$raw_version" = "latest" ]; then
    RESOLVED_LATEST=''
    resolve_latest_version "$api_url" "$api_is_loopback" "$raw_token"
    version="$RESOLVED_LATEST"
  else
    version="${raw_version#v}"
    validate_semver "version" "$version"
  fi

  local base_dir
  if [ -n "${RUNNER_TOOL_CACHE:-}" ]; then
    base_dir="${RUNNER_TOOL_CACHE%/}"
  elif [ -n "${RUNNER_TEMP:-}" ]; then
    base_dir="${RUNNER_TEMP%/}"
  else
    die "neither RUNNER_TOOL_CACHE nor RUNNER_TEMP is set"
  fi

  local install_dir="${base_dir}/xqua/${version}/${runner_arch}/bin"
  local bin_path="${install_dir}/${bin_name}"

  check_no_symlink_chain "$install_dir"

  local local_hit='false'
  if is_valid_binary "$bin_path"; then
    local_hit='true'
  fi

  write_github_output "version" "$version"
  write_github_output "triple" "$triple"
  write_github_output "bin-name" "$bin_name"
  write_github_output "install-dir" "$install_dir"
  write_github_output "bin-path" "$bin_path"
  write_github_output "local-hit" "$local_hit"
}

phase_install() {
  local version="${RESOLVED_VERSION:-}"
  local triple="${TARGET_TRIPLE:-}"
  local bin_name="${BIN_NAME:-}"
  local install_dir="${INSTALL_DIR:-}"
  local bin_path="${BIN_PATH:-}"
  local local_hit="${LOCAL_HIT:-false}"
  local cache_hit="${CACHE_HIT:-false}"
  local raw_remote_cache="${INPUT_REMOTE_CACHE-off}"

  validate_remote_cache "$raw_remote_cache"
  validate_semver "RESOLVED_VERSION" "$version"
  case "$triple" in
    x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu | aarch64-apple-darwin) ;;
    *) die "unsupported TARGET_TRIPLE '${triple}'" ;;
  esac
  if [ "$bin_name" != "xqua" ]; then
    die "unexpected BIN_NAME '${bin_name}'"
  fi

  local releases_raw="${XQUA_RELEASES_URL:-$DEFAULT_RELEASES_URL}"
  validate_origin_url "XQUA_RELEASES_URL" "$releases_raw" "$DEFAULT_RELEASES_URL"
  local releases_url="$NORMALIZED_URL"
  local releases_is_loopback="$URL_IS_LOOPBACK"

  check_no_symlink_chain "$install_dir"
  if [ "$bin_path" != "${install_dir}/${bin_name}" ]; then
    die "BIN_PATH '${bin_path}' does not match INSTALL_DIR/BIN_NAME"
  fi

  if [ "$local_hit" = "true" ] || [ "$cache_hit" = "true" ]; then
    if is_valid_binary "$bin_path"; then
      chmod +x "$bin_path"
      add_binary_to_path "$bin_path" "$bin_name"
      configure_remote_cache "$raw_remote_cache"
      write_github_output "cache-hit" "true"
      return 0
    fi
    printf 'setup-xqua: cached binary missing, symlinked, or empty at %s; downloading fresh verified archive\n' "$bin_path" >&2
  fi

  make_tmp_dir

  local archive="xqua-${triple}.tar.gz"
  local base_url="${releases_url}/download/v${version}"
  local sums_file="${TMP_DIR}/SHA256SUMS"
  local archive_file="${TMP_DIR}/${archive}"

  download_release_file "${base_url}/SHA256SUMS" "$releases_is_loopback" "$sums_file"

  local match_count=0
  local matched_hash=''
  local line col1 col2 extra
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -n "$line" ] || continue
    col1=''
    col2=''
    extra=''
    read -r col1 col2 extra <<< "$line" || true
    if [ -n "$col1" ] && [ -z "$extra" ] && { [ "$col2" = "$archive" ] || [ "$col2" = "*${archive}" ]; }; then
      match_count=$((match_count + 1))
      matched_hash="$col1"
    fi
  done < "$sums_file"

  if [ "$match_count" -eq 0 ]; then
    die "SHA256SUMS has no entry for ${archive}"
  fi
  if [ "$match_count" -gt 1 ]; then
    die "SHA256SUMS has duplicate entries for ${archive}"
  fi

  local expected
  expected="$(printf '%s' "$matched_hash" | tr '[:upper:]' '[:lower:]')"
  if ! [[ "$expected" =~ $SHA256_RE ]]; then
    die "SHA256SUMS entry for ${archive} is not a 64-character hex SHA-256 digest"
  fi

  download_release_file "${base_url}/${archive}" "$releases_is_loopback" "$archive_file"

  local actual
  actual="$(sha256_of "$archive_file" | tr '[:upper:]' '[:lower:]')"
  if ! [[ "$actual" =~ $SHA256_RE ]]; then
    die "computed SHA-256 digest is invalid for ${archive}"
  fi
  if [ "$actual" != "$expected" ]; then
    die "SHA-256 checksum mismatch for ${archive} (expected ${expected}, got ${actual})"
  fi

  local extract_dir="${TMP_DIR}/extract"
  mkdir -p "$extract_dir"
  if ! tar --no-same-owner -xzf "$archive_file" -C "$extract_dir" "$bin_name"; then
    die "failed to extract ${bin_name} from ${archive}"
  fi

  local extracted="${extract_dir}/${bin_name}"
  if ! is_valid_binary "$extracted"; then
    die "extracted ${bin_name} is missing, a symlink, or empty"
  fi

  check_no_symlink_chain "$install_dir"
  place_binary "install-dir" "$extracted" "$install_dir" "$bin_name"
  add_binary_to_path "$bin_path" "$bin_name"
  configure_remote_cache "$raw_remote_cache"
  write_github_output "cache-hit" "false"
}

main() {
  local phase="${1:-}"
  case "$phase" in
    resolve) phase_resolve ;;
    install) phase_install ;;
    *) die "usage: setup.sh <resolve|install>" ;;
  esac
}

main "$@"
