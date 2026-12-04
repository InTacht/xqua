# Install the xqua CLI on Windows. Run once:
#   irm https://github.com/InTacht/xqua/releases/latest/download/install.ps1 | iex
# Later updates are `xqua upgrade`. No account and no token.
#
# Source of truth. The release automation publishes this file with the archives;
# edit here, never in a published copy.
$ErrorActionPreference = "Stop"

# Where the releases live. The override exists for tests against a local
# fixture; the published releases are the default.
$releases = if ($env:XQUA_RELEASES_URL) { $env:XQUA_RELEASES_URL } else { "https://github.com/InTacht/xqua/releases" }
# The MSVC build, built on a Windows runner.
$triple = "x86_64-pc-windows-msvc"
$archive = "xqua-$triple.tar.gz"

# A pinned version names the release directory; otherwise the latest release
# serves the archive.
if ($env:XQUA_VERSION) {
  $pinned = $env:XQUA_VERSION.TrimStart("v")
  $base = "$releases/download/v$pinned"
} else {
  $base = "$releases/latest/download"
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) $archive
Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile "$tmp.sums"
Invoke-WebRequest -Uri "$base/$archive" -OutFile $tmp

$expected = (Get-Content "$tmp.sums" | Where-Object { $_ -match "\s\*?$([regex]::Escape($archive))$" } | ForEach-Object { ($_ -split '\s+')[0] } | Select-Object -First 1)
if (-not $expected) { Write-Error "SHA256SUMS has no checksum for $archive" }
$actual = (Get-FileHash -Algorithm SHA256 $tmp).Hash.ToLower()
if ($actual -ne $expected.ToLower()) {
  Write-Error "checksum mismatch for $archive`n  expected $($expected.ToLower())`n  got      $actual"
}

$dest = if ($env:XQUA_INSTALL_DIR) { $env:XQUA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "xqua\bin" }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
tar -xzf $tmp -C $dest
Write-Host "installed xqua $triple to $dest\xqua.exe"
Write-Host "Add $dest to PATH, then run: xqua --help"
