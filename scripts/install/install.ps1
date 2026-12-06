# Install the xqua CLI on Windows. Run once:
#   irm https://github.com/InTacht/xqua/releases/latest/download/install.ps1 | iex
# It adds the install directory to your user PATH; set XQUA_NO_MODIFY_PATH=1
# to skip that. Later updates are `xqua upgrade`. No account and no token.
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
# `latest` is always a production release; a preview installs only when
# pinned: $env:XQUA_VERSION = "0.2.0-rc.1"
if ($env:XQUA_VERSION) {
  $pinned = $env:XQUA_VERSION.TrimStart("v")
  $base = "$releases/download/v$pinned"
} else {
  $base = "$releases/latest/download"
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) $archive
# A missing release stops the install with a plain message. It throws rather
# than exits: under `irm | iex` the script runs in the caller's session, and
# `exit` would close that PowerShell window.
function Get-ReleaseFile($uri, $out) {
  try {
    Invoke-WebRequest -Uri $uri -OutFile $out
  } catch {
    throw "xqua install: could not download $uri`nNo xqua release may be published yet, or the network is unreachable.`nBuild from source instead: https://github.com/InTacht/xqua#install"
  }
}

Get-ReleaseFile "$base/SHA256SUMS" "$tmp.sums"
Get-ReleaseFile "$base/$archive" $tmp

$expected = (Get-Content "$tmp.sums" | Where-Object { $_ -match "\s\*?$([regex]::Escape($archive))$" } | ForEach-Object { ($_ -split '\s+')[0] } | Select-Object -First 1)
if (-not $expected) { Write-Error "SHA256SUMS has no checksum for $archive" }
$actual = (Get-FileHash -Algorithm SHA256 $tmp).Hash.ToLower()
if ($actual -ne $expected.ToLower()) {
  Write-Error "checksum mismatch for $archive`n  expected $($expected.ToLower())`n  got      $actual"
}

$dest = if ($env:XQUA_INSTALL_DIR) { $env:XQUA_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "xqua\bin" }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$dest = (Resolve-Path -LiteralPath $dest).Path
# Only the binary goes on PATH; the archive's LICENSE and
# THIRD_PARTY_NOTICES.md stay in the archive.
tar -xzf $tmp -C $dest xqua.exe
Write-Host "installed xqua $triple to $dest\xqua.exe"

# True when the `;`-separated $list already names $dir. Entries compare
# case-insensitively, expanded, and without a trailing backslash.
function Test-XquaPathEntry($list, $dir) {
  $want = $dir.TrimEnd('\')
  foreach ($entry in ([string]$list -split ';')) {
    if (-not $entry) { continue }
    if ([Environment]::ExpandEnvironmentVariables($entry).TrimEnd('\') -ieq $want) { return $true }
  }
  return $false
}

# Put $dest on the user PATH, for new windows, and on this session's PATH,
# so `xqua` runs right away. XQUA_NO_MODIFY_PATH=1 leaves PATH alone.
# Under `irm | iex` this runs in the caller's session, so it ends by falling
# through, never by `exit` or a top-level `return`.
if ($env:XQUA_NO_MODIFY_PATH -eq "1") {
  if (-not (Test-XquaPathEntry $env:Path $dest)) {
    Write-Host "Add $dest to PATH, then run: xqua --help"
  } else {
    Write-Host "run: xqua --help"
  }
} else {
  # The raw registry value keeps entries such as %USERPROFILE%\bin
  # unexpanded. [Environment]::GetEnvironmentVariable('Path', 'User') returns
  # them expanded, and writing that back would freeze them.
  $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("Environment")
  try {
    $raw = [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if (Test-XquaPathEntry $raw $dest) {
      Write-Host "$dest is already on your user PATH"
    } else {
      $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
      if ($raw) { $kind = $key.GetValueKind("Path") }
      $updated = if ($raw) { $raw.TrimEnd(';') + ";" + $dest } else { $dest }
      $key.SetValue("Path", $updated, $kind)
      Write-Host "added $dest to your user PATH"
      # Tell running programs, Explorer included, that the environment
      # changed, so windows opened from now on see the new PATH. A failure
      # here only delays that until the next sign-in.
      try {
        if (-not ("XquaInstall.Native" -as [type])) {
          Add-Type -Namespace XquaInstall -Name Native -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint msg, UIntPtr wParam, string lParam, uint flags, uint timeout, out UIntPtr result);'
        }
        $result = [UIntPtr]::Zero
        [XquaInstall.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, "Environment", 2, 5000, [ref]$result) | Out-Null
      } catch {
        Write-Host "new terminals see the new PATH after you sign out and back in"
      }
    }
  } finally {
    $key.Close()
  }
  if (-not (Test-XquaPathEntry $env:Path $dest)) {
    $env:Path = ([string]$env:Path).TrimEnd(';') + ";" + $dest
  }
  Write-Host "run: xqua --help"
}
