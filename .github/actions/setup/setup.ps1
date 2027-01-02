[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('resolve', 'install')]
    [string]$Phase
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$script:SemVerRegex = '\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?\z'
$script:LoopbackRegex = '\Ahttp://127\.0\.0\.1:[0-9]+(/[A-Za-z0-9._/-]*)?\z'
$script:Sha256Regex = '\A[0-9a-f]{64}\z'
$script:TokenPrintableRegex = '\A[\x21-\x7E]+\z'

$script:DefaultApiUrl = 'https://api.github.com'
$script:DefaultReleasesUrl = 'https://github.com/InTacht/xqua/releases'

function Fail-Setup {
    param([Parameter(Mandatory = $true)][string]$Message)
    [Console]::Error.WriteLine("setup-xqua: $Message")
    exit 1
}

function Assert-NoNewlines {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value
    )
    if ($Value -match '[\r\n\0]') {
        Fail-Setup "$Label must not contain CR, LF, or NUL characters"
    }
}

function Assert-SemVer {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value
    )
    Assert-NoNewlines -Label $Label -Value $Value
    if (-not ($Value -cmatch $script:SemVerRegex)) {
        Fail-Setup "$Label '$Value' is not a valid SemVer 2.0.0 version (without build metadata)"
    }
}

function Assert-ValidToken {
    param([AllowNull()][AllowEmptyString()][string]$Token)
    if ([string]::IsNullOrEmpty($Token)) {
        return
    }
    Assert-NoNewlines -Label 'token' -Value $Token
    if (-not ($Token -cmatch $script:TokenPrintableRegex)) {
        Fail-Setup 'token contains disallowed whitespace or control characters'
    }
    if ($Token.Contains('"') -or $Token.Contains('\')) {
        Fail-Setup 'token contains disallowed quote or backslash characters'
    }
}

function Resolve-AllowedOrigin {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Raw,
        [Parameter(Mandatory = $true)][string]$Official
    )
    Assert-NoNewlines -Label $Name -Value $Raw
    if ([string]::IsNullOrEmpty($Raw)) {
        Fail-Setup "$Name must not be empty"
    }
    if ($Raw -ceq $Official -or $Raw -ceq "$Official/") {
        return @{
            Url        = $Official
            IsLoopback = $false
        }
    }
    if ($Raw -cmatch $script:LoopbackRegex) {
        return @{
            Url        = $Raw.TrimEnd('/')
            IsLoopback = $true
        }
    }
    Fail-Setup "$Name '$Raw' is not allowed (expected $Official or http://127.0.0.1:<port>...)"
}

function Assert-NoReparsePointChain {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$TargetDir)
    Assert-NoNewlines -Label 'install-dir' -Value $TargetDir
    if ([string]::IsNullOrEmpty($TargetDir) -or -not [System.IO.Path]::IsPathRooted($TargetDir)) {
        Fail-Setup "install-dir must be an absolute path: '$TargetDir'"
    }

    $root = [System.IO.Path]::GetPathRoot($TargetDir)
    $cur = $TargetDir.TrimEnd('\', '/')
    if ([string]::IsNullOrEmpty($cur) -or $cur -ieq $root.TrimEnd('\', '/')) {
        $cur = $root
    }

    $targetItem = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
    if ($null -ne $targetItem) {
        if (($targetItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Fail-Setup "install-dir must not be a symlink or reparse point: '$cur'"
        }
        if (-not $targetItem.PSIsContainer) {
            Fail-Setup "install-dir exists and is not a directory: '$cur'"
        }
    }

    while (-not [string]::IsNullOrEmpty($cur)) {
        $item = Get-Item -LiteralPath $cur -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Fail-Setup "install-dir parent path must not be a symlink or reparse point: '$cur'"
            }
        }
        if ($cur -ieq $root.TrimEnd('\', '/') -or $cur -ieq $root) {
            break
        }
        $parent = Split-Path -Path $cur -Parent
        if ([string]::IsNullOrEmpty($parent) -or $parent -ceq $cur) {
            break
        }
        $cur = $parent
    }
}

function Test-ValidBinary {
    param([Parameter(Mandatory = $true)][string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) {
        return $false
    }
    if ($item.PSIsContainer) {
        return $false
    }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        return $false
    }
    return ($item.Length -gt 0)
}

function Write-GitHubOutput {
    param(
        [Parameter(Mandatory = $true)][string]$Key,
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Value
    )
    if ([string]::IsNullOrEmpty($env:GITHUB_OUTPUT)) {
        Fail-Setup 'GITHUB_OUTPUT is not set'
    }
    Assert-NoNewlines -Label "output '$Key'" -Value $Value
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::AppendAllText($env:GITHUB_OUTPUT, "$Key=$Value`n", $utf8NoBom)
}

function Add-GitHubPath {
    param([Parameter(Mandatory = $true)][string]$Dir)
    if ([string]::IsNullOrEmpty($env:GITHUB_PATH)) {
        Fail-Setup 'GITHUB_PATH is not set'
    }
    Assert-NoNewlines -Label 'GITHUB_PATH entry' -Value $Dir
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::AppendAllText($env:GITHUB_PATH, "$Dir`n", $utf8NoBom)
}

function Assert-RemoteCache {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Mode)
    if ($Mode -cne 'off' -and $Mode -cne 'gha') {
        Fail-Setup "invalid remote-cache input '$Mode' (expected 'off' or 'gha')"
    }
}

function Set-RemoteCacheEnv {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Mode)
    Assert-RemoteCache -Mode $Mode
    if ($Mode -ceq 'gha') {
        if ([string]::IsNullOrEmpty($env:GITHUB_ENV)) {
            Fail-Setup 'GITHUB_ENV is not set'
        }
        $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
        [System.IO.File]::AppendAllText($env:GITHUB_ENV, "XQUA_REMOTE_URL=gha://default`n", $utf8NoBom)
    }
}

# Copies $Source to $Dir\$Name through a rename, so a reader sees the old file
# or the new one, never a part of it.
function Install-Binary {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$Dir,
        [Parameter(Mandatory = $true)][string]$Name
    )
    $dest = Join-Path $Dir $Name

    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
    $dirItem = Get-Item -LiteralPath $Dir -Force
    if (-not $dirItem.PSIsContainer -or (($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        Fail-Setup "$Label is not a real directory: '$Dir'"
    }
    $existing = Get-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        $isReparse = (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
        if ($existing.PSIsContainer -and -not $isReparse) {
            Fail-Setup "refusing to overwrite directory at '$dest'"
        }
        if ($isReparse) {
            # Remove the symlink/reparse point entry itself without touching its target.
            Remove-Item -LiteralPath $dest -Force
        }
    }

    $staged = Join-Path $Dir (".$Name.tmp.$PID")
    try {
        Copy-Item -LiteralPath $Source -Destination $staged -Force
        try {
            [System.IO.File]::Move($staged, $dest, $true)
        } catch {
            # Windows refuses to overwrite a running executable, but it can be
            # renamed: the running process keeps the old file.
            $aside = Join-Path $Dir (".$Name.old." + [System.Guid]::NewGuid().ToString('N'))
            try {
                [System.IO.File]::Move($dest, $aside)
            } catch {
                Fail-Setup "cannot replace '$dest'; stop the process that uses it (for example 'xqua daemon stop'): $($_.Exception.Message)"
            }
            try {
                [System.IO.File]::Move($staged, $dest)
            } catch {
                [System.IO.File]::Move($aside, $dest)
                throw
            }
        }
    } finally {
        if (Test-Path -LiteralPath $staged) {
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not (Test-ValidBinary -Path $dest)) {
        Fail-Setup "installed binary failed post-install validation at '$dest'"
    }
}

# PATH is part of xqua's linker key, so the PATH entry must not contain the
# version. RUNNER_TEMP belongs to one runner and is emptied for every job; a
# tool cache can be shared by runners that need different versions.
# The copy is made on every call: a file already there is never trusted.
function Add-BinaryToPath {
    param(
        [Parameter(Mandatory = $true)][string]$BinPath,
        [Parameter(Mandatory = $true)][string]$BinName
    )
    $parent = if (-not [string]::IsNullOrEmpty($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { $env:RUNNER_TOOL_CACHE }
    if ([string]::IsNullOrEmpty($parent) -or -not [System.IO.Path]::IsPathRooted($parent)) {
        Fail-Setup "RUNNER_TEMP must be an absolute path: '$parent'"
    }

    $pathDir = Join-Path $parent.TrimEnd('\', '/') 'xqua-bin'
    Install-Binary -Label 'PATH directory' -Source $BinPath -Dir $pathDir -Name $BinName
    Add-GitHubPath -Dir $pathDir
}

function Invoke-BoundedHttpGet {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][bool]$IsLoopback,
        [AllowNull()][string]$OutFile = $null,
        [AllowNull()][string]$Token = $null,
        [bool]$IsGitHubApi = $false
    )

    $maxAttempts = 3
    $maxRedirects = 5
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(120)

    try {
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            $currentUri = [Uri]$Url
            $statusCode = 0
            $bodyText = $null
            $retryable = $false

            try {
                for ($hop = 0; $hop -le $maxRedirects; $hop++) {
                    if ($IsLoopback) {
                        if ($currentUri.Scheme -cne 'http') {
                            Fail-Setup "refused non-HTTP redirect in loopback mode to '$currentUri'"
                        }
                    } else {
                        if ($currentUri.Scheme -cne 'https') {
                            Fail-Setup "refused non-HTTPS redirect to '$currentUri'"
                        }
                    }

                    $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $currentUri)
                    $request.Headers.TryAddWithoutValidation('User-Agent', 'InTacht-xqua-action') | Out-Null
                    if ($IsGitHubApi) {
                        $request.Headers.TryAddWithoutValidation('Accept', 'application/vnd.github+json') | Out-Null
                        $request.Headers.TryAddWithoutValidation('X-GitHub-Api-Version', '2022-11-28') | Out-Null
                        # Send Authorization only on the initial API hop, never on redirects.
                        if ($hop -eq 0 -and -not [string]::IsNullOrEmpty($Token)) {
                            $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $Token)
                        }
                    }

                    $response = $client.SendAsync($request, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                    try {
                        $statusCode = [int]$response.StatusCode
                        if ($statusCode -in 301, 302, 303, 307, 308) {
                            if ($hop -eq $maxRedirects) {
                                Fail-Setup "too many redirects while fetching '$Url'"
                            }
                            $location = $response.Headers.Location
                            if ($null -eq $location) {
                                Fail-Setup "redirect HTTP $statusCode missing Location header for '$currentUri'"
                            }
                            if (-not $location.IsAbsoluteUri) {
                                $currentUri = [Uri]::new($currentUri, $location)
                            } else {
                                $currentUri = $location
                            }
                            continue
                        }

                        if ($statusCode -eq 200) {
                            if (-not [string]::IsNullOrEmpty($OutFile)) {
                                $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                                try {
                                    $fileStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                                    try {
                                        $stream.CopyTo($fileStream)
                                    } finally {
                                        $fileStream.Dispose()
                                    }
                                } finally {
                                    $stream.Dispose()
                                }
                                return $null
                            } else {
                                $bodyText = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                                return $bodyText
                            }
                        }

                        if ($statusCode -eq 408 -or $statusCode -eq 429 -or ($statusCode -ge 500 -and $statusCode -le 599)) {
                            $retryable = $true
                        }
                        break
                    } finally {
                        $response.Dispose()
                        $request.Dispose()
                    }
                }
            } catch [System.Net.Http.HttpRequestException], [System.Threading.Tasks.TaskCanceledException] {
                if ($attempt -lt $maxAttempts) {
                    Start-Sleep -Seconds 2
                    continue
                }
                Fail-Setup "HTTP request failed for '$Url': $($_.Exception.Message)"
            }

            if ($retryable -and $attempt -lt $maxAttempts) {
                Start-Sleep -Seconds 2
                continue
            }

            if ($IsGitHubApi -and ($statusCode -eq 403 -or $statusCode -eq 429)) {
                Fail-Setup "GitHub API returned HTTP $statusCode for '$Url'; pass a GitHub token via the 'token' input or pin an explicit 'version'"
            }
            Fail-Setup "HTTP request to '$Url' failed with HTTP $statusCode"
        }
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
}

function Invoke-ResolvePhase {
    $rawVersion = if ($null -ne $env:INPUT_VERSION) { $env:INPUT_VERSION } else { 'latest' }
    $rawCache = if ($null -ne $env:INPUT_CACHE) { $env:INPUT_CACHE } else { 'true' }
    $rawRemoteCache = if ($null -ne $env:INPUT_REMOTE_CACHE) { $env:INPUT_REMOTE_CACHE } else { 'off' }
    $rawToken = if ($null -ne $env:INPUT_TOKEN) { $env:INPUT_TOKEN } else { '' }
    $runnerOs = if ($null -ne $env:RUNNER_OS) { $env:RUNNER_OS } else { '' }
    $runnerArch = if ($null -ne $env:RUNNER_ARCH) { $env:RUNNER_ARCH } else { '' }

    if ($rawCache -cne 'true' -and $rawCache -cne 'false') {
        Fail-Setup "invalid cache input '$rawCache' (expected 'true' or 'false')"
    }

    Assert-RemoteCache -Mode $rawRemoteCache

    Assert-NoNewlines -Label 'version' -Value $rawVersion
    if ([string]::IsNullOrEmpty($rawVersion)) {
        Fail-Setup 'version input must not be empty'
    }

    Assert-ValidToken -Token $rawToken

    $apiRaw = if ([string]::IsNullOrEmpty($env:XQUA_API_URL)) { $script:DefaultApiUrl } else { $env:XQUA_API_URL }
    $apiOrigin = Resolve-AllowedOrigin -Name 'XQUA_API_URL' -Raw $apiRaw -Official $script:DefaultApiUrl

    $releasesRaw = if ([string]::IsNullOrEmpty($env:XQUA_RELEASES_URL)) { $script:DefaultReleasesUrl } else { $env:XQUA_RELEASES_URL }
    $null = Resolve-AllowedOrigin -Name 'XQUA_RELEASES_URL' -Raw $releasesRaw -Official $script:DefaultReleasesUrl

    if ($runnerOs -cne 'Windows' -or $runnerArch -cne 'X64') {
        $osDisplay = if ([string]::IsNullOrEmpty($runnerOs)) { 'unset' } else { $runnerOs }
        $archDisplay = if ([string]::IsNullOrEmpty($runnerArch)) { 'unset' } else { $runnerArch }
        Fail-Setup "unsupported runner platform ($osDisplay/$archDisplay)"
    }

    $triple = 'x86_64-pc-windows-msvc'
    $binName = 'xqua.exe'

    $version = ''
    if ($rawVersion -ceq 'latest') {
        $latestUrl = "$($apiOrigin.Url)/repos/InTacht/xqua/releases/latest"
        $jsonText = Invoke-BoundedHttpGet -Url $latestUrl -IsLoopback $apiOrigin.IsLoopback -Token $rawToken -IsGitHubApi $true
        $parsed = $null
        try {
            $parsed = $jsonText | ConvertFrom-Json
        } catch {
            Fail-Setup "GitHub API response from '$latestUrl' had malformed JSON"
        }
        if ($null -eq $parsed -or $parsed -is [array] -or $parsed -is [string] -or $parsed -is [ValueType]) {
            Fail-Setup "GitHub API response from '$latestUrl' is not a JSON object"
        }
        $tagNameProp = $parsed.PSObject.Properties['tag_name']
        if ($null -eq $tagNameProp -or -not ($tagNameProp.Value -is [string]) -or [string]::IsNullOrEmpty($tagNameProp.Value)) {
            Fail-Setup "GitHub API response from '$latestUrl' is missing string tag_name"
        }
        $tagName = [string]$tagNameProp.Value
        Assert-NoNewlines -Label 'API tag_name' -Value $tagName
        $version = if ($tagName.StartsWith('v', [System.StringComparison]::Ordinal)) { $tagName.Substring(1) } else { $tagName }
        Assert-SemVer -Label 'resolved tag_name' -Value $version
    } else {
        $version = if ($rawVersion.StartsWith('v', [System.StringComparison]::Ordinal)) { $rawVersion.Substring(1) } else { $rawVersion }
        Assert-SemVer -Label 'version' -Value $version
    }

    $baseDir = if (-not [string]::IsNullOrEmpty($env:RUNNER_TOOL_CACHE)) {
        $env:RUNNER_TOOL_CACHE.TrimEnd('\', '/')
    } elseif (-not [string]::IsNullOrEmpty($env:RUNNER_TEMP)) {
        $env:RUNNER_TEMP.TrimEnd('\', '/')
    } else {
        Fail-Setup 'neither RUNNER_TOOL_CACHE nor RUNNER_TEMP is set'
    }

    $installDir = Join-Path (Join-Path (Join-Path (Join-Path $baseDir 'xqua') $version) $runnerArch) 'bin'
    $binPath = Join-Path $installDir $binName

    Assert-NoReparsePointChain -TargetDir $installDir

    $localHit = if (Test-ValidBinary -Path $binPath) { 'true' } else { 'false' }

    Write-GitHubOutput -Key 'version' -Value $version
    Write-GitHubOutput -Key 'triple' -Value $triple
    Write-GitHubOutput -Key 'bin-name' -Value $binName
    Write-GitHubOutput -Key 'install-dir' -Value $installDir
    Write-GitHubOutput -Key 'bin-path' -Value $binPath
    Write-GitHubOutput -Key 'local-hit' -Value $localHit
}

function Invoke-InstallPhase {
    $version = if ($null -ne $env:RESOLVED_VERSION) { $env:RESOLVED_VERSION } else { '' }
    $triple = if ($null -ne $env:TARGET_TRIPLE) { $env:TARGET_TRIPLE } else { '' }
    $binName = if ($null -ne $env:BIN_NAME) { $env:BIN_NAME } else { '' }
    $installDir = if ($null -ne $env:INSTALL_DIR) { $env:INSTALL_DIR } else { '' }
    $binPath = if ($null -ne $env:BIN_PATH) { $env:BIN_PATH } else { '' }
    $localHit = if ($null -ne $env:LOCAL_HIT) { $env:LOCAL_HIT } else { 'false' }
    $cacheHit = if ($null -ne $env:CACHE_HIT) { $env:CACHE_HIT } else { 'false' }
    $rawRemoteCache = if ($null -ne $env:INPUT_REMOTE_CACHE) { $env:INPUT_REMOTE_CACHE } else { 'off' }

    Assert-RemoteCache -Mode $rawRemoteCache
    Assert-SemVer -Label 'RESOLVED_VERSION' -Value $version
    if ($triple -cne 'x86_64-pc-windows-msvc') {
        Fail-Setup "unsupported TARGET_TRIPLE '$triple'"
    }
    if ($binName -cne 'xqua.exe') {
        Fail-Setup "unexpected BIN_NAME '$binName'"
    }

    $releasesRaw = if ([string]::IsNullOrEmpty($env:XQUA_RELEASES_URL)) { $script:DefaultReleasesUrl } else { $env:XQUA_RELEASES_URL }
    $releasesOrigin = Resolve-AllowedOrigin -Name 'XQUA_RELEASES_URL' -Raw $releasesRaw -Official $script:DefaultReleasesUrl

    Assert-NoReparsePointChain -TargetDir $installDir
    $expectedBinPath = Join-Path $installDir $binName
    if ($binPath -cne $expectedBinPath) {
        Fail-Setup "BIN_PATH '$binPath' does not match INSTALL_DIR/BIN_NAME"
    }

    if ($localHit -ceq 'true' -or $cacheHit -ceq 'true') {
        if (Test-ValidBinary -Path $binPath) {
            Add-BinaryToPath -BinPath $binPath -BinName $binName
            Set-RemoteCacheEnv -Mode $rawRemoteCache
            Write-GitHubOutput -Key 'cache-hit' -Value 'true'
            return
        }
        [Console]::Error.WriteLine("setup-xqua: cached binary missing, symlinked, or empty at $binPath; downloading fresh verified archive")
    }

    $tempParent = if (-not [string]::IsNullOrEmpty($env:RUNNER_TEMP)) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
    if (-not (Test-Path -LiteralPath $tempParent)) {
        Fail-Setup "temp directory does not exist: '$tempParent'"
    }
    $tmpDir = Join-Path $tempParent ("xqua-setup-" + [System.Guid]::NewGuid().ToString('N'))

    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $archive = "xqua-$triple.tar.gz"
        $baseUrl = "$($releasesOrigin.Url)/download/v$version"
        $sumsFile = Join-Path $tmpDir 'SHA256SUMS'
        $archiveFile = Join-Path $tmpDir $archive

        $null = Invoke-BoundedHttpGet -Url "$baseUrl/SHA256SUMS" -IsLoopback $releasesOrigin.IsLoopback -OutFile $sumsFile

        $matchedHashes = [System.Collections.Generic.List[string]]::new()
        foreach ($rawLine in [System.IO.File]::ReadLines($sumsFile)) {
            $line = $rawLine.TrimEnd("`r").Trim()
            if ([string]::IsNullOrEmpty($line)) {
                continue
            }
            $parts = $line -split '\s+'
            if ($parts.Length -eq 2 -and ($parts[1] -ceq $archive -or $parts[1] -ceq "*$archive")) {
                $matchedHashes.Add($parts[0])
            }
        }

        if ($matchedHashes.Count -eq 0) {
            Fail-Setup "SHA256SUMS has no entry for $archive"
        }
        if ($matchedHashes.Count -gt 1) {
            Fail-Setup "SHA256SUMS has duplicate entries for $archive"
        }

        $expected = $matchedHashes[0].ToLowerInvariant()
        if (-not ($expected -cmatch $script:Sha256Regex)) {
            Fail-Setup "SHA256SUMS entry for $archive is not a 64-character hex SHA-256 digest"
        }

        $null = Invoke-BoundedHttpGet -Url "$baseUrl/$archive" -IsLoopback $releasesOrigin.IsLoopback -OutFile $archiveFile

        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archiveFile).Hash.ToLowerInvariant()
        if ($actual -cne $expected) {
            Fail-Setup "SHA-256 checksum mismatch for $archive (expected $expected, got $actual)"
        }

        $extractDir = Join-Path $tmpDir 'extract'
        New-Item -ItemType Directory -Path $extractDir -Force | Out-Null

        $tarExe = 'tar'
        if ($IsWindows -and -not [string]::IsNullOrEmpty($env:SystemRoot)) {
            $sysTar = Join-Path $env:SystemRoot 'System32\tar.exe'
            if (Test-Path -LiteralPath $sysTar) {
                $tarExe = $sysTar
            }
        }
        & $tarExe -xzf $archiveFile -C $extractDir $binName
        if ($LASTEXITCODE -ne 0) {
            Fail-Setup "tar extraction of $binName from $archive failed with exit code $LASTEXITCODE"
        }

        $extracted = Join-Path $extractDir $binName
        if (-not (Test-ValidBinary -Path $extracted)) {
            Fail-Setup "extracted $binName is missing, a reparse point, or empty"
        }

        Assert-NoReparsePointChain -TargetDir $installDir
        Install-Binary -Label 'install-dir' -Source $extracted -Dir $installDir -Name $binName
        Add-BinaryToPath -BinPath $binPath -BinName $binName
        Set-RemoteCacheEnv -Mode $rawRemoteCache
        Write-GitHubOutput -Key 'cache-hit' -Value 'false'
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

try {
    switch ($Phase) {
        'resolve' { Invoke-ResolvePhase }
        'install' { Invoke-InstallPhase }
    }
} catch {
    Fail-Setup $_.Exception.Message
}
