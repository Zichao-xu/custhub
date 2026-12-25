# custhub join (Windows 7 and later, open PowerShell as administrator):
#   Win10 / 11:  irm https://github.com/__REPO__/releases/latest/download/custhub3-join.ps1 | iex
#   Win7 / 8:    iex (New-Object Net.WebClient).DownloadString('http://<IP:port of any reachable machine>/releases/latest/download/custhub3-join.ps1')  (Win7 cannot reach GitHub over HTTPS, fetch from a machine on the network)
# Fetch the release manifest, platform binary and seed (GitHub direct → ghfast → gh-proxy) → verify the binary against the manifest sha512 → custhub join --seed
#   Platforms: Win10 1809 and later use win-x64 / win-x86 (ARM64: win-x64 on Windows 11, win-x86 on Windows 10); older versions (Win7 / 8 / 8.1, Win10 without ConPTY) use win7-x64 / win7-x86 (patched module build)
# Use only PowerShell 2.0 syntax (bundled with Win7): no Invoke-WebRequest / Get-FileHash / ::new
# Environment variables: CUSTHUB_BASE download URL (default https://github.com/__REPO__/releases), CUSTHUB_JOIN_ARGS extra arguments for join
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'                    # Suppress the progress bar (produces lots of XML over ssh and slows downloads)
# Encode prompts as base64 of UTF-8: irm … | iex decodes the script as Latin-1, garbling literal Chinese text
function M($b) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)) }
# PowerShell 2.0 (bundled with Win7) crashes when printing Chinese on the UTF-8 code page (the window closes): switch only on 3.0 and later; custhub.exe switches and restores the code page itself
if ($PSVersionTable.PSVersion.Major -ge 3) { try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false } catch { } }
$repo = '__REPO__'
$base = 'https://github.com/__REPO__/releases'   # When fetched from http://IP:port, the serving machine has already replaced this line with its own URL
if ($env:CUSTHUB_BASE) { $base = $env:CUSTHUB_BASE }
$tls12 = $true
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { $tls12 = $false }   # TLS 1.2: unavailable in .NET 3.5
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw (M '6KaB566h55CG5ZGY5p2D6ZmQOiDlj7PplK4gUG93ZXJTaGVsbCDihpIg5Lul566h55CG5ZGY6Lqr5Lu96L+Q6KGMLCDlho3miafooYzkuIDmrKE=') }
$v = [Environment]::OSVersion.Version
$arch = 'x86'
$cpu = "$env:PROCESSOR_ARCHITECTURE $env:PROCESSOR_ARCHITEW6432"      # The second is set when a 32-bit PowerShell runs on a 64-bit system
if ($cpu -match 'AMD64' -or ($cpu -match 'ARM64' -and $v.Build -ge 22000)) { $arch = 'x64' }   # ARM: Windows 11 runs x64 programs, Windows 10 only x86
$plat = "win-$arch"
if ($v.Major -lt 10 -or $v.Build -lt 17763) { $plat = "win7-$arch" }   # No ConPTY: patched module build
$t = Join-Path $env:TEMP ("custhub-" + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory $t | Out-Null
function Fetch($url, $out) {
    $pre = @('')
    if ($url -like 'https://github.com/*') { $pre = @('', 'https://ghfast.top/', 'https://gh-proxy.com/') }
    foreach ($p in $pre) { try { (New-Object Net.WebClient).DownloadFile($p + $url, $out); return } catch { } }
    $m = (M '5LiL6L295LiN5LqG') + ' ' + $url
    if (-not $tls12) { $m = $m + ' ' + (M 'KFdpbjcg6KaB6KOFIC5ORVQgNC41IOS7peS4iuaJjeiDvei/niBHaXRIdWI6IOezu+e7n+WPquaciSAuTkVUIDMuNSDml7bkuIvovb3kvJrlpLHotKUp') }
    throw $m
}
try {
    Write-Host ((M 'Y3VzdGh1YiDmjqXlhaU6IOW5s+WPsA==') + ' ' + $plat)
    Fetch "$base/latest/download/custhub3.release" "$t\rel"
    $rel = Get-Content "$t\rel"
    $ver = ($rel | Where-Object { $_ -like 'version *' } | Select-Object -First 1).Substring(8)
    $line = $rel | Where-Object { $_ -like "file $plat *" } | Select-Object -First 1
    if (-not $ver -or -not $line) { throw ((M '5Y+R5biD5riF5Y2V6YeM5rKh5pyJ6L+Z5Liq5bmz5Y+w55qE56iL5bqPOg==') + ' ' + $plat) }
    Write-Host ('  ' + (M '5LiL6L2956iL5bqPLCDniYjmnKw=') + ' ' + $ver)
    Fetch "$base/download/v$ver/custhub3-$ver-$plat.exe" "$t\custhub.exe"
    Fetch "$base/latest/download/custhub3.seed" "$t\seed"
    $want = ($line -split ' ')[3]
    $sha = [Security.Cryptography.SHA512]::Create(); $fs = [IO.File]::OpenRead("$t\custhub.exe")
    try { $got = -join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }) } finally { $fs.Close() }
    if ($got -ne $want) { throw (M '56iL5bqP55qEIHNoYTUxMiDlkozlj5HluIPmuIXljZXlr7nkuI3kuIosIOS4jeijhQ==') }
    $extra = @()
    if ($env:CUSTHUB_JOIN_ARGS) { $extra = $env:CUSTHUB_JOIN_ARGS -split ' ' }
    if ($PSVersionTable.PSVersion.Major -ge 3) { & "$t\custhub.exe" join --seed "$t\seed" @extra }
    else {   # PowerShell 2.0 intercepts program output and decodes it again using the local code page (garbling Chinese): let the program write directly to the console
        $al = 'join --seed "' + $t + '\seed"'; foreach ($e in $extra) { $al = $al + ' ' + $e }
        Start-Process -FilePath "$t\custhub.exe" -ArgumentList $al -NoNewWindow -Wait
    }
} finally { if ($t) { Remove-Item -Recurse -Force $t -ErrorAction SilentlyContinue } }
