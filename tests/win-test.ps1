# Windows acceptance tests for mesh sh (win-test.sh copies this to a Windows machine to run; starts three nodes r / b / e on that machine)
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Text.UTF8Encoding]::new($false)
Set-Location "$env:TEMP\meshtest"
$M = "$PWD\mesh.exe"
$pass = 0; $fail = 0
function ok($m) { Write-Output "  OK   $m"; $script:pass++ }
function ng($m) { Write-Output "  FAIL $m"; $script:fail++ }
function bytes($f) { if (Test-Path $f) { [IO.File]::ReadAllBytes("$PWD\$f") } else { @() } }
function hex($b) { ($b | ForEach-Object { $_.ToString('x2') }) -join '' }

$ps = foreach ($n in 'r', 'b', 'e') { Start-Process -FilePath $M -ArgumentList 'run', $n -PassThru -WindowStyle Hidden -WorkingDirectory $PWD }
Start-Sleep 3

Write-Output "== 1 Run commands (pipes, raw output)"
cmd /c "`"$M`" sh e b -- echo hello> o1.txt"; $c = $LASTEXITCODE
$h = hex (bytes o1.txt)
if ($h -eq '68656c6c6f0d0a' -and $c -eq 0) { ok "echo hello: byte-for-byte output (cmd CRLF), exit code 0" } else { ng "echo: $h exit code $c" }
cmd /c "`"$M`" sh e b -- exit 3 > nul"; $c = $LASTEXITCODE
if ($c -eq 3) { ok "exit code preserved (3)" } else { ng "exit code $c" }
cmd /c "`"$M`" sh e b -- echo 中文测试> o2.txt"
$h = hex (bytes o2.txt)
if ($h -eq 'e4b8ade69687e6b58be8af950d0a') { ok "Chinese: command and output both use UTF-8" } else { ng "Chinese: $h" }
cmd /c "echo abc| `"$M`" sh e b -- findstr x* > o3.txt"; $c = $LASTEXITCODE
$t = [Text.Encoding]::UTF8.GetString((bytes o3.txt))
if ($t -match 'abc' -and $c -eq 0) { ok "stdin forwarded to peer, command exits normally at EOF" } else { ng "stdin: [$t] $c" }
cmd /c "`"$M`" sh e b -- powershell -NoProfile -Command `"'x'*3000000`" > o4.txt"
$n = ((bytes o4.txt) | Where-Object { $_ -eq 120 }).Count
if ($n -eq 3000000) { ok "all 3MB of output received" } else { ng "large output: received only $n" }
cmd /c "`"$M`" sh e b -- whoami > o5.txt"
$t = ([Text.Encoding]::UTF8.GetString((bytes o5.txt))).Trim()
if ($t -eq (whoami)) { ok "runs as the daemon user ($t)" } else { ng "identity: [$t]" }

Write-Output "== 2 Interactive (ConPTY)"
cmd /c "(echo echo hi-%NUMBER_OF_PROCESSORS%-zz& echo exit 7) | `"$M`" sh e b > o6.txt"; $c = $LASTEXITCODE
$t = [Text.Encoding]::UTF8.GetString((bytes o6.txt))
if ($t -match "hi-$env:NUMBER_OF_PROCESSORS-zz" -and $c -eq 7) { ok "piped input to PowerShell (ConPTY): correct output, exit code 7" } else { ng "interactive: exit code $c, output [$($t.Substring(0, [Math]::Min(300, $t.Length)))]" }
if ($t.Contains([string][char]27 + "[")) { ok "interactive output contains VT sequences (ConPTY)" } else { ng "no VT sequences in interactive output" }

Write-Output "== 3 Rejection"
Copy-Item e\pass e.pass.good; Copy-Item e.pass.noshell e\pass -Force
cmd /c "`"$M`" sh e b -- echo x > nul 2> o7.txt"; $c = $LASTEXITCODE
$t = [Text.Encoding]::UTF8.GetString((bytes o7.txt))
if ($c -eq 255 -and $t -match 'does not cover this service') { ok "pass without sh rejected: $($t.Trim())" } else { ng "no sh in pass: $c [$t]" }
Copy-Item e.pass.good e\pass -Force

Write-Output "== 4 Terminate the entire process tree when the engineer disconnects"
$cli = Start-Process -FilePath $M -ArgumentList 'sh', 'e', 'b', '--', 'ping -n 300 127.0.0.1' -PassThru -WindowStyle Hidden
Start-Sleep 3
$before = @(Get-CimInstance Win32_Process -Filter "Name='PING.EXE'" | Where-Object { $_.CommandLine -match '300' }).Count
if ($before -ge 1) { ok "long-running command active (ping)" } else { ng "long-running command failed to start" }
Stop-Process -Id $cli.Id -Force
Start-Sleep 3
$after = @(Get-CimInstance Win32_Process -Filter "Name='PING.EXE'" | Where-Object { $_.CommandLine -match '300' }).Count
if ($after -eq 0) { ok "client is gone, remote ping and cmd both terminated" } else { ng "client is gone, $after ping processes remain"; Get-CimInstance Win32_Process -Filter "Name='PING.EXE'" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force } }

$ps | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
Write-Output "== Log (b)"
Get-Content b.log -Encoding UTF8 | Select-Object -Last 12
Write-Output "== result: passed $pass, failed $fail"
