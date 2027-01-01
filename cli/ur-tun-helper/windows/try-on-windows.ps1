# Tries ur's tunnel helper on a real Windows, for what no test elsewhere can show (INTEGRATION.md, TUN-11 and TUN-13):
#
#   0  Windows takes each of the helper's calls, and refuses what the tests elsewhere have it refuse
#   1  ur installs the helper, through Windows' permission window
#   2  the helper opens a tunnel for a program without an administrator's rights, and all of it is gone afterwards
#   3  that person may start the service and change nothing, and another account can't call it
#   4  it takes the computer's internet traffic, IPv6 too, with the ways round it, and gives it back
#   5  whichever side is killed, all of it goes
#   6  the network goes away and comes back while the tunnel is up, and nothing leaves beside it meanwhile
#   7  how fast packets go through
#   8  if you say yes: the computer sleeps while the tunnel is up
#   9  ur removes the helper, and nothing is left
#
# It lies in one folder with ur.exe, ur-tun-helper.exe, wintun.dll, try.exe and real.exe. Open PowerShell as yourself, not as
# administrator, go to that folder, and run:
#
#   powershell -ExecutionPolicy Bypass -File .\try-on-windows.ps1
#
# Windows asks for permission three times: to install, for a second window that does what only an administrator may, and to
# remove. In 4 to 6 the computer's internet traffic goes into the tunnel, mostly for half a minute and never for more than
# three. Every program that takes it lets it go by itself, whatever happens, and the helper then takes all of it off. The
# last step takes everything off again, also when you press Ctrl-C. After a crash in the middle, the same command with -Undo
# behind it does that alone.
#
# -Unattended is for a computer that nobody sits at, a test's own, from an administrator's terminal: the person is then an
# account that the script makes and removes, and no window comes. Without ur.exe the helper installs itself. -Network ipv4
# or ipv6 says what the network has to have, so that a run on the wrong one fails.
param([switch]$Unattended, [switch]$Undo, [string]$Network = "", [string]$Administrator = "")

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$folder = Join-Path $env:ProgramFiles "URnetwork Tunnel Helper"
# the person's account where the script makes one, and another's
$account = "ur-tun-try"
$otherAccount = "ur-tun-try-2"
$passwords = @{}
$script:result = "passed"

function Test-Elevated {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  return ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function No([string]$what) {
  Write-Host "  NO   $what"
  $script:result = "FAILED"
}

function Yes([string]$what) { Write-Host "  yes  $what" }

function New-TryPassword { return "Aa1!" + [Guid]::NewGuid().ToString("N") }

function Remove-TryAccount([string]$name) {
  $user = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
  if (-not $user) { return }
  Get-ScheduledTask -TaskName "$name.*" -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
  $kept = Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue | Where-Object { $_.SID -eq $user.SID.Value }
  Remove-LocalUser -Name $name
  if ($kept) { $kept | Remove-CimInstance -ErrorAction SilentlyContinue }
}

# Makes an account with no rights over the computer, and lets it write what it says into the shared folder.
function New-TryAccount([string]$name) {
  Remove-TryAccount $name
  $passwords[$name] = New-TryPassword
  $secret = ConvertTo-SecureString $passwords[$name] -AsPlainText -Force
  New-LocalUser -Name $name -Password $secret -Description "ur's tunnel helper is being tried" | Out-Null
  Add-LocalGroupMember -SID "S-1-5-32-545" -Member $name
  # Performance Log Users: of the groups without rights over the computer, the one whose tasks may run with nobody signed in
  Add-LocalGroupMember -SID "S-1-5-32-559" -Member $name
  icacls $shared /grant "${name}:(OI)(CI)M" | Out-Null
  return (Get-LocalUser -Name $name).SID.Value
}

# Runs try.exe as an account the script made, with no administrator's rights, by the task scheduler, which needs nobody at
# the screen. Answers the file it writes to.
function Start-AsTryAccount([string]$as, [string]$arguments) {
  $name = "$as." + [Guid]::NewGuid().ToString("N").Substring(0, 8)
  $output = Join-Path $shared "$name.txt"
  $command = "/d /c `"`"$shared\try.exe`" $arguments > `"$output`" 2>&1 & echo done>>`"$output.done`"`""
  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument $command
  $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User $as -Password $passwords[$as] -RunLevel Limited | Out-Null
  Start-ScheduledTask -TaskName $name
  return $output
}

# What only an administrator may do in between, each by its name and nothing else.
function Invoke-AsAdministrator([string]$what) {
  switch ($what) {
    "kill-helper" { Get-Process ur-tun-helper -ErrorAction SilentlyContinue | Stop-Process -Force }
    "real" {
      $env:UR_TUN_HELPER_REAL = "1"
      cmd.exe /d /c "`"$here\real.exe`" -test.run TestRealWindows -test.v 2>&1"
    }
    "network-off" {
      $up = Get-NetAdapter -Physical | Where-Object Status -eq "Up"
      Set-Content (Join-Path $shared "off") $up.Name
      $up | Disable-NetAdapter -Confirm:$false
    }
    "network-on" {
      # those alone that this script turned off
      $off = Join-Path $shared "off"
      if (Test-Path $off) {
        Get-Content $off | ForEach-Object { Enable-NetAdapter -Name $_ -Confirm:$false }
        Remove-Item $off
      }
    }
    "other" {
      New-TryAccount $otherAccount | Out-Null
      $output = Start-AsTryAccount $otherAccount "other $personSid"
      Wait-Done $output 60
      Get-Content $output -ErrorAction SilentlyContinue
      Remove-TryAccount $otherAccount
    }
    "undo" {
      Invoke-AsAdministrator "network-on"
      Remove-TryAccount $account
      Remove-TryAccount $otherAccount
      Get-Service "ur-tun-helper-*" | ForEach-Object {
        sc.exe delete $_.Name | Out-Null
        Stop-Service $_ -Force -ErrorAction SilentlyContinue
      }
      Get-Process ur-tun-helper -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
      Start-Sleep 1
      if (Test-Path $folder) { Remove-Item -Recurse -Force $folder }
    }
  }
}

function Wait-Done([string]$output, [int]$seconds) {
  for ($i = 0; $i -lt $seconds * 5 -and -not (Test-Path "$output.done"); $i++) { Start-Sleep -Milliseconds 200 }
}

# The second window: it does what the first one asks for, by name, until that ends.
if ($Administrator) {
  $shared, $personSid = $Administrator -split "\|"
  Set-Content (Join-Path $shared "ready") "yes"
  while ($true) {
    $ask = Join-Path $shared "ask"
    if (Test-Path $ask) {
      $what = (Get-Content $ask -Raw).Trim()
      Remove-Item $ask
      if ($what -eq "end") { exit }
      $said = ""
      try { $said = Invoke-AsAdministrator $what | Out-String } catch { $said = "  NO   ${what}: $_" }
      Set-Content (Join-Path $shared "said") $said
    }
    Start-Sleep -Milliseconds 100
  }
}

function Ask-Administrator([string]$what) {
  if ($Unattended) { return (Invoke-AsAdministrator $what | Out-String) }
  $said = Join-Path $shared "said"
  Remove-Item $said -ErrorAction SilentlyContinue
  Set-Content (Join-Path $shared "ask.new") $what
  Move-Item (Join-Path $shared "ask.new") (Join-Path $shared "ask")
  for ($i = 0; $i -lt 900 -and -not (Test-Path $said); $i++) { Start-Sleep -Milliseconds 200 }
  Start-Sleep -Milliseconds 100
  return (Get-Content $said -Raw)
}

# Starts try.exe as the person, and answers the file it writes to.
function Start-Try([string]$arguments) {
  if ($Unattended) { return (Start-AsTryAccount $account $arguments) }
  $output = Join-Path $shared ([Guid]::NewGuid().ToString("N") + ".txt")
  $command = "/d /c `"`"$here\try.exe`" $arguments > `"$output`" 2>&1 & echo done>>`"$output.done`"`""
  Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList $command -WindowStyle Hidden
  return $output
}

function Show([string]$output, [int]$seconds) {
  Wait-Done $output $seconds
  $said = [string](Get-Content $output -Raw -ErrorAction SilentlyContinue)
  Write-Host $said.TrimEnd()
  if (-not (Test-Path "$output.done")) { No "it didn't end in $seconds seconds" }
  elseif ($said -match "(?m)^  NO " -or $said -notmatch "(?m)^  yes |the helper ended") { $script:result = "FAILED" }
}

function Invoke-Try([string]$arguments, [int]$seconds = 120) { Show (Start-Try $arguments) $seconds }

# Waits until try.exe holds the internet traffic.
function Wait-Holding([string]$output) {
  for ($i = 0; $i -lt 300; $i++) {
    $said = Get-Content $output -Raw -ErrorAction SilentlyContinue
    if ($said -match "holding") { return $true }
    if (Test-Path "$output.done") { break }
    Start-Sleep -Milliseconds 200
  }
  No "the tunnel didn't come up: $said"
  return $false
}

function Test-Gone([string]$what) {
  & (Join-Path $here "try.exe") left
  if ($LASTEXITCODE -eq 0) { Yes $what } else { No $what }
}

function Get-Pid {
  $running = Get-CimInstance Win32_Service -Filter "Name='ur-tun-helper-$personSid'"
  return $running.ProcessId
}

$shared = Join-Path $env:PUBLIC "ur-tun-try"
if ($Undo) {
  if (-not (Test-Elevated)) {
    Start-Process "$PSHOME\powershell.exe" -Verb RunAs -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Undo"
  } else { Invoke-AsAdministrator "undo" }
  exit
}
if ($Unattended -ne (Test-Elevated)) {
  if ($Unattended) { Write-Host "-Unattended takes an administrator's terminal." }
  else { Write-Host "Run it as yourself, not as administrator: Windows asks for the steps that need it." }
  exit 1
}
if (Get-Service "ur-tun-helper-*" -ErrorAction SilentlyContinue) {
  Write-Host "ur tun's helper is installed on this computer already, so this would take it away: ur tun helper remove first."
  exit 1
}

Remove-Item -Recurse -Force $shared -ErrorAction SilentlyContinue
New-Item -ItemType Directory $shared | Out-Null
Copy-Item (Join-Path $here "try.exe") $shared
$ur = Join-Path $here "ur.exe"
$hasUr = Test-Path $ur
$helper = Join-Path $here "ur-tun-helper.exe"
try {
  $personSid = (& (Join-Path $here "try.exe") sid)
  if ($Unattended) {
    $personSid = New-TryAccount $account
  } else {
    Write-Host "Windows asks for permission now, for a second window that does what only an administrator may"
    Start-Process "$PSHOME\powershell.exe" -Verb RunAs -WindowStyle Minimized -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Administrator `"$shared|$personSid`""
    for ($i = 0; $i -lt 300 -and -not (Test-Path (Join-Path $shared "ready")); $i++) { Start-Sleep -Milliseconds 200 }
  }

  $began = Get-Date
  Write-Host "`n0  The helper's own calls, one by one, on an adapter of its own"
  $said = [string](Ask-Administrator "real")
  Write-Host $said.TrimEnd()
  if ($said -match "--- FAIL" -or $said -notmatch "--- PASS") { $script:result = "FAILED" }

  Write-Host "`n1  Installing"
  & $helper install $personSid --dry-run | ForEach-Object { Write-Host "     it $_" }
  if ($hasUr -and -not $Unattended) {
    Write-Host "  ur asks as it will ask people: answer y, and then Yes in Windows' window"
    & $ur tun helper install
    if ($LASTEXITCODE -ne 0) { throw "ur didn't install the helper" }
    & $ur tun helper
    & $ur doctor --dry-run 2>&1 | Select-String "tun's helper" | ForEach-Object { Write-Host "    $_" }
  } elseif ($Unattended) {
    & $helper install $personSid
    if ($LASTEXITCODE -ne 0) { throw ("the helper wasn't installed: it answered 0x{0:x}" -f $LASTEXITCODE) }
  } else {
    $installing = Start-Process $helper -Verb RunAs -Wait -PassThru -ArgumentList "install $personSid"
    if ($installing.ExitCode -ne 0) { throw ("the helper wasn't installed: it answered 0x{0:x}" -f $installing.ExitCode) }
  }
  if (Get-Service "ur-tun-helper-$personSid" -ErrorAction SilentlyContinue) { Yes "the service is there" } else { throw "nothing was installed" }

  Write-Host "`n2  A tunnel for a test range, 100.127.255.0/24"
  Invoke-Try "tunnel"

  Write-Host "`n3  Who may do what"
  Invoke-Try "rights"
  $said = [string](Ask-Administrator "other")
  Write-Host $said.TrimEnd()
  if ($said -notmatch "  yes " -or $said -match "  NO ") { $script:result = "FAILED" }

  Write-Host "`n4  The computer's internet traffic goes into the tunnel now, for a few seconds"
  Invoke-Try "internet $Network"
  Test-Gone "all of it is off"

  Write-Host "`n5  Again, for a few seconds each: either side killed"
  $output = Start-Try "hold"
  if (Wait-Holding $output) {
    Get-Process try | Stop-Process -Force
    Test-Gone "the program that had the tunnel was killed, and the helper took everything off"
  }
  $output = Start-Try "hold"
  if (Wait-Holding $output) {
    $killed = Get-Pid
    Ask-Administrator "kill-helper" | Out-Null
    Show $output 30
    Test-Gone "the helper was killed, and the next one, which Windows started by itself, took off what it had left"
    $next = Get-Pid
    if ($next -and $next -ne $killed) { Yes "that one runs, and ends by itself" } else { No "Windows started no other helper" }
  }

  Write-Host "`n6  The network goes away for a few seconds and comes back, while the tunnel is up"
  $back = Join-Path $shared "back"
  $output = Start-Try "again $back"
  if (Wait-Holding $output) {
    Ask-Administrator "network-off" | Out-Null
    Start-Sleep 5
    Ask-Administrator "network-on" | Out-Null
    Set-Content $back "yes"
    Show $output 180
    Test-Gone "all of it is off"
  }

  Write-Host "`n7  How fast packets go through"
  Invoke-Try "speed"

  if (-not $Unattended) {
    Write-Host "`n8  The computer sleeps while the tunnel is up. Try it? [y/N] " -NoNewline
    if ((Read-Host) -eq "y") {
      Remove-Item $back -ErrorAction SilentlyContinue
      $output = Start-Try "again $back"
      if (Wait-Holding $output) {
        Write-Host "   Now: put it to sleep, wait 20 seconds, wake it, and press Enter" -NoNewline
        Read-Host | Out-Null
        Set-Content $back "yes"
        Show $output 180
        Test-Gone "all of it is off"
      }
    }
  }

  $torn = Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-DNS-Client"; Id = 1023; StartTime = $began } -ErrorAction SilentlyContinue
  if ($torn) { No "Windows read the rule for names before it was whole, $(@($torn).Count) times (its event 1023)" }
  else { Yes "Windows never read a rule for names that wasn't whole" }

  Write-Host "`nThe helper's log, which has no address, name or interface in it:"
  Get-ChildItem $folder -Filter "*.log" | ForEach-Object { Get-Content $_.FullName }

  Write-Host "`n9  Removing"
  if ($hasUr -and -not $Unattended) { & $ur tun helper remove --yes }
  elseif ($Unattended) { & $helper remove $personSid }
  else { Start-Process $helper -Verb RunAs -Wait -ArgumentList "remove $personSid" }
  if ((Test-Path $folder) -or (Get-Service "ur-tun-helper-*" -ErrorAction SilentlyContinue)) { No "something of it is left" }
  else { Yes "nothing of it is left" }
} catch {
  No "$_"
} finally {
  if ($Unattended) { Invoke-AsAdministrator "undo" }
  else {
    if ((Test-Path $folder) -or (Get-Service "ur-tun-helper-*" -ErrorAction SilentlyContinue)) { Ask-Administrator "undo" | Out-Null }
    Set-Content (Join-Path $shared "ask") "end"
    Start-Sleep 1
  }
  Remove-Item -Recurse -Force $shared -ErrorAction SilentlyContinue
}
Write-Host "`nIt $script:result. Please send back everything above."
if ($script:result -ne "passed") { exit 1 }
