# IT-BB Agent installer for Windows (served by the IT-BB server at /install.ps1).
#
# In PowerShell opened as administrator:
#   & ([scriptblock]::Create((irm __SERVER__/install.ps1))) -Token 'ENROLLMENT_TOKEN'
#
# Installs the agent to "C:\Program Files\IT-BB Agent", registers this device with the
# token, asks whether the agent should start at login, adds a Start menu shortcut and
# starts the agent in the tray. Run it again with a new token to re-install.
#
# Options:  -Startup yes | no   answer the start-at-login question in advance
#
# The program is downloaded by PowerShell, not by the browser, so Windows does not mark
# it as "downloaded from the internet" and SmartScreen does not show "Windows protected
# your PC". The file is checked against the SHA-256 checksum published by the server.
param(
    [string]$Token = "",
    [ValidateSet("ask", "yes", "no")][string]$Startup = "ask"
)

$Server = __SERVER_PS__
$Sha256 = __SHA256_PS__

function Write-Fail([string]$msg) { Write-Host "ERROR: $msg" -ForegroundColor Red }

# Everything is inside a function so the whole script is downloaded before anything runs,
# and a failure only ends the function (never closes the PowerShell window).
function Install-ItbbAgent {
    $dir = Join-Path $env:ProgramFiles "IT-BB Agent"
    $exe = Join-Path $dir "IT-BB-Agent.exe"

    $me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Fail "Open PowerShell as administrator (right-click Start > Terminal (Admin)) and run the command again."
        return
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $tmp = Join-Path $env:TEMP "IT-BB-Agent-download.exe"
    Write-Host "Downloading the IT-BB Agent from $Server ..."
    try {
        $ProgressPreference = "SilentlyContinue"            # the progress bar makes the download very slow
        Invoke-WebRequest -Uri "$Server/download/agent/windows" -OutFile $tmp -UseBasicParsing
    } catch {
        Write-Fail "download failed: $($_.Exception.Message)"
        return
    }
    if ($Sha256) {
        $got = (Get-FileHash -Path $tmp -Algorithm SHA256).Hash.ToLower()
        if ($got -ne $Sha256) {
            Remove-Item $tmp -Force -ErrorAction SilentlyContinue
            Write-Fail "the download is damaged (checksum does not match). Please try again."
            return
        }
    }

    # stop a running copy so the file can be replaced
    Get-Process -Name "IT-BB-Agent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    try { Move-Item -Path $tmp -Destination $exe -Force -ErrorAction Stop }
    catch { Write-Fail "could not write $exe : $($_.Exception.Message)"; return }
    Write-Host "Installed to $dir"

    if ($Token) {
        $p = Start-Process -FilePath $exe -ArgumentList @("--register", $Server, $Token) -Wait -PassThru
        if ($p.ExitCode -ne 0) {
            Write-Fail "registration failed. Is the token still valid? Create a new one on the device page."
            return
        }
        Write-Host "This device is registered with $Server" -ForegroundColor Green
    } else {
        Write-Host "No token given: the agent is installed but not registered. Register it in the agent's Cloud tab."
    }

    if ($Startup -eq "ask") {
        $answer = Read-Host "Start the IT-BB Agent automatically when you log in? It runs hidden in the tray. [Y/n]"
        $Startup = if ($answer -match '^\s*(n|no)\s*$') { "no" } else { "yes" }
    }
    $mode = if ($Startup -eq "yes") { "on" } else { "off" }
    $p = Start-Process -FilePath $exe -ArgumentList @("--autostart", $mode) -Wait -PassThru
    if ($p.ExitCode -ne 0) { Write-Host "Could not change 'start at login'. You can set it in the agent: Options menu." -ForegroundColor Yellow }
    elseif ($mode -eq "on") { Write-Host "The agent starts automatically when you log in." }
    else { Write-Host "The agent does not start at login. Start it from the Start menu: IT-BB Agent." }

    try {
        $lnk = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\IT-BB Agent.lnk"
        $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
        $shortcut.TargetPath = $exe
        $shortcut.WorkingDirectory = $dir
        $shortcut.Description = "IT-BB Agent - event log collection"
        $shortcut.Save()
    } catch { }

    Start-Process -FilePath $exe -ArgumentList "--background"
    Write-Host ""
    Write-Host "Done. The IT-BB Agent is running in the tray (bottom-right of the taskbar)." -ForegroundColor Green
    Write-Host "The device page on the website turns Online within a minute."
}

Install-ItbbAgent
