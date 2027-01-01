#Requires -RunAsAdministrator
# Zero-touch Windows installer for Intune / GPO / SCCM.
# Installs pre-configured agent.yaml, School Root CA, Automatic Windows Service
# (ModeratorAgent), and HKLM Run autostart for moderator-tray.exe, then starts both.

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallDir = "C:\Program Files\ModeratorAgent"
$DataDir = "C:\ProgramData\ModeratorAgent"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

# Stop existing service if upgrading
if (Get-Service -Name "ModeratorAgent" -ErrorAction SilentlyContinue) {
    Stop-Service -Name "ModeratorAgent" -Force -ErrorAction SilentlyContinue
    sc.exe delete "ModeratorAgent" | Out-Null
    Start-Sleep -Seconds 1
}

if (Test-Path "$ScriptDir\moderator-agentd.exe") {
    Copy-Item "$ScriptDir\moderator-agentd.exe" "$InstallDir\moderator-agentd.exe" -Force
}
if (Test-Path "$ScriptDir\moderator-tray.exe") {
    Copy-Item "$ScriptDir\moderator-tray.exe" "$InstallDir\moderator-tray.exe" -Force
}
Copy-Item "$ScriptDir\agent.yaml" "$DataDir\agent.yaml" -Force

# Install School Root CA into LocalMachine Trusted Root Certification Authorities
# and enable Firefox Enterprise Roots policy so Chrome, Edge, and Firefox all trust it.
if (Test-Path "$ScriptDir\moderator-ca.crt") {
    Copy-Item "$ScriptDir\moderator-ca.crt" "$DataDir\moderator-ca.crt" -Force
    certutil -addstore -f "Root" "$DataDir\moderator-ca.crt" | Out-Null
    New-Item -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates" -Force | Out-Null
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates" -Name "ImportEnterpriseRoots" -Type DWord -Value 1
}

# Register ModeratorAgent as an Automatic Windows Service with crash recovery
$binPath = "`"$InstallDir\moderator-agentd.exe`" --config `"$DataDir\agent.yaml`""
New-Service -Name "ModeratorAgent" `
    -BinaryPathName $binPath `
    -DisplayName "Moderator School Web Filter Agent" `
    -Description "Routes student web traffic through the school Moderator gateway." `
    -StartupType Automatic | Out-Null
sc.exe failure "ModeratorAgent" reset= 60 actions= restart/3000/restart/5000/restart/10000 | Out-Null
Start-Service -Name "ModeratorAgent"

# Auto-start system tray status icon for all Windows users at login
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" `
    -Name "ModeratorTray" `
    -Value "`"$InstallDir\moderator-tray.exe`""

# Start tray immediately in current interactive session if available
if (Test-Path "$InstallDir\moderator-tray.exe") {
    Start-Process -FilePath "$InstallDir\moderator-tray.exe" -WindowStyle Hidden -ErrorAction SilentlyContinue
}

Write-Host "Moderator Agent installed and started on Windows."
