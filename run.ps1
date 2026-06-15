# Basic Network Sniffer Launcher (PowerShell)
# Right-click > "Run with PowerShell" to execute

# Check if running as administrator
if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Requesting administrator privileges..." -ForegroundColor Yellow
    Start-Process powershell -ArgumentList "-NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

# Get the directory of this script
$scriptPath = Split-Path -Parent -Path $MyInvocation.MyCommand.Definition
Set-Location $scriptPath

# Run the sniffer
Write-Host "Basic Network Sniffer" -ForegroundColor Cyan -NoNewline
Write-Host " (Running as Administrator)" -ForegroundColor Green
Write-Host ""

# Run with arguments if provided
if ($args.Length -gt 0) {
    & "C:\Python312\python.exe" sniffer.py @args
} else {
    # Show available options
    Write-Host "Usage:" -ForegroundColor Yellow
    Write-Host "  .\run.ps1                    - Capture all packets"
    Write-Host "  .\run.ps1 --list             - List interfaces"
    Write-Host "  .\run.ps1 -i 0 -c 10         - Capture 10 packets on interface 0"
    Write-Host "  .\run.ps1 -f tcp             - Capture TCP packets only"
    Write-Host ""
    & "C:\Python312\python.exe" sniffer.py --list
}
