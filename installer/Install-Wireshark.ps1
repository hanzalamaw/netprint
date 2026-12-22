$ErrorActionPreference = 'Stop'
Write-Host ''
Write-Host 'NetPrint optional prerequisite: Wireshark + Npcap' -ForegroundColor Cyan

$wiresharkCandidates = @(
    "$env:ProgramFiles\Wireshark\Wireshark.exe",
    "${env:ProgramFiles(x86)}\Wireshark\Wireshark.exe"
)

# Also discover custom drive/folder installs from the Windows uninstall registry.
$uninstallRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)
foreach ($root in $uninstallRoots) {
    if (Test-Path $root) {
        foreach ($entry in (Get-ChildItem $root -ErrorAction SilentlyContinue)) {
            $app = Get-ItemProperty $entry.PSPath -ErrorAction SilentlyContinue
            if ($app.DisplayName -like 'Wireshark*' -and $app.InstallLocation) {
                $wiresharkCandidates += (Join-Path $app.InstallLocation 'Wireshark.exe')
            }
        }
    }
}
$wiresharkCandidates = $wiresharkCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

if ($wiresharkCandidates.Count -gt 0) {
    Write-Host "Wireshark is already installed at: $($wiresharkCandidates[0])" -ForegroundColor Green
    $npcap = Get-Service -Name 'npcap' -ErrorAction SilentlyContinue
    if ($npcap) {
        Write-Host 'Npcap service detected. NetPrint can use Wireshark/dumpcap or Direct capture.' -ForegroundColor Green
    } else {
        Write-Warning 'Wireshark was found, but the Npcap service was not detected. Modify/reinstall Wireshark and include Npcap, or install Npcap from https://npcap.com/.'
        Start-Process 'https://www.wireshark.org/download.html'
    }
    exit 0
}

$winget = Get-Command 'winget.exe' -ErrorAction SilentlyContinue
if (-not $winget) {
    Write-Warning 'Windows Package Manager (winget) was not found. Opening the official Wireshark download page.'
    Start-Process 'https://www.wireshark.org/download.html'
    Write-Host 'Download the Windows installer, keep Npcap selected, finish setup, then restart NetPrint Agent.'
    exit 0
}

Write-Host 'Launching the official Wireshark package installer through winget.' -ForegroundColor Yellow
Write-Host 'In the Wireshark setup wizard, keep Npcap selected.'
& $winget.Source install --id WiresharkFoundation.Wireshark --exact --source winget --interactive --accept-source-agreements --accept-package-agreements
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Warning "Wireshark installation returned exit code $code. You can install it manually from https://www.wireshark.org/download.html."
} else {
    Write-Host 'Wireshark installation finished. Restart NetPrint Agent before capturing.' -ForegroundColor Green
}
