# PatchProof facts, for a Windows PC without PatchProof on it. Reads the registry only and
# changes nothing. Prints the same JSON as `patchproof facts --json`: no computer name, user
# name, serial number or server address. Works in Windows PowerShell 5.1 and newer.
#
#   powershell -ExecutionPolicy Bypass -File facts.ps1 > pc.json
#   Invoke-Command -ComputerName PC1 -FilePath facts.ps1 > PC1.json
#
# Then, where PatchProof is: patchproof audit --facts pc.json

$ErrorActionPreference = 'Stop'
# the 64-bit view, also from a 32-bit PowerShell
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')

function Get-RegValue($path, $name) {
    try {
        $key = $machine.OpenSubKey($path)
        if ($key) { $key.GetValue($name) }
    } catch { $null }
}
function Test-RegKey($path) {
    try { $null -ne $machine.OpenSubKey($path) } catch { $null }
}
function Get-Text($value) {
    if ($value -is [string] -and $value.Trim()) { $value.Trim() } else { $null }
}

$version = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$session = 'SYSTEM\CurrentControlSet\Control\Session Manager'
$policy = 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$mdm = 'SOFTWARE\Microsoft\PolicyManager\current\device\Update'

$major = Get-RegValue $version 'CurrentMajorVersionNumber'
$ubr = Get-RegValue $version 'UBR'
if ($null -eq $major -or $null -eq $ubr) { throw 'Windows older than 10 is not supported' }
$build = '{0}.{1}.{2}.{3}' -f $major, (Get-RegValue $version 'CurrentMinorVersionNumber'),
    (Get-RegValue $version 'CurrentBuildNumber'), $ubr

$type = Get-RegValue $version 'InstallationType'
$kind = @{ 'Client' = 'client'; 'Server' = 'server'; 'Server Core' = 'server-core' }[[string]$type]
if (-not $kind) { throw "unsupported installation type '$type'" }
$cpu = Get-RegValue "$session\Environment" 'PROCESSOR_ARCHITECTURE'
$arch = @{ 'AMD64' = 'x64'; 'ARM64' = 'arm64'; 'x86' = 'x86' }[[string]$cpu]
if (-not $arch) { throw "unsupported processor architecture '$cpu'" }

$display = Get-Text (Get-RegValue $version 'DisplayVersion')
if (-not $display) { $display = Get-Text (Get-RegValue $version 'ReleaseId') }

$delay = $null
if ((Get-RegValue $policy 'DeferQualityUpdates') -eq 1) {
    $delay = Get-RegValue $policy 'DeferQualityUpdatesPeriodInDays'
}
if ($null -eq $delay) { $delay = Get-RegValue $mdm 'DeferQualityUpdatesPeriodInDays' }
if ($delay -isnot [int] -or $delay -le 0) { $delay = $null }
$held = $null
if ((Get-RegValue $policy 'TargetReleaseVersion') -eq 1) {
    $held = Get-Text (Get-RegValue $policy 'TargetReleaseVersionInfo')
}
$start = Get-RegValue 'SYSTEM\CurrentControlSet\Services\wuauserv' 'Start'
$disabled = $null
if ($null -ne $start) { $disabled = $start -eq 4 }

[ordered]@{
    schema          = 1
    product_name    = Get-Text (Get-RegValue $version 'ProductName')
    edition         = Get-Text (Get-RegValue $version 'EditionID')
    display_version = $display
    kind            = $kind
    arch            = $arch
    build           = $build
    reboot          = [ordered]@{
        servicing      = Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        windows_update = Test-RegKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        file_renames   = @(Get-RegValue $session 'PendingFileRenameOperations' | Where-Object { $_ }).Count -gt 0
    }
    updates         = [ordered]@{
        paused_until     = Get-Text (Get-RegValue 'SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' 'PauseUpdatesExpiryTime')
        service_disabled = $disabled
        automatic_off    = ((Get-RegValue "$policy\AU" 'NoAutoUpdate') -eq 1) -or ((Get-RegValue $mdm 'AllowAutoUpdate') -eq 5)
        own_server       = ((Get-RegValue "$policy\AU" 'UseWUServer') -eq 1) -and [bool](Get-Text (Get-RegValue $policy 'WUServer'))
        delay_days       = $delay
        held_at          = $held
    }
    collected_at    = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
} | ConvertTo-Json
