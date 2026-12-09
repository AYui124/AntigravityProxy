# Open the external NSSM installer. The operator enters credentials in its Log on tab.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$NssmPath,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$DataDir
)

$ErrorActionPreference = 'Stop'
$wrapper = (Resolve-Path -LiteralPath $NssmPath).Path
$app = (Resolve-Path -LiteralPath $Executable).Path
$data = (Resolve-Path -LiteralPath $DataDir).Path
Write-Host "Application path     $app"
Write-Host "Startup directory    $data"
Write-Host ('Arguments            serve --data-dir "{0}"' -f $data)
Write-Host 'Log on               Select This account and enter the Windows identity used for agy login.'
Write-Host 'Complete the Application and Log on tabs before clicking Install service.'
& $wrapper install AntigravityProxy
if ($LASTEXITCODE -ne 0) { throw "NSSM exited with code $LASTEXITCODE" }
