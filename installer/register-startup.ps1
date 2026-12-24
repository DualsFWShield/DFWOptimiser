param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Install', 'Uninstall')]
    [string]$Action,

    [string]$ExePath = '',

    [string]$Arguments = '--minimized'
)

$ErrorActionPreference = 'Stop'
$TaskName = 'DFWOptimizer'
$LegacyTaskName = 'gamemode-rs'

if ($Action -eq 'Uninstall') {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $LegacyTaskName -Confirm:$false -ErrorAction SilentlyContinue
    exit 0
}

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    throw "Le paramètre -ExePath est requis pour -Action Install."
}

$WorkDir = Split-Path -Parent $ExePath

# Remplace proprement une tâche existante lors d'une mise à jour / migration
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $LegacyTaskName -Confirm:$false -ErrorAction SilentlyContinue

$TaskAction = New-ScheduledTaskAction -Execute $ExePath -Argument $Arguments -WorkingDirectory $WorkDir
$TaskTrigger = New-ScheduledTaskTrigger -AtLogOn
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$TaskPrincipal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType Interactive -RunLevel Highest
$TaskSettings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -Hidden

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $TaskAction `
    -Trigger $TaskTrigger `
    -Principal $TaskPrincipal `
    -Settings $TaskSettings `
    -Description 'Surveillance passive DFWOptimizer (libère RAM/CPU/VRAM en jeu et restaure automatiquement).' `
    -Force | Out-Null
