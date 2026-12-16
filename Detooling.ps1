# Detooling.ps1
# Simple generic tool uninstaller for Windows servers.
# - By default scans/uninstalls all 14 enterprise tool categories below.
# - Pass -Tools "Tool1","Tool2" to uninstall any other tool without editing this script.
# - Works both locally (.\Detooling.ps1 -WhatIf) and via Azure VM Run Command from detooling.yml.

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Tools = @(
        "CrowdStrike",
        "SCCM",
        "SolarWinds",
        "Commvault",
        "Veeam",
        "Qualys"

    ),
    [string]$DryRun = "false",
    [string]$CrowdStrikeToken = "",
    [string]$CsUninstallToolPath = "",
    [string[]]$CustomScriptPaths = @(),
    # Users/groups to remove from local Administrators (same as lusrmgr.msc -> Groups -> Administrators -> Remove)
    # Example: @("testuser", "CONTOSO\svc_account")
    [string[]]$AdminUsersToRemove = @(),
    [int]$UninstallTimeoutSeconds = 300,
    [ValidateSet("Table", "Json")]
    [string]$OutputFormat = "Table",
    [string]$ReportPath = ".\Reports\DetoolingReport.csv"
)

# Normalize comma-separated inputs (e.g. "Splunk, Veeam")
$Tools = @(
    $Tools |
        ForEach-Object { $_ -split ',' } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim() } |
        Select-Object -Unique
)

$CustomScriptPaths = @(
    $CustomScriptPaths |
        ForEach-Object { $_ -split ',' } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim() } |
        Select-Object -Unique
)

$AdminUsersToRemove = @(
    $AdminUsersToRemove |
        ForEach-Object { $_ -split ',' } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim() } |
        Select-Object -Unique
)

if ($Tools.Count -eq 0 -and $AdminUsersToRemove.Count -eq 0) {
    Write-Error "Please provide at least one tool in -Tools or user in -AdminUsersToRemove."
    exit 1
}

$IsDryRun = [bool]$WhatIfPreference -or ($DryRun -match '^(?i:true|1|yes)$')
$IsJsonMode = ($OutputFormat -eq "Json")
$TimeoutMs = $UninstallTimeoutSeconds * 1000
$Results = @()

# Refresh PATH so CLI tools (terraform, ansible, pip, choco) are visible in non-interactive sessions
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$env:Path = (@($machinePath, $userPath, $env:Path) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ";"

function Write-StepLog {
    param([string]$Message)
    if (-not $IsJsonMode) {
        Write-Host $Message
    }
}

function Invoke-ProcessWithTimeout {
    param(
        [string]$FilePath,
        [string]$ArgumentList,
        [int]$WaitMs
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $ArgumentList
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    if (-not $proc.WaitForExit($WaitMs)) {
        try { $proc.Kill() } catch {}
        return [PSCustomObject]@{ TimedOut = $true; ExitCode = -1; Details = "Timed out after $($WaitMs / 1000)s." }
    }
    return [PSCustomObject]@{ TimedOut = $false; ExitCode = $proc.ExitCode; Details = "" }
}

function Split-CommandLine {
    param([string]$CommandLine)
    $trimmed = $CommandLine.Trim()
    if ($trimmed -match '^"([^"]+)"\s*(.*)$') {
        return @{ FilePath = $Matches[1]; ArgList = $Matches[2] }
    }
    if ($trimmed -match '^(\S+)\s*(.*)$') {
        return @{ FilePath = $Matches[1]; ArgList = $Matches[2] }
    }
    return @{ FilePath = ""; ArgList = "" }
}

function Get-SearchTerms {
    param([string]$ToolName)

    $aliases = @{
        "sccm"                      = @("Configuration Manager", "SCCM", "System Center Configuration Manager", "SMS Agent Host")
        "configuration manager"     = @("Configuration Manager", "SCCM")
        "servicenow"                = @("ServiceNow", "CMDB")
        "cmdb"                      = @("CMDB", "ServiceNow")
        "oracle"                    = @("Oracle Enterprise Manager", "Oracle Management Agent", "Oracle")
        "oracle enterprise manager" = @("Oracle Enterprise Manager", "Oracle Management Agent", "Cloud Control", "OEM Agent")
        "veeam"                     = @("Veeam", "Veeam B&R")
        "veeam b&r"                 = @("Veeam", "Veeam Backup")
        "ai bot"                    = @("AI BOT", "AIBOT", "AI-BOT")
        "aibot"                     = @("AI BOT", "AIBOT", "AI-BOT")
        "mycloud"                   = @("MyCloud", "My Cloud")
        "iautomate"                 = @("IAutomate", "iAutomate")
        "custom scripts"            = @("Custom Scripts", "Custom Script")
    }

    $key = $ToolName.ToLowerInvariant()
    if ($aliases.ContainsKey($key)) { return $aliases[$key] }
    return @($ToolName)
}

function Test-ToolMatch {
    param([string]$DisplayName, [string]$ToolName)

    if ([string]::IsNullOrWhiteSpace($DisplayName)) { return $false }

    foreach ($term in (Get-SearchTerms -ToolName $ToolName)) {
        $escaped = [regex]::Escape($term)
        if ($term.Length -le 4) {
            if ($DisplayName -match "(?i)(^|\b)$escaped(\b|$)") { return $true }
        }
        else {
            if ($DisplayName -like "*$term*") { return $true }
            $spaced = ($term.ToCharArray() | ForEach-Object { [regex]::Escape($_) }) -join '\s*'
            if ($term -notmatch '\s' -and $DisplayName -match "(?i)$spaced") { return $true }
        }
    }
    return $false
}

function Stop-RelatedServices {
    param([string]$ToolName)

    $patterns = @()
    if ($ToolName -match '(?i)commvault') { $patterns += "Gx*" }

    foreach ($term in (Get-SearchTerms -ToolName $ToolName)) {
        if ($term.Length -ge 4) {
            Get-Service -ErrorAction SilentlyContinue |
                Where-Object { $_.Status -eq 'Running' -and ($_.Name -like "*$term*" -or $_.DisplayName -like "*$term*") } |
                ForEach-Object { Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue }
        }
    }
    foreach ($p in $patterns) {
        Get-Service -Name $p -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -eq 'Running' } |
            ForEach-Object { Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue }
    }
}

function Get-StatusFromResult {
    param([int]$ExitCode, [bool]$TimedOut, [string]$ErrDetails)

    if ($TimedOut) { return @{ Status = "TimedOut"; Details = $ErrDetails } }
    if ($ExitCode -eq 0) { return @{ Status = "Uninstalled"; Details = "Completed successfully." } }
    if ($ExitCode -eq 3010) { return @{ Status = "Uninstalled (Reboot Required)"; Details = "Exit code 3010." } }
    return @{ Status = "Failed"; Details = "ExitCode=$ExitCode. $ErrDetails".Trim() }
}

function Add-ResultRow {
    param(
        [string]$Tool,
        [string]$DisplayName,
        [string]$Version,
        [string]$Method,
        [string]$Status,
        $ExitCode,
        [string]$Details
    )
    if ($IsJsonMode -and $Details.Length -gt 120) {
        $Details = $Details.Substring(0, 117) + "..."
    }
    return [PSCustomObject]@{
        Server      = $env:COMPUTERNAME
        Tool        = $Tool
        DisplayName = $DisplayName
        Version     = $Version
        Method      = $Method
        Status      = $Status
        ExitCode    = $ExitCode
        Details     = $Details
        Timestamp   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    }
}

Write-StepLog "[$env:COMPUTERNAME] Scanning for: $($Tools -join ', ') (DryRun=$IsDryRun)"

# ==============================================================================
# STEP 1: Check Windows Registry (64-bit, 32-bit, and Per-User installs)
# ==============================================================================
$RegPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
$Apps = Get-ItemProperty -Path $RegPaths -ErrorAction SilentlyContinue |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_.DisplayName) }

$MatchedKeys = New-Object System.Collections.Generic.HashSet[string]
$HandledTools = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)

$ccmSetup = "C:\Windows\ccmsetup\ccmsetup.exe"
$hasCcmSetup = Test-Path -Path $ccmSetup

$csCandidatePaths = @(
    $CsUninstallToolPath,
    $(if ($PSScriptRoot) { Join-Path $PSScriptRoot "CsUninstallTool.exe" }),
    "C:\Program Files\CrowdStrike\CsUninstallTool.exe",
    "C:\Temp\CsUninstallTool.exe",
    "$env:USERPROFILE\Downloads\CsUninstallTool.exe"
) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
$csTool = $csCandidatePaths | Where-Object { Test-Path -Path $_ } | Select-Object -First 1
$hasCsTool = [bool]$csTool
$sawCrowdStrikeMsi = $false

foreach ($App in $Apps) {
    foreach ($Tool in $Tools) {
        if (-not (Test-ToolMatch -DisplayName $App.DisplayName -ToolName $Tool)) { continue }

        # If SCCM ccmsetup.exe exists, handle it cleanly in Step 2
        if ((Test-ToolMatch -DisplayName "Configuration Manager" -ToolName $Tool) -and $hasCcmSetup) { break }

        # If CsUninstallTool.exe is available, prefer it in Step 2 over raw registry entries
        if ($Tool -match '(?i)crowdstrike' -and $hasCsTool) { break }

        $isGuid = $App.PSChildName -match '^\{[0-9A-Fa-f-]+\}$'
        $hasExeUninstaller = (($App.QuietUninstallString -match '(?i)\.exe') -and ($App.QuietUninstallString -notmatch '(?i)msiexec')) -or
                             (($App.UninstallString -match '(?i)\.exe') -and ($App.UninstallString -notmatch '(?i)msiexec'))
        $isMsiEntry = (-not $hasExeUninstaller) -and ($isGuid -or ($App.UninstallString -match '(?i)msiexec'))

        # CrowdStrike blocks direct msiexec /x; skip inner MSI entries so we hit the bundle .exe instead
        if ($Tool -match '(?i)crowdstrike' -and $isMsiEntry) {
            $sawCrowdStrikeMsi = $true
            break
        }

        if (-not $MatchedKeys.Add("$($App.PSPath)")) { break }
        [void]$HandledTools.Add($Tool)

        $method = ""; $filePath = ""; $argList = ""

        # Priority 1: MSI GUID
        if ($isMsiEntry) {
            $guid = if ($isGuid) { $App.PSChildName } elseif ($App.UninstallString -match '(\{[0-9A-Fa-f-]+\})') { $Matches[1] } else { "" }
            if ($guid) {
                $method = "MSI"; $filePath = "msiexec.exe"; $argList = "/x $guid /qn /norestart"
            }
        }

        # Priority 2: QuietUninstallString
        if (-not $filePath -and -not [string]::IsNullOrWhiteSpace($App.QuietUninstallString)) {
            $method = "QuietUninstallString"
            $parsed = Split-CommandLine -CommandLine $App.QuietUninstallString
            $filePath = $parsed.FilePath; $argList = $parsed.ArgList
            if ($Tool -match '(?i)crowdstrike') {
                if ($filePath -match '(?i)WindowsSensor.*\.exe' -and $argList -notmatch '(?i)/uninstall') { $argList = "/uninstall $argList".Trim() }
                if ($argList -notmatch '(?i)/quiet|/qn|/s') { $argList = "$argList /quiet".Trim() }
                if (-not [string]::IsNullOrWhiteSpace($CrowdStrikeToken)) { $argList = "$argList MAINTENANCE_TOKEN=$CrowdStrikeToken".Trim() }
            }
        }
        # Priority 3: Standard UninstallString + silent switch
        elseif (-not $filePath -and -not [string]::IsNullOrWhiteSpace($App.UninstallString)) {
            $method = "UninstallString"
            $parsed = Split-CommandLine -CommandLine $App.UninstallString
            $filePath = $parsed.FilePath; $argList = $parsed.ArgList

            if ($filePath -match '(?i)unins\d+\.exe$') {
                if ($argList -notmatch '(?i)/verysilent|/silent') { $argList = "$argList /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim() }
            }
            elseif ($Tool -match '(?i)crowdstrike') {
                if ($filePath -match '(?i)WindowsSensor.*\.exe' -and $argList -notmatch '(?i)/uninstall') { $argList = "/uninstall $argList".Trim() }
                if ($argList -notmatch '(?i)/quiet|/qn|/s') { $argList = "$argList /quiet".Trim() }
                if (-not [string]::IsNullOrWhiteSpace($CrowdStrikeToken)) { $argList = "$argList MAINTENANCE_TOKEN=$CrowdStrikeToken".Trim() }
            }
            elseif ($Tool -match '(?i)commvault') {
                if ($argList -notmatch '(?i)/silent|/quiet|/qn|/s\b') { $argList = "$argList /silent".Trim() }
            }
            elseif ($argList -notmatch '(?i)/s\b|/silent|/quiet|/qn|/q\b') {
                $argList = "$argList /S".Trim()
            }
        }

        if ($IsDryRun) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName $App.DisplayName -Version $App.DisplayVersion -Method $method -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "$filePath $argList".Trim()
        }
        elseif ([string]::IsNullOrWhiteSpace($filePath)) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName $App.DisplayName -Version $App.DisplayVersion -Method "None" -Status "Failed" -ExitCode "" -Details "No uninstall command found."
        }
        else {
            Write-StepLog "[$env:COMPUTERNAME] Uninstalling $($App.DisplayName)..."
            if ($Tool -notmatch '(?i)crowdstrike') { Stop-RelatedServices -ToolName $Tool }
            $res = Invoke-ProcessWithTimeout -FilePath $filePath -ArgumentList $argList -WaitMs $TimeoutMs
            $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
            $Results += Add-ResultRow -Tool $Tool -DisplayName $App.DisplayName -Version $App.DisplayVersion -Method $method -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
        }
        break
    }
}

# ==============================================================================
# STEP 2: Special & Non-Registry Fallbacks (only for requested tools)
# ==============================================================================
foreach ($Tool in $Tools) {

    # SCCM Client
    if ((Test-ToolMatch -DisplayName "Configuration Manager" -ToolName $Tool) -and $hasCcmSetup) {
        [void]$HandledTools.Add($Tool)
        if ($IsDryRun) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName "SCCM Client (ccmsetup.exe)" -Version "" -Method "ccmsetup.exe" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "$ccmSetup /uninstall"
        }
        else {
            Write-StepLog "[$env:COMPUTERNAME] Uninstalling SCCM Client..."
            $res = Invoke-ProcessWithTimeout -FilePath $ccmSetup -ArgumentList "/uninstall" -WaitMs $TimeoutMs
            $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
            $Results += Add-ResultRow -Tool $Tool -DisplayName "SCCM Client (ccmsetup.exe)" -Version "" -Method "ccmsetup.exe" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
        }
    }

    # CrowdStrike (CsUninstallTool.exe or clear message if only MSI registry entry exists)
    if ($Tool -match '(?i)crowdstrike' -and (-not $HandledTools.Contains($Tool))) {
        if ($hasCsTool) {
            [void]$HandledTools.Add($Tool)
            $csArgs = if ([string]::IsNullOrWhiteSpace($CrowdStrikeToken)) { "/quiet" } else { "MAINTENANCE_TOKEN=$CrowdStrikeToken /quiet" }
            if ($IsDryRun) {
                $Results += Add-ResultRow -Tool $Tool -DisplayName "CrowdStrike Falcon Sensor" -Version "" -Method "CsUninstallTool.exe" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "$csTool $csArgs"
            }
            else {
                Write-StepLog "[$env:COMPUTERNAME] Uninstalling CrowdStrike via $csTool..."
                $res = Invoke-ProcessWithTimeout -FilePath $csTool -ArgumentList $csArgs -WaitMs $TimeoutMs
                $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
                $Results += Add-ResultRow -Tool $Tool -DisplayName "CrowdStrike Falcon Sensor" -Version "" -Method "CsUninstallTool.exe" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
            }
        }
        elseif ($sawCrowdStrikeMsi) {
            $cachedSensor = Get-ChildItem -Path "C:\ProgramData\Package Cache" -Filter "WindowsSensor*.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            [void]$HandledTools.Add($Tool)
            if ($cachedSensor) {
                $wsArgs = if ([string]::IsNullOrWhiteSpace($CrowdStrikeToken)) { "/uninstall /quiet" } else { "/uninstall /quiet MAINTENANCE_TOKEN=$CrowdStrikeToken" }
                if ($IsDryRun) {
                    $Results += Add-ResultRow -Tool $Tool -DisplayName "CrowdStrike Falcon Sensor ($($cachedSensor.Name))" -Version "" -Method "PackageCache" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "$($cachedSensor.FullName) $wsArgs"
                }
                else {
                    Write-StepLog "[$env:COMPUTERNAME] Uninstalling CrowdStrike via $($cachedSensor.FullName)..."
                    $res = Invoke-ProcessWithTimeout -FilePath $cachedSensor.FullName -ArgumentList $wsArgs -WaitMs $TimeoutMs
                    $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
                    $Results += Add-ResultRow -Tool $Tool -DisplayName "CrowdStrike Falcon Sensor ($($cachedSensor.Name))" -Version "" -Method "PackageCache" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
                }
            }
            else {
                $Results += Add-ResultRow -Tool $Tool -DisplayName "CrowdStrike Falcon Sensor" -Version "" -Method "MSI (Blocked)" -Status "Failed" -ExitCode "" -Details "CrowdStrike blocks direct msiexec uninstall. Place CsUninstallTool.exe beside Detooling.ps1 or pass -CsUninstallToolPath."
            }
        }
    }

    # Oracle Enterprise Manager Agent
    $oracleBin = "C:\Oracle\agent\bin"
    if ($Tool -match '(?i)oracle' -and (Test-Path -Path "$oracleBin\emctl.bat")) {
        [void]$HandledTools.Add($Tool)
        if ($IsDryRun) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName "Oracle Enterprise Manager Agent" -Version "" -Method "AgentDeploy.bat" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "emctl.bat stop agent; AgentDeploy.bat -deinstall"
        }
        else {
            Write-StepLog "[$env:COMPUTERNAME] Deinstalling Oracle Agent..."
            [void](Invoke-ProcessWithTimeout -FilePath "cmd.exe" -ArgumentList "/c $oracleBin\emctl.bat stop agent" -WaitMs $TimeoutMs)
            if (Test-Path -Path "$oracleBin\AgentDeploy.bat") {
                $res = Invoke-ProcessWithTimeout -FilePath "cmd.exe" -ArgumentList "/c $oracleBin\AgentDeploy.bat -deinstall" -WaitMs $TimeoutMs
                $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
                $Results += Add-ResultRow -Tool $Tool -DisplayName "Oracle Enterprise Manager Agent" -Version "" -Method "AgentDeploy.bat" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
            }
            else {
                $Results += Add-ResultRow -Tool $Tool -DisplayName "Oracle Enterprise Manager Agent" -Version "" -Method "AgentDeploy.bat" -Status "Failed" -ExitCode "" -Details "AgentDeploy.bat not found."
            }
        }
    }

    # Ansible (pip)
    if ($Tool -match '(?i)ansible' -and (Get-Command -Name "ansible" -ErrorAction SilentlyContinue)) {
        [void]$HandledTools.Add($Tool)
        $pipCmd = Get-Command -Name "pip" -ErrorAction SilentlyContinue
        if (-not $pipCmd) { $pipCmd = Get-Command -Name "pip3" -ErrorAction SilentlyContinue }

        if ($IsDryRun) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName "Ansible" -Version "" -Method "pip" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "pip uninstall ansible ansible-core -y"
        }
        elseif ($pipCmd) {
            Write-StepLog "[$env:COMPUTERNAME] Uninstalling Ansible via pip..."
            $res = Invoke-ProcessWithTimeout -FilePath $pipCmd.Source -ArgumentList "uninstall ansible ansible-core -y" -WaitMs $TimeoutMs
            $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
            $Results += Add-ResultRow -Tool $Tool -DisplayName "Ansible" -Version "" -Method "pip" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
        }
        else {
            $Results += Add-ResultRow -Tool $Tool -DisplayName "Ansible" -Version "" -Method "pip" -Status "Failed" -ExitCode "" -Details "pip/pip3 not found."
        }
    }

    # Terraform (choco / winget / standalone binary)
    if ($Tool -match '(?i)terraform') {
        $chocoCmd = Get-Command -Name "choco" -ErrorAction SilentlyContinue
        if ($chocoCmd -and (Test-Path "C:\ProgramData\chocolatey\lib\terraform*")) {
            [void]$HandledTools.Add($Tool)
            if ($IsDryRun) {
                $Results += Add-ResultRow -Tool $Tool -DisplayName "Terraform (Chocolatey)" -Version "" -Method "choco" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "choco uninstall terraform -y"
            }
            else {
                $res = Invoke-ProcessWithTimeout -FilePath $chocoCmd.Source -ArgumentList "uninstall terraform -y" -WaitMs $TimeoutMs
                $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
                $Results += Add-ResultRow -Tool $Tool -DisplayName "Terraform (Chocolatey)" -Version "" -Method "choco" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
            }
        }
        elseif (-not $HandledTools.Contains($Tool)) {
            $tfCmd = Get-Command -Name "terraform" -ErrorAction SilentlyContinue
            if ($tfCmd -and (Test-Path $tfCmd.Source)) {
                [void]$HandledTools.Add($Tool)
                if ($IsDryRun) {
                    $Results += Add-ResultRow -Tool $Tool -DisplayName "Terraform CLI" -Version "" -Method "Remove-Item" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "Remove $($tfCmd.Source)"
                }
                else {
                    try {
                        Remove-Item -Path $tfCmd.Source -Force -ErrorAction Stop
                        $Results += Add-ResultRow -Tool $Tool -DisplayName "Terraform CLI" -Version "" -Method "Remove-Item" -Status "Uninstalled" -ExitCode 0 -Details "Removed $($tfCmd.Source)"
                    }
                    catch {
                        $Results += Add-ResultRow -Tool $Tool -DisplayName "Terraform CLI" -Version "" -Method "Remove-Item" -Status "Failed" -ExitCode "" -Details $_.Exception.Message
                    }
                }
            }
        }
    }

    # Custom Scripts (explicit paths)
    if ($Tool -match '(?i)custom\s*scripts?' -and $CustomScriptPaths.Count -gt 0) {
        foreach ($sp in $CustomScriptPaths) {
            if (-not [string]::IsNullOrWhiteSpace($sp) -and (Test-Path -Path $sp)) {
                [void]$HandledTools.Add($Tool)
                if ($IsDryRun) {
                    $Results += Add-ResultRow -Tool $Tool -DisplayName "Custom Script ($sp)" -Version "" -Method "Remove-Item" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "Remove $sp"
                }
                else {
                    try {
                        Remove-Item -Path $sp -Recurse -Force -ErrorAction Stop
                        $Results += Add-ResultRow -Tool $Tool -DisplayName "Custom Script ($sp)" -Version "" -Method "Remove-Item" -Status "Uninstalled" -ExitCode 0 -Details "Removed $sp"
                    }
                    catch {
                        $Results += Add-ResultRow -Tool $Tool -DisplayName "Custom Script ($sp)" -Version "" -Method "Remove-Item" -Status "Failed" -ExitCode "" -Details $_.Exception.Message
                    }
                }
            }
        }
    }

    # Scheduled Task cleanup fallback (for agents/scripts running via Task Scheduler)
    if (-not $HandledTools.Contains($Tool) -and (Get-Command -Name "Get-ScheduledTask" -ErrorAction SilentlyContinue)) {
        $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and (Test-ToolMatch -DisplayName $_.TaskName -ToolName $Tool) }
        foreach ($task in $tasks) {
            [void]$HandledTools.Add($Tool)
            if ($IsDryRun) {
                $Results += Add-ResultRow -Tool $Tool -DisplayName "Task: $($task.TaskName)" -Version "" -Method "Unregister-ScheduledTask" -Status "WhatIf (Would Uninstall)" -ExitCode "" -Details "Remove scheduled task"
            }
            else {
                try {
                    Stop-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
                    Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop
                    $Results += Add-ResultRow -Tool $Tool -DisplayName "Task: $($task.TaskName)" -Version "" -Method "Unregister-ScheduledTask" -Status "Uninstalled" -ExitCode 0 -Details "Task removed"
                }
                catch {
                    $Results += Add-ResultRow -Tool $Tool -DisplayName "Task: $($task.TaskName)" -Version "" -Method "Unregister-ScheduledTask" -Status "Failed" -ExitCode "" -Details $_.Exception.Message
                }
            }
        }
    }

    # Local mode reports NotFound per missing tool; Json mode keeps stdout small
    if (-not $HandledTools.Contains($Tool) -and -not $IsJsonMode) {
        $Results += Add-ResultRow -Tool $Tool -DisplayName "Not Installed" -Version "" -Method "" -Status "NotFound" -ExitCode "" -Details ""
    }
}

# ==============================================================================
# STEP 3: Remove Specified Users from Local Administrators Group (lusrmgr.msc)
# ==============================================================================
if ($AdminUsersToRemove.Count -gt 0) {
    Write-StepLog "[$env:COMPUTERNAME] Checking local Administrators group for: $($AdminUsersToRemove -join ', ')"

    # Read current Administrators members (fallback to net localgroup if Get-LocalGroupMember hits orphaned SIDs)
    $adminMembers = @()
    try {
        if (Get-Command -Name "Get-LocalGroupMember" -ErrorAction SilentlyContinue) {
            $adminMembers = @(Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop | ForEach-Object { $_.Name })
        }
        else {
            throw "LocalAccounts module unavailable"
        }
    }
    catch {
        $netOut = & net localgroup Administrators 2>$null
        $inMembersSection = $false
        foreach ($line in $netOut) {
            $trimmedLine = $line.Trim()
            if ($trimmedLine -match '^-+$') {
                $inMembersSection = $true
                continue
            }
            if ($inMembersSection) {
                if ($trimmedLine -match '^The command completed' -or [string]::IsNullOrWhiteSpace($trimmedLine)) {
                    if ($trimmedLine -match '^The command completed') { break }
                    continue
                }
                $adminMembers += $trimmedLine
            }
        }
    }

    $hasRemoveCmd = [bool](Get-Command -Name "Remove-LocalGroupMember" -ErrorAction SilentlyContinue)

    foreach ($targetUser in $AdminUsersToRemove) {
        $normalizedTarget = $targetUser -replace '^\.\\', "$env:COMPUTERNAME\"
        $matchedMembers = @(
            $adminMembers | Where-Object {
                if ($normalizedTarget -match '\\') {
                    $_ -ieq $normalizedTarget
                }
                else {
                    ($_ -ieq $normalizedTarget) -or ($_ -imatch "^[^\\]+\\$([regex]::Escape($normalizedTarget))$")
                }
            } | Select-Object -Unique
        )

        if ($matchedMembers.Count -eq 0) {
            if (-not $IsJsonMode) {
                $Results += Add-ResultRow -Tool "LocalAdminRemoval" -DisplayName $targetUser -Version "" -Method "LocalGroup:Administrators" -Status "NotFound" -ExitCode "" -Details "User not in local Administrators group."
            }
            continue
        }

        foreach ($member in $matchedMembers) {
            if ($member -imatch '^NT AUTHORITY\\SYSTEM$') {
                $Results += Add-ResultRow -Tool "LocalAdminRemoval" -DisplayName $member -Version "" -Method "LocalGroup:Administrators" -Status "Failed" -ExitCode "" -Details "Refusing to remove protected SYSTEM account."
                continue
            }

            if ($IsDryRun) {
                $Results += Add-ResultRow -Tool "LocalAdminRemoval" -DisplayName $member -Version "" -Method "LocalGroup:Administrators" -Status "WhatIf (Would Remove)" -ExitCode "" -Details "Remove $member from Administrators"
            }
            else {
                Write-StepLog "[$env:COMPUTERNAME] Removing '$member' from local Administrators group..."
                try {
                    if ($hasRemoveCmd) {
                        Remove-LocalGroupMember -Group "Administrators" -Member $member -Confirm:$false -ErrorAction Stop
                        $exitCode = 0
                    }
                    else {
                        $delOut = & net localgroup Administrators "$member" /delete 2>&1
                        $exitCode = $LASTEXITCODE
                        if ($exitCode -ne 0) {
                            throw ($delOut -join " ")
                        }
                    }
                    $Results += Add-ResultRow -Tool "LocalAdminRemoval" -DisplayName $member -Version "" -Method "LocalGroup:Administrators" -Status "Removed" -ExitCode $exitCode -Details "Removed from local Administrators group."
                }
                catch {
                    $Results += Add-ResultRow -Tool "LocalAdminRemoval" -DisplayName $member -Version "" -Method "LocalGroup:Administrators" -Status "Failed" -ExitCode "" -Details $_.Exception.Message
                }
            }
        }
    }
}

# ==============================================================================
# STEP 4: Output Results
# ==============================================================================
if ($IsJsonMode) {
    $json = if ($Results.Count -eq 0) { "[]" } else { ConvertTo-Json -InputObject @($Results) -Depth 3 -Compress }
    Write-Output "DETOOL_JSON_START${json}DETOOL_JSON_END"
}
else {
    $ReportDir = Split-Path -Path $ReportPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($ReportDir) -and -not (Test-Path -Path $ReportDir)) {
        New-Item -Path $ReportDir -ItemType Directory -Force | Out-Null
    }
    $Results | Sort-Object Tool | Export-Csv -Path $ReportPath -NoTypeInformation
    $Results | Sort-Object Tool | Format-Table -Property Server, Tool, DisplayName, Version, Method, Status, ExitCode -AutoSize
    Write-Host "`nReport saved to: $ReportPath" -ForegroundColor Green
}
