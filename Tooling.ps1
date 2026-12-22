# Tooling.ps1 / Installing.ps1
# Production-ready generic tool installer for Windows servers.
# - Pass any tool name(s) via -Tools "Tool1","Tool2" (or comma-separated "Tool1,Tool2").
# - Checks if already installed first (MDE status / Registry / PATH).
# - Install Priority:
#     (1) -InstallerSource (.msi/.exe/.cmd/.ps1 path or HTTPS URL) [single tool only]
#     (2) $ToolConfig per-tool Source (if provided)
#     (3) Local staged installers in C:\tools\Tooling (supports .zip auto-extract + $ToolConfig Args)
#     (4) Chocolatey (choco) [auto-bootstrap only if -AllowChocoBootstrap is passed]
#     (5) WinGet (skipped automatically when running as SYSTEM unless -ForceWinGet is used)
# - Works both locally (.\Installing.ps1 -WhatIf) and via Azure VM Run Command.

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$Tools = @(
        "ZscalerCert",
        "Defender",
        "Qualys",
        "ACC",
        "WindowsActivation"
    ),
    [string]$InstallerSource = "",
    [string]$InstallerArgs = "",
    [string]$InstallersFolder = "C:\tools\Tooling",
    [string]$WindowsProductKey = "",
    [string]$KmsServer = "",
    [int]$KmsPort = 1688,
    [switch]$UseAzureKms,
    [switch]$AllowChocoBootstrap,
    [switch]$ForceWinGet,
    [string]$DryRun = "false",
    [int]$InstallTimeoutSeconds = 600,
    [ValidateSet("Table", "Json")]
    [string]$OutputFormat = "Table",
    [string]$ReportPath = ".\Reports\ToolingReport.csv"
)

# Normalize comma-separated inputs (e.g. "Git, Terraform")
$Tools = @(
    $Tools |
        ForEach-Object { $_ -split ',' } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_.Trim() } |
        Select-Object -Unique
)

if ($Tools.Count -eq 0) {
    Write-Error "Please provide at least one tool name in -Tools."
    exit 1
}

# Guard: -InstallerSource can only be used with a single tool
if (-not [string]::IsNullOrWhiteSpace($InstallerSource) -and $Tools.Count -gt 1) {
    Write-Error "-InstallerSource can only be used when specifying a single tool in -Tools (received: $($Tools -join ', '))."
    exit 1
}

# Per-tool optional Source and silent Args.
# Note: Even if Source is empty (""), Args will automatically be applied when found in C:\tools\Tooling (.zip or direct file).
$ToolConfig = @{
    "Qualys" = @{
        Source = ""
        Args   = "CustomerId={YOUR_CUSTOMER_ID} ActivationId={YOUR_ACTIVATION_ID} WebServiceUri=https://qagpublic.qg1.apps.qualys.in/CloudAgent/"
    }
    # "Defender" = @{ Source = ""; Args = "" }
    "ACC" = @{
        Source = ""
        Args   = 'ACC_API_KEY="" ACC_MID="wss://IP/ws/events"'
    }
    "WindowsActivation" = @{
        KmsServer   = "" # Internal KMS host (IP or FQDN)
        KmsPort     =          # Default KMS TCP port
        ProductKey  = ""            # Optional 25-char MAK ya GVLK key (blank if KMS client key already set)
        UseAzureKms = $false        # Azure KMS (azkms.core.windows.net:1688) ke liye $true karein
    }
    "ZscalerCert" = @{
        Source = ""     # Optional exact cert path (blank = auto-find Zscaler .cer/.crt/.der/.pem/.zip in C:\tools\Tooling)
        Store  = "Root" # LocalMachine store name ("Root" = Trusted Root Certification Authorities)
    }
}

$IsDryRun = [bool]$WhatIfPreference -or ($DryRun -match '^(?i:true|1|yes)$')
$IsJsonMode = ($OutputFormat -eq "Json")
$TimeoutMs = $InstallTimeoutSeconds * 1000
$Results = @()

# Detect if running as NT AUTHORITY\SYSTEM (common in Azure VM Run Command)
$CurrentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$IsSystemAccount = ($CurrentIdentity.IsSystem -or $CurrentIdentity.Name -match '(?i)NT AUTHORITY\\SYSTEM$')

# Refresh PATH so CLI tools (choco, winget, terraform) are visible in non-interactive sessions
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$env:Path = (@($machinePath, $userPath, $env:Path) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join ";"

function Write-StepLog {
    param([string]$Message)
    if (-not $IsJsonMode) {
        Write-Host $Message
    }
}

function Hide-Secrets {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Text }
    $masked = $Text
    # Mask query string tokens (e.g. Azure Blob SAS URLs)
    $masked = $masked -replace '(\?sig=[^&\s"]+|&sig=[^&\s"]+)', '?***REDACTED***'
    # Mask common agent keys/tokens in silent args
    $masked = $masked -replace '(?i)(ActivationId|CustomerId|ACC_API_KEY|ApiKey|Token|Password)=("[^"]+"|\S+)', '$1=***'
    # Mask 25-character Windows product keys (MAK/GVLK)
    $masked = $masked -replace '\b[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}\b', '*****-*****-*****-*****-*****'
    return $masked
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

function Get-WindowsActivationState {
    $lic = Get-CimInstance -ClassName SoftwareLicensingProduct `
        -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" `
        -ErrorAction SilentlyContinue |
        Sort-Object { $_.LicenseStatus -eq 1 } -Descending |
        Select-Object -First 1
    if (-not $lic) { return $null }
    return [PSCustomObject]@{
        Name              = $lic.Name
        Description       = $lic.Description
        PartialProductKey = $lic.PartialProductKey
        LicenseStatus     = [int]$lic.LicenseStatus
        IsActivated       = ([int]$lic.LicenseStatus -eq 1)
    }
}

function Invoke-SlmgrCommand {
    param(
        [string]$SlmgrArgs,
        [int]$WaitMs
    )
    $cscriptExe = Join-Path -Path $env:SystemRoot -ChildPath "System32\cscript.exe"
    $slmgrPath = Join-Path -Path $env:SystemRoot -ChildPath "System32\slmgr.vbs"

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $cscriptExe
    $psi.Arguments = "//Nologo `"$slmgrPath`" $SlmgrArgs"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    if (-not $proc.WaitForExit($WaitMs)) {
        try { $proc.Kill() } catch {}
        return [PSCustomObject]@{ TimedOut = $true; ExitCode = -1; Output = "slmgr timed out after $($WaitMs / 1000)s." }
    }
    $proc.WaitForExit()
    $combined = (@($stdoutTask.GetAwaiter().GetResult(), $stderrTask.GetAwaiter().GetResult()) |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) }) -join " | "
    $combined = ($combined -replace '\r?\n', ' ').Trim()
    return [PSCustomObject]@{ TimedOut = $false; ExitCode = $proc.ExitCode; Output = $combined }
}

function Invoke-WindowsActivation {
    param(
        [string]$ToolName,
        [string]$ProductKey,
        [string]$KmsEndpoint,
        [int]$Port,
        [bool]$PreferAzureKms,
        [int]$WaitMs
    )

    $before = Get-WindowsActivationState
    if ($before -and $before.IsActivated) {
        return Add-ResultRow -Tool $ToolName -DisplayName $before.Name -Version "Key ****-$($before.PartialProductKey)" -Method "LicenseCheck" -Status "AlreadyActivated" -ExitCode 0 -Details "Already activated (LicenseStatus=1)."
    }

    $editionId = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name "EditionID" -ErrorAction SilentlyContinue).EditionID
    $isEval = (-not [string]::IsNullOrWhiteSpace($editionId) -and $editionId -match '(?i)Eval$')
    $evalNote = if ($isEval) { " [Warning: Evaluation edition ($editionId) detected; may require DISM /Set-Edition + reboot first.]" } else { "" }

    $effectiveKms = $KmsEndpoint.Trim()
    if ([string]::IsNullOrWhiteSpace($effectiveKms) -and $PreferAzureKms) {
        $effectiveKms = "azkms.core.windows.net:$Port"
    }
    elseif (-not [string]::IsNullOrWhiteSpace($effectiveKms) -and $effectiveKms -notmatch ':\d+$') {
        $effectiveKms = "${effectiveKms}:$Port"
    }

    $methodLabel = if ($effectiveKms -and ($PreferAzureKms -or $effectiveKms -match '(?i)(azkms|kms)\.core\.windows\.net')) {
        "AzureKMS"
    } elseif ($effectiveKms) {
        "KMS"
    } elseif (-not [string]::IsNullOrWhiteSpace($ProductKey)) {
        "MAK"
    } else {
        "Default/ADBA"
    }

    if ($IsDryRun) {
        $steps = @()
        if (-not [string]::IsNullOrWhiteSpace($ProductKey)) { $steps += "/ipk *****-*****-*****-*****-*****" }
        if (-not [string]::IsNullOrWhiteSpace($effectiveKms)) { $steps += "/skms $effectiveKms" }
        $steps += "/ato"
        return Add-ResultRow -Tool $ToolName -DisplayName ($(if ($before) { $before.Name } else { "Windows OS" })) -Version "" -Method $methodLabel -Status "WhatIf (Would Activate)" -ExitCode "" -Details ("slmgr " + ($steps -join " ; ") + $evalNote)
    }

    Write-StepLog "[$env:COMPUTERNAME] Activating Windows (Method=$methodLabel)..."

    if (-not [string]::IsNullOrWhiteSpace($ProductKey)) {
        $ipkRes = Invoke-SlmgrCommand -SlmgrArgs "/ipk $ProductKey" -WaitMs $WaitMs
        if ($ipkRes.TimedOut -or $ipkRes.ExitCode -ne 0) {
            $status = if ($ipkRes.TimedOut) { "TimedOut" } else { "Failed" }
            return Add-ResultRow -Tool $ToolName -DisplayName ($(if ($before) { $before.Name } else { "Windows OS" })) -Version "" -Method $methodLabel -Status $status -ExitCode $ipkRes.ExitCode -Details ("/ipk failed: $($ipkRes.Output)$evalNote")
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($effectiveKms)) {
        $kmsHost = $effectiveKms
        $kmsPortNum = $Port
        if ($effectiveKms -match '^([^:]+):(\d+)$') {
            $kmsHost = $Matches[1]
            $kmsPortNum = [int]$Matches[2]
        }

        Write-StepLog "[$env:COMPUTERNAME] Checking TCP connectivity to KMS ${kmsHost}:${kmsPortNum}..."
        $tcpReachable = $false
        $tcpError = ""
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        try {
            $connectTask = $tcpClient.ConnectAsync($kmsHost, $kmsPortNum)
            if ($connectTask.Wait(5000) -and $tcpClient.Connected) {
                $tcpReachable = $true
            }
            else {
                $tcpError = "Connection timed out after 5s."
            }
        }
        catch {
            $tcpError = $_.Exception.Message
        }
        finally {
            $tcpClient.Close()
            $tcpClient.Dispose()
        }

        if (-not $tcpReachable) {
            return Add-ResultRow -Tool $ToolName -DisplayName ($(if ($before) { $before.Name } else { "Windows OS" })) -Version "" -Method $methodLabel -Status "Failed" -ExitCode -1 -Details ("KMS ${kmsHost}:${kmsPortNum} unreachable (check firewall/NSG TCP $kmsPortNum). $tcpError$evalNote")
        }

        $skmsRes = Invoke-SlmgrCommand -SlmgrArgs "/skms $effectiveKms" -WaitMs $WaitMs
        if ($skmsRes.TimedOut -or $skmsRes.ExitCode -ne 0) {
            $status = if ($skmsRes.TimedOut) { "TimedOut" } else { "Failed" }
            return Add-ResultRow -Tool $ToolName -DisplayName ($(if ($before) { $before.Name } else { "Windows OS" })) -Version "" -Method $methodLabel -Status $status -ExitCode $skmsRes.ExitCode -Details ("/skms failed: $($skmsRes.Output)$evalNote")
        }
    }

    $atoRes = Invoke-SlmgrCommand -SlmgrArgs "/ato" -WaitMs $WaitMs
    if ($atoRes.TimedOut) {
        return Add-ResultRow -Tool $ToolName -DisplayName ($(if ($before) { $before.Name } else { "Windows OS" })) -Version "" -Method $methodLabel -Status "TimedOut" -ExitCode -1 -Details $atoRes.Output
    }

    $xprRes = Invoke-SlmgrCommand -SlmgrArgs "/xpr" -WaitMs $WaitMs
    if (-not $xprRes.TimedOut -and -not [string]::IsNullOrWhiteSpace($xprRes.Output)) {
        Write-StepLog "[$env:COMPUTERNAME] Activation status: $($xprRes.Output)"
    }

    $after = Get-WindowsActivationState
    if ($after -and $after.IsActivated) {
        $detailsText = ("Windows activated successfully. $($atoRes.Output) $($xprRes.Output)".Trim())
        return Add-ResultRow -Tool $ToolName -DisplayName $after.Name -Version "Key ****-$($after.PartialProductKey)" -Method $methodLabel -Status "Activated" -ExitCode 0 -Details $detailsText
    }

    return Add-ResultRow -Tool $ToolName -DisplayName ($(if ($after) { $after.Name } elseif ($before) { $before.Name } else { "Windows OS" })) -Version "" -Method $methodLabel -Status "Failed" -ExitCode $atoRes.ExitCode -Details ("/ato failed: $($atoRes.Output) $($xprRes.Output)$evalNote".Trim())
}

function Install-CertificateFile {
    param(
        [string]$ToolName,
        [string]$SourcePath,
        [string]$StoreName = "Root",
        [string]$FolderToSearch = ""
    )

    $certExts = @('.cer', '.crt', '.der', '.pem')
    $storePath = "Cert:\LocalMachine\$StoreName"
    $certFile = $null
    $extractDir = $null
    $methodLabel = "LocalCert"

    try {
        if (-not [string]::IsNullOrWhiteSpace($SourcePath)) {
            if (-not (Test-Path -Path $SourcePath)) {
                return Add-ResultRow -Tool $ToolName -DisplayName $SourcePath -Version "" -Method "CertSource" -Status "Failed" -ExitCode -1 -Details "Certificate file not found: $SourcePath"
            }
            $certFile = (Resolve-Path -Path $SourcePath).Path
            $methodLabel = "CertSource"
        }
        elseif (-not [string]::IsNullOrWhiteSpace($FolderToSearch) -and (Test-Path -Path $FolderToSearch)) {
            # 1. Look for direct cert files matching Zscaler
            $stagedCert = Get-ChildItem -Path $FolderToSearch -File -ErrorAction SilentlyContinue |
                Where-Object { ($certExts -contains $_.Extension.ToLowerInvariant()) -and ($_.BaseName -match '(?i)zscaler') } |
                Select-Object -First 1

            if ($stagedCert) {
                $certFile = $stagedCert.FullName
                $methodLabel = "LocalCert"
            }
            else {
                # 2. Fallback: look for .zip matching Zscaler containing a cert file
                $stagedZip = Get-ChildItem -Path $FolderToSearch -Filter "*.zip" -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.BaseName -match '(?i)zscaler' } |
                    Select-Object -First 1

                if ($stagedZip) {
                    if ($IsDryRun) {
                        return Add-ResultRow -Tool $ToolName -DisplayName $stagedZip.Name -Version "" -Method "LocalCertZip" -Status "WhatIf (Would Install)" -ExitCode "" -Details "Extract $($stagedZip.FullName) & import certificate into $storePath"
                    }
                    $extractDir = Join-Path -Path $env:TEMP -ChildPath "ToolingCert_$([guid]::NewGuid().ToString('N'))"
                    Write-StepLog "[$env:COMPUTERNAME] Extracting $($stagedZip.Name)..."
                    Expand-Archive -Path $stagedZip.FullName -DestinationPath $extractDir -Force -ErrorAction Stop
                    $innerCert = Get-ChildItem -Path $extractDir -Recurse -File -ErrorAction SilentlyContinue |
                        Where-Object { $certExts -contains $_.Extension.ToLowerInvariant() } |
                        Select-Object -First 1
                    if (-not $innerCert) {
                        return Add-ResultRow -Tool $ToolName -DisplayName $stagedZip.Name -Version "" -Method "LocalCertZip" -Status "Failed" -ExitCode -1 -Details "No .cer/.crt/.der/.pem certificate found inside $($stagedZip.Name)"
                    }
                    $certFile = $innerCert.FullName
                    $methodLabel = "LocalCertZip"
                }
            }
        }

        if (-not $certFile) {
            # If no staged file found, check if a Zscaler cert is already trusted
            $existingCert = Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue |
                Where-Object { $_.Subject -match '(?i)zscaler' } |
                Select-Object -First 1
            if ($existingCert) {
                return Add-ResultRow -Tool $ToolName -DisplayName $existingCert.Subject -Version "Thumb $($existingCert.Thumbprint.Substring(0,8))..." -Method "CertStoreCheck" -Status "AlreadyInstalled" -ExitCode 0 -Details "Already present in $storePath (no staged file found)."
            }
            return Add-ResultRow -Tool $ToolName -DisplayName $ToolName -Version "" -Method "None" -Status "Failed" -ExitCode -1 -Details "No Zscaler certificate (.cer/.crt/.der/.pem or .zip) found in $FolderToSearch."
        }

        $leafName = Split-Path -Path $certFile -Leaf
        $certObj = $null
        try {
            $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certFile)
        }
        catch {
            $certObj = $null
        }

        if ($certObj -and -not [string]::IsNullOrWhiteSpace($certObj.Thumbprint)) {
            $shortThumb = $certObj.Thumbprint.Substring(0, [Math]::Min(8, $certObj.Thumbprint.Length))
            if (Test-Path -Path (Join-Path -Path $storePath -ChildPath $certObj.Thumbprint)) {
                return Add-ResultRow -Tool $ToolName -DisplayName $leafName -Version "Thumb $shortThumb..." -Method "CertStoreCheck" -Status "AlreadyInstalled" -ExitCode 0 -Details "Already installed in $storePath ($($certObj.Subject))."
            }
        }

        if ($IsDryRun) {
            $subjNote = if ($certObj) { " ($($certObj.Subject))" } else { "" }
            return Add-ResultRow -Tool $ToolName -DisplayName $leafName -Version "" -Method $methodLabel -Status "WhatIf (Would Install)" -ExitCode "" -Details "Import $certFile into $storePath$subjNote"
        }

        Write-StepLog "[$env:COMPUTERNAME] Importing certificate $leafName into $storePath..."
        try {
            $imported = Import-Certificate -FilePath $certFile -CertStoreLocation $storePath -ErrorAction Stop
            $thumb = if ($imported -and $imported.Thumbprint) { $imported.Thumbprint.Substring(0, [Math]::Min(8, $imported.Thumbprint.Length)) } elseif ($certObj) { $certObj.Thumbprint.Substring(0, [Math]::Min(8, $certObj.Thumbprint.Length)) } else { "" }
            $verText = if ($thumb) { "Thumb $thumb..." } else { "" }
            $subjText = if ($imported -and $imported.Subject) { $imported.Subject } elseif ($certObj) { $certObj.Subject } else { $leafName }
            return Add-ResultRow -Tool $ToolName -DisplayName $leafName -Version $verText -Method $methodLabel -Status "Installed" -ExitCode 0 -Details "Imported into $storePath ($subjText)."
        }
        catch {
            # Fallback to certutil for PEM bundles / legacy formats
            $certutilExe = Join-Path -Path $env:SystemRoot -ChildPath "System32\certutil.exe"
            $cuRes = Invoke-ProcessWithTimeout -FilePath $certutilExe -ArgumentList "-addstore -f `"$StoreName`" `"$certFile`"" -WaitMs $TimeoutMs
            if (-not $cuRes.TimedOut -and $cuRes.ExitCode -eq 0) {
                return Add-ResultRow -Tool $ToolName -DisplayName $leafName -Version "" -Method "$methodLabel (certutil)" -Status "Installed" -ExitCode 0 -Details "Imported into $storePath via certutil."
            }
            return Add-ResultRow -Tool $ToolName -DisplayName $leafName -Version "" -Method $methodLabel -Status "Failed" -ExitCode $cuRes.ExitCode -Details "Import failed: $($_.Exception.Message) | certutil ExitCode=$($cuRes.ExitCode)."
        }
    }
    catch {
        return Add-ResultRow -Tool $ToolName -DisplayName $ToolName -Version "" -Method $methodLabel -Status "Failed" -ExitCode -1 -Details "Certificate error: $($_.Exception.Message)"
    }
    finally {
        if ($extractDir -and (Test-Path -Path $extractDir)) {
            Remove-Item -Path $extractDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-SearchTerms {
    param([string]$ToolName)

    $aliases = @{
        "sccm"                      = @("Configuration Manager", "SCCM", "System Center Configuration Manager", "SMS Agent Host")
        "configuration manager"     = @("Configuration Manager", "SCCM")
        "servicenow"                = @("ServiceNow", "CMDB")
        "cmdb"                      = @("CMDB", "ServiceNow")
        "oracle enterprise manager" = @("Oracle Enterprise Manager", "Oracle Management Agent", "Cloud Control", "OEM Agent")
        "veeam"                     = @("Veeam Backup", "Veeam B&R")
        "veeam b&r"                 = @("Veeam Backup", "Veeam B&R")
        "ai bot"                    = @("AI BOT", "AIBOT", "AI-BOT")
        "aibot"                     = @("AI BOT", "AIBOT", "AI-BOT")
        "mycloud"                   = @("MyCloud", "My Cloud")
        "iautomate"                 = @("IAutomate", "iAutomate")
        "qualys"                    = @("Qualys Cloud Agent", "QualysAgent", "Qualys")
        "acc"                       = @("Agent Client Collector", "ServiceNow Agent Client Collector", "ACC")
        "defender"                  = @("Microsoft Defender for Endpoint", "WindowsDefenderATP")
        "vscode"                    = @("Visual Studio Code", "VS Code")
        "vs code"                   = @("Visual Studio Code", "VS Code")
        "azurecli"                  = @("Azure CLI")
        "azure cli"                 = @("Azure CLI")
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

function Get-KnownPackageIds {
    param([string]$ToolName)

    $map = @{
        "terraform"       = @{ WinGet = "HashiCorp.Terraform"; Choco = "terraform" }
        "git"             = @{ WinGet = "Git.Git"; Choco = "git" }
        "vscode"          = @{ WinGet = "Microsoft.VisualStudioCode"; Choco = "vscode" }
        "vs code"         = @{ WinGet = "Microsoft.VisualStudioCode"; Choco = "vscode" }
        "azure cli"       = @{ WinGet = "Microsoft.AzureCLI"; Choco = "azure-cli" }
        "azurecli"        = @{ WinGet = "Microsoft.AzureCLI"; Choco = "azure-cli" }
        "7zip"            = @{ WinGet = "7zip.7zip"; Choco = "7zip" }
        "notepad++"       = @{ WinGet = "Notepad++.Notepad++"; Choco = "notepadplusplus" }
        "python"          = @{ WinGet = "Python.Python.3.12"; Choco = "python" }
        "microsoft teams" = @{ WinGet = "Microsoft.Teams"; Choco = "microsoft-teams" }
    }

    $key = $ToolName.ToLowerInvariant()
    if ($map.ContainsKey($key)) { return $map[$key] }
    return $null
}

function Get-StatusFromResult {
    param([int]$ExitCode, [bool]$TimedOut, [string]$ErrDetails)

    if ($TimedOut) { return @{ Status = "TimedOut"; Details = $ErrDetails } }
    if ($ExitCode -eq 0) { return @{ Status = "Installed"; Details = "Completed successfully." } }
    if ($ExitCode -eq 3010) { return @{ Status = "Installed (Reboot Required)"; Details = "Exit code 3010." } }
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
    $safeDetails = Hide-Secrets -Text $Details
    if ($IsJsonMode -and $safeDetails.Length -gt 120) {
        $safeDetails = $safeDetails.Substring(0, 117) + "..."
    }
    return [PSCustomObject]@{
        Server      = $env:COMPUTERNAME
        Tool        = $Tool
        DisplayName = $DisplayName
        Version     = $Version
        Method      = $Method
        Status      = $Status
        ExitCode    = $ExitCode
        Details     = $safeDetails
        Timestamp   = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    }
}

function Install-FromFile {
    param(
        [string]$ToolName,
        [string]$SourcePathOrUrl,
        [string]$ExtraArgs,
        [string]$MethodLabel = "InstallerFile"
    )

    $localFile = $SourcePathOrUrl
    $isUrl = $SourcePathOrUrl -match '^https?://'
    $downloadedTemp = $false
    $cmdInputFile = $null

    if ($isUrl) {
        $uriPath = ([uri]$SourcePathOrUrl).AbsolutePath
        $fileName = [System.IO.Path]::GetFileName($uriPath)
        if ([string]::IsNullOrWhiteSpace($fileName)) { $fileName = "installer_$([guid]::NewGuid().ToString('N')).exe" }
        $localFile = Join-Path -Path $env:TEMP -ChildPath $fileName

        if ($IsDryRun) {
            return Add-ResultRow -Tool $ToolName -DisplayName $fileName -Version "" -Method "InstallerURL" -Status "WhatIf (Would Install)" -ExitCode "" -Details "Download $SourcePathOrUrl & install $ExtraArgs".Trim()
        }

        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Write-StepLog "[$env:COMPUTERNAME] Downloading $fileName..."
            Invoke-WebRequest -Uri $SourcePathOrUrl -OutFile $localFile -UseBasicParsing -ErrorAction Stop
            $downloadedTemp = $true
        }
        catch {
            return Add-ResultRow -Tool $ToolName -DisplayName $fileName -Version "" -Method "InstallerURL" -Status "Failed" -ExitCode "" -Details "Download failed: $($_.Exception.Message)"
        }
    }
    elseif (-not (Test-Path -Path $localFile)) {
        return Add-ResultRow -Tool $ToolName -DisplayName $localFile -Version "" -Method $MethodLabel -Status "Failed" -ExitCode "" -Details "Installer file not found: $localFile"
    }

    $ext = [System.IO.Path]::GetExtension($localFile).ToLowerInvariant()
    if ($ext -eq ".msi") {
        $filePath = "msiexec.exe"
        $argList = "/i `"$localFile`" /qn /norestart $ExtraArgs".Trim()
    }
    elseif ($ext -in ".cmd", ".bat") {
        $filePath = "cmd.exe"
        $innerCmd = if ([string]::IsNullOrWhiteSpace($ExtraArgs)) { "`"$localFile`"" } else { "`"$localFile`" $ExtraArgs" }
        # Feed exact Y (no trailing space, no BOM) + Enter via stdin file so 'set /p' and trailing 'pause' exit cleanly
        if ($IsDryRun) {
            $argList = "/c `"$innerCmd < <answer.txt>`""
        }
        else {
            $cmdInputFile = Join-Path -Path $env:TEMP -ChildPath "ToolingInput_$([guid]::NewGuid().ToString('N')).txt"
            [System.IO.File]::WriteAllText($cmdInputFile, "Y`r`n`r`n", [System.Text.Encoding]::ASCII)
            $argList = "/c `"$innerCmd < `"$cmdInputFile`"`""
        }
    }
    elseif ($ext -eq ".ps1") {
        $filePath = "powershell.exe"
        $argList = if ([string]::IsNullOrWhiteSpace($ExtraArgs)) {
            "-NoProfile -ExecutionPolicy Bypass -File `"$localFile`""
        } else {
            "-NoProfile -ExecutionPolicy Bypass -File `"$localFile`" $ExtraArgs"
        }
    }
    else {
        $filePath = $localFile
        $argList = if (-not [string]::IsNullOrWhiteSpace($ExtraArgs)) { $ExtraArgs } else { "/quiet /norestart" }
    }

    if ($IsDryRun) {
        return Add-ResultRow -Tool $ToolName -DisplayName (Split-Path $localFile -Leaf) -Version "" -Method $MethodLabel -Status "WhatIf (Would Install)" -ExitCode "" -Details "$filePath $argList".Trim()
    }

    Write-StepLog "[$env:COMPUTERNAME] Installing $ToolName from $(Split-Path $localFile -Leaf)..."
    try {
        $res = Invoke-ProcessWithTimeout -FilePath $filePath -ArgumentList $argList -WaitMs $TimeoutMs
        $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
        return Add-ResultRow -Tool $ToolName -DisplayName (Split-Path $localFile -Leaf) -Version "" -Method $MethodLabel -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
    }
    catch {
        return Add-ResultRow -Tool $ToolName -DisplayName (Split-Path $localFile -Leaf) -Version "" -Method $MethodLabel -Status "Failed" -ExitCode -1 -Details "Execution error: $($_.Exception.Message)"
    }
    finally {
        if ($downloadedTemp -and (Test-Path -Path $localFile)) {
            Remove-Item -Path $localFile -Force -ErrorAction SilentlyContinue
        }
        if ($cmdInputFile -and (Test-Path -Path $cmdInputFile)) {
            Remove-Item -Path $cmdInputFile -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-StepLog "[$env:COMPUTERNAME] Checking tools to install: $($Tools -join ', ') (Folder=$InstallersFolder, DryRun=$IsDryRun, IsSystem=$IsSystemAccount)"

# Scan Registry to skip tools that are already installed
$RegPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
)
$InstalledApps = Get-ItemProperty -Path $RegPaths -ErrorAction SilentlyContinue |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_.DisplayName) }

# Locate package managers if available
$chocoCmd = Get-Command -Name "choco" -ErrorAction SilentlyContinue
$wingetCmd = $null
if (-not $IsSystemAccount -or $ForceWinGet) {
    $wingetCmd = Get-Command -Name "winget" -ErrorAction SilentlyContinue
    if (-not $wingetCmd) {
        $wingetExe = Get-ChildItem -Path "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*\winget.exe" -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty FullName
        if ($wingetExe) { $wingetCmd = [PSCustomObject]@{ Source = $wingetExe } }
    }
}

foreach ($Tool in $Tools) {

    # Resolve per-tool config entry once
    $cfgMatch = $ToolConfig.Keys | Where-Object { $_ -ieq $Tool } | Select-Object -First 1
    $cfg = if ($cfgMatch) { $ToolConfig[$cfgMatch] } else { $null }

    # 0. Windows OS Activation (reads defaults from $ToolConfig["WindowsActivation"]; CLI flags override)
    if ($Tool -match '(?i)^(windows\s*activation|win\s*activation|os\s*activation|activation)$') {
        $effectiveKey = if (-not [string]::IsNullOrWhiteSpace($WindowsProductKey)) {
            $WindowsProductKey.Trim()
        } elseif ($cfg -and -not [string]::IsNullOrWhiteSpace($cfg.ProductKey)) {
            $cfg.ProductKey.Trim()
        } else {
            ""
        }
        $effectiveKms = if (-not [string]::IsNullOrWhiteSpace($KmsServer)) {
            $KmsServer.Trim()
        } elseif ($cfg -and -not [string]::IsNullOrWhiteSpace($cfg.KmsServer)) {
            $cfg.KmsServer.Trim()
        } else {
            ""
        }
        $effectivePort = if ($PSBoundParameters.ContainsKey("KmsPort")) {
            $KmsPort
        } elseif ($cfg -and $cfg.KmsPort) {
            [int]$cfg.KmsPort
        } else {
            $KmsPort
        }
        $effectiveAzureKms = if ($PSBoundParameters.ContainsKey("UseAzureKms")) {
            [bool]$UseAzureKms
        } elseif ($cfg -and $null -ne $cfg.UseAzureKms) {
            [bool]$cfg.UseAzureKms
        } else {
            $false
        }
        $Results += Invoke-WindowsActivation -ToolName $Tool -ProductKey $effectiveKey -KmsEndpoint $effectiveKms -Port $effectivePort -PreferAzureKms $effectiveAzureKms -WaitMs $TimeoutMs
        continue
    }

    # 0b. Zscaler Root CA Certificate (auto-finds Zscaler .cer/.crt/.der/.pem or .zip in C:\tools\Tooling)
    if ($Tool -match '(?i)^(zscaler|zscaler\s*cert(ificate)?|zscaler\s*root(\s*ca)?)$') {
        $certSource = if (-not [string]::IsNullOrWhiteSpace($InstallerSource)) {
            $InstallerSource.Trim()
        } elseif ($cfg -and -not [string]::IsNullOrWhiteSpace($cfg.Source)) {
            $cfg.Source.Trim()
        } else {
            ""
        }
        $certStore = if ($cfg -and -not [string]::IsNullOrWhiteSpace($cfg.Store)) { $cfg.Store.Trim() } else { "Root" }
        $Results += Install-CertificateFile -ToolName $Tool -SourcePath $certSource -StoreName $certStore -FolderToSearch $InstallersFolder
        continue
    }

    # 1. Check if already installed (MDE Onboarding, Registry, or CLI in PATH)
    if ($Tool -match '(?i)^(defender|mde|microsoft defender)$') {
        $mdeStatus = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" -Name "OnboardingState" -ErrorAction SilentlyContinue
        if ($mdeStatus -and $mdeStatus.OnboardingState -eq 1) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName "Microsoft Defender for Endpoint" -Version "" -Method "MDECheck" -Status "AlreadyInstalled" -ExitCode 0 -Details "Already onboarded (OnboardingState=1)."
            continue
        }
    }
    $existing = $InstalledApps | Where-Object { Test-ToolMatch -DisplayName $_.DisplayName -ToolName $Tool } | Select-Object -First 1
    if ($existing) {
        $Results += Add-ResultRow -Tool $Tool -DisplayName $existing.DisplayName -Version $existing.DisplayVersion -Method "RegistryCheck" -Status "AlreadyInstalled" -ExitCode 0 -Details "Already present on server."
        continue
    }
    if ($Tool -match '^[A-Za-z0-9_-]+$' -and (Get-Command -Name $Tool -ErrorAction SilentlyContinue)) {
        $cmdInfo = Get-Command -Name $Tool -ErrorAction SilentlyContinue | Select-Object -First 1
        $Results += Add-ResultRow -Tool $Tool -DisplayName $cmdInfo.Name -Version "" -Method "PathCheck" -Status "AlreadyInstalled" -ExitCode 0 -Details "Found at $($cmdInfo.Source)"
        continue
    }

    # Resolve per-tool effective args (-InstallerArgs takes priority over $ToolConfig.Args)
    $effectiveArgs = if (-not [string]::IsNullOrWhiteSpace($InstallerArgs)) {
        $InstallerArgs
    } elseif ($cfg -and -not [string]::IsNullOrWhiteSpace($cfg.Args)) {
        $cfg.Args
    } else {
        ""
    }

    # 2. Explicit -InstallerSource (guarded for single tool above)
    if (-not [string]::IsNullOrWhiteSpace($InstallerSource)) {
        $Results += Install-FromFile -ToolName $Tool -SourcePathOrUrl $InstallerSource -ExtraArgs $effectiveArgs -MethodLabel "InstallerSource"
        continue
    }

    # 3. Per-tool explicit Source in $ToolConfig
    if ($cfg -and -not [string]::IsNullOrWhiteSpace($cfg.Source)) {
        $Results += Install-FromFile -ToolName $Tool -SourcePathOrUrl $cfg.Source -ExtraArgs $effectiveArgs -MethodLabel "ToolConfig"
        continue
    }

    # 4. Staged installer inside C:\tools\Tooling matching the tool name (supports .zip auto-extract)
    if (-not [string]::IsNullOrWhiteSpace($InstallersFolder) -and (Test-Path -Path $InstallersFolder)) {
        # 4a. Check direct installer files first
        $staged = Get-ChildItem -Path $InstallersFolder -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.msi', '.exe', '.cmd', '.bat', '.ps1' -and (Test-ToolMatch -DisplayName $_.BaseName -ToolName $Tool) } |
            Select-Object -First 1
        if ($staged) {
            $Results += Install-FromFile -ToolName $Tool -SourcePathOrUrl $staged.FullName -ExtraArgs $effectiveArgs -MethodLabel "LocalFolder"
            continue
        }

        # 4b. Check .zip files, extract to temp, run installer, and clean up
        $stagedZip = Get-ChildItem -Path $InstallersFolder -Filter "*.zip" -File -ErrorAction SilentlyContinue |
            Where-Object { Test-ToolMatch -DisplayName $_.BaseName -ToolName $Tool } |
            Select-Object -First 1
        if ($stagedZip) {
            if ($IsDryRun) {
                $Results += Add-ResultRow -Tool $Tool -DisplayName $stagedZip.Name -Version "" -Method "LocalZip" -Status "WhatIf (Would Install)" -ExitCode "" -Details "Extract $($stagedZip.FullName) & run installer inside $effectiveArgs".Trim()
                continue
            }

            $extractDir = Join-Path -Path $env:TEMP -ChildPath "ToolingExtract_$([guid]::NewGuid().ToString('N'))"
            try {
                Write-StepLog "[$env:COMPUTERNAME] Extracting $($stagedZip.Name)..."
                Expand-Archive -Path $stagedZip.FullName -DestinationPath $extractDir -Force -ErrorAction Stop

                $extPriority = @('.msi', '.exe', '.cmd', '.bat', '.ps1')
                $innerInstaller = Get-ChildItem -Path $extractDir -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension.ToLowerInvariant() -in $extPriority } |
                    Sort-Object { $extPriority.IndexOf($_.Extension.ToLowerInvariant()) } |
                    Select-Object -First 1

                if ($innerInstaller) {
                    $Results += Install-FromFile -ToolName $Tool -SourcePathOrUrl $innerInstaller.FullName -ExtraArgs $effectiveArgs -MethodLabel "LocalZip"
                }
                else {
                    $Results += Add-ResultRow -Tool $Tool -DisplayName $stagedZip.Name -Version "" -Method "LocalZip" -Status "Failed" -ExitCode -1 -Details "No .msi/.exe/.cmd/.bat/.ps1 found inside $($stagedZip.Name)"
                }
            }
            catch {
                $Results += Add-ResultRow -Tool $Tool -DisplayName $stagedZip.Name -Version "" -Method "LocalZip" -Status "Failed" -ExitCode -1 -Details "Extract failed: $($_.Exception.Message)"
            }
            finally {
                if (Test-Path -Path $extractDir) {
                    Remove-Item -Path $extractDir -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
            continue
        }
    }

    $pkgIds = Get-KnownPackageIds -ToolName $Tool

    # 5. Chocolatey (auto-bootstrap ONLY if -AllowChocoBootstrap is explicitly enabled)
    if ($chocoCmd -or $AllowChocoBootstrap) {
        $chocoPkg = if ($pkgIds -and $pkgIds.Choco) { $pkgIds.Choco } else { $Tool.ToLowerInvariant() -replace '\s+', '-' }
        $chocoArgs = "install $chocoPkg -y --no-progress"

        if ($IsDryRun) {
            $dryDetails = if ($chocoCmd) { "choco $chocoArgs" } else { "Install Chocolatey, then choco $chocoArgs" }
            $Results += Add-ResultRow -Tool $Tool -DisplayName $chocoPkg -Version "" -Method "choco" -Status "WhatIf (Would Install)" -ExitCode "" -Details $dryDetails
            continue
        }

        if (-not $chocoCmd -and $AllowChocoBootstrap) {
            try {
                Write-StepLog "[$env:COMPUTERNAME] Bootstrapping Chocolatey (-AllowChocoBootstrap enabled)..."
                [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                $chocoInstallScript = (New-Object System.Net.WebClient).DownloadString("https://community.chocolatey.org/install.ps1")
                Invoke-Expression $chocoInstallScript *>&1 | Out-Null
                $chocoExe = Join-Path $env:ProgramData "chocolatey\bin\choco.exe"
                if (Test-Path $chocoExe) {
                    $chocoCmd = [PSCustomObject]@{ Source = $chocoExe }
                }
                else {
                    $chocoCmd = Get-Command -Name "choco" -ErrorAction SilentlyContinue
                }
            }
            catch {
                $Results += Add-ResultRow -Tool $Tool -DisplayName $Tool -Version "" -Method "choco" -Status "Failed" -ExitCode "" -Details "Chocolatey bootstrap failed: $($_.Exception.Message)"
                continue
            }
        }

        if ($chocoCmd) {
            Write-StepLog "[$env:COMPUTERNAME] Installing $Tool via Chocolatey ($chocoPkg)..."
            $res = Invoke-ProcessWithTimeout -FilePath $chocoCmd.Source -ArgumentList $chocoArgs -WaitMs $TimeoutMs
            $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
            $Results += Add-ResultRow -Tool $Tool -DisplayName $chocoPkg -Version "" -Method "choco" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
            continue
        }
    }

    # 6. WinGet fallback (only when not running as SYSTEM, unless -ForceWinGet is set)
    if ($wingetCmd) {
        $wgTarget = if ($pkgIds -and $pkgIds.WinGet) { "--id $($pkgIds.WinGet)" } else { "--name `"$Tool`"" }
        $wgArgs = "install $wgTarget --exact --silent --accept-package-agreements --accept-source-agreements"
        if ($IsDryRun) {
            $Results += Add-ResultRow -Tool $Tool -DisplayName $Tool -Version "" -Method "winget" -Status "WhatIf (Would Install)" -ExitCode "" -Details "winget $wgArgs"
        }
        else {
            Write-StepLog "[$env:COMPUTERNAME] Installing $Tool via WinGet..."
            $res = Invoke-ProcessWithTimeout -FilePath $wingetCmd.Source -ArgumentList $wgArgs -WaitMs $TimeoutMs
            $out = Get-StatusFromResult -ExitCode $res.ExitCode -TimedOut $res.TimedOut -ErrDetails $res.Details
            $Results += Add-ResultRow -Tool $Tool -DisplayName $Tool -Version "" -Method "winget" -Status $out.Status -ExitCode $res.ExitCode -Details $out.Details
        }
        continue
    }

    # 7. No installer source or package manager available
    $Results += Add-ResultRow -Tool $Tool -DisplayName $Tool -Version "" -Method "None" -Status "Failed" -ExitCode "" -Details "Not found in $InstallersFolder, no -InstallerSource, and no choco/winget available."
}

# ==============================================================================
# Output Results & Exit Code
# ==============================================================================
$HasFailures = @($Results | Where-Object { $_.Status -in @("Failed", "TimedOut") }).Count -gt 0

if ($IsJsonMode) {
    $json = if ($Results.Count -eq 0) { "[]" } else { ConvertTo-Json -InputObject @($Results) -Depth 3 -Compress }
    Write-Output "INSTALL_JSON_START${json}INSTALL_JSON_END"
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

if ($HasFailures -and -not $IsJsonMode) {
    exit 1
}
