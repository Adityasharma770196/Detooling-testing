# Enterprise Detooling Automation (Azure + GitHub Actions)

Automated, parallel uninstallation ("detooling") of enterprise software and monitoring/security agents across **Azure Windows Virtual Machines** using **GitHub Actions**, **OIDC passwordless authentication**, **Azure VM Run Command**, and **PowerShell**.

---

## Key Features

- **Passwordless Azure Login:** Uses GitHub OIDC + Microsoft Entra ID + User-Assigned Managed Identity (zero stored Azure passwords or client secrets).
- **No Inbound Ports Required:** Executes remotely via `Invoke-AzVMRunCommand`—no RDP (`3389`) or WinRM (`5985/5986`) firewall rules needed.
- **Parallel Execution:** Targets dozens/hundreds of Windows VMs simultaneously using PowerShell background jobs (`-AsJob`).
- **Dry-Run Mode (Safe by Default):** Simulates scans and reports exact uninstall commands without removing anything (`dry_run: true`).
- **Deep Discovery & Special Fallbacks:** Scans 64-bit (`HKLM`), 32-bit (`WOW6432Node`), and per-user (`HKCU`) Windows Registry hives, plus handles special uninstallers (`ccmsetup.exe`, `CsUninstallTool.exe`, Oracle Agent, `pip`, `choco`, and Scheduled Tasks).
- **300-Second Timeout Protection:** Prevents a single hung uninstaller from blocking the entire VM or workflow.
- **Consolidated CSV Reporting:** Merges per-VM JSON outputs into a single `DetoolingReport.csv` and uploads it as a GitHub Actions artifact.

---

## Architecture Overview

```text
[Operator + Repo (servers.csv / Detooling.ps1)]
            │
            ▼
   [GitHub Actions Workflow]
            │  (GitHub OIDC → Entra ID → Managed Identity)
            ▼
[PowerShell Orchestrator: Invoke-AzVMRunCommand -AsJob]
            ├──► Windows VM 1 (Detooling.ps1)
            ├──► Windows VM 2 (Detooling.ps1)
            └──► Windows VM N (Detooling.ps1)
            │
            ▼ (Per-VM JSON wrapped in DETOOL_JSON_START / END)
[Runner Aggregates Results → DetoolingReport.csv Artifact]
```

> For the complete High-Level Design and an editable Draw.io / Mermaid diagram, see [`HLD.md`](./HLD.md).

---

## Repository Structure

| File | Description |
| :--- | :--- |
| `.github/workflows/detooling.yml` | GitHub Actions workflow orchestrating login, target discovery, parallel execution, and reporting. |
| `Detooling.ps1` | PowerShell script executed inside each target Windows VM to scan and silently uninstall tools. |
| `servers.csv` | Optional inventory file listing target VM names and Azure Resource Groups. |
| `HLD.md` | High-Level Design documentation with Draw.io/Mermaid architecture diagram. |

---

## Prerequisites & Setup

### 1. Azure User-Assigned Managed Identity
- Create a **User-Assigned Managed Identity** in Azure.
- Assign the **Virtual Machine Contributor** RBAC role on the target Resource Groups or Subscriptions.
- Add a **Federated Credential** trusting your GitHub repository/branch for OIDC authentication.

### 2. GitHub Repository Secrets
Navigate to **Settings → Secrets and variables → Actions** and add:

| Secret Name | Description |
| :--- | :--- |
| `AZURE_CLIENT_ID` | Client ID of the User-Assigned Managed Identity |
| `AZURE_TENANT_ID` | Microsoft Entra ID Tenant ID |
| `AZURE_SUBSCRIPTION_ID` | Target Azure Subscription ID |
| `CROWDSTRIKE_TOKEN` | *(Optional)* Maintenance token required for tamper-protected CrowdStrike Falcon Sensor |

### 3. Target Inventory (`servers.csv` Example)
```csv
ServerName,ResourceGroup
win-vm-01,rg-prod-app
win-vm-02,rg-prod-app
```

---

## How to Run (GitHub Actions)

1. Go to the **Actions** tab in your GitHub repository.
2. Select **Enterprise Detooling** → **Run workflow**.
3. Provide the inputs:
   - **`tools`**: Comma-separated tool names (e.g., `CrowdStrike, SCCM, Veeam`). Leave blank to target all default tools.
   - **`dry_run`**: Keep `true` for a safe scan; set to `false` to perform actual uninstallations.
   - **`resource_group`**: Target all Windows VMs in an Azure Resource Group (used if `server_list` is empty).
   - **`server_list`**: Path to your CSV inventory file (default: `.\servers.csv`).
   - **`custom_script_paths`**: Optional paths to remove when targeting `Custom Scripts`.
4. Once completed, download the **`DetoolReports`** artifact from the workflow summary page to inspect `DetoolingReport.csv`.

---

## Local Usage (Testing on a Single VM)

You can also run `Detooling.ps1` directly on a Windows server:

```powershell
# Safe dry-run scan (no uninstall)
.\Detooling.ps1 -Tools "Veeam","SolarWinds" -WhatIf

# Actual silent uninstall
.\Detooling.ps1 -Tools "Veeam","SolarWinds"
```