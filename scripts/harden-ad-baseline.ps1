<#
.SYNOPSIS
    Active Directory Domain Controller & Identity Hardening Baseline Script.
.DESCRIPTION
    Remediates high-risk AD posture findings identified via PingCastle and Purple Knight:
    - Enforces Kerberos Pre-Authentication on legacy accounts
    - Enforces AES128/AES256 encryption on SPN-enabled service accounts
    - Clears Schema Admins membership and marks Domain Admins non-delegable
    - Enforces NTLMv2 only (LmCompatibilityLevel = 5)
    - Sets ms-DS-MachineAccountQuota = 0 and enables AD Recycle Bin
    - Strengthens Default Domain Password Policy and disables Print Spooler on DCs
#>

#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$AsRepAccount
)

Import-Module ActiveDirectory

# 1. Enforce Kerberos Pre-Authentication on the designated lab account
Set-ADAccountControl -Identity $AsRepAccount -DoesNotRequirePreAuth $false

# 2. Enforce AES128/AES256 encryption (value 24) on all SPN-enabled user accounts
Get-ADUser -Filter { ServicePrincipalName -like "*" } | ForEach-Object {
    Set-ADUser -Identity $_.SamAccountName -Replace @{ 'msDS-SupportedEncryptionTypes' = 24 }
}

# 3. Empty Schema Admins (should remain empty unless actively extending AD schema)
Get-ADGroupMember -Identity "Schema Admins" | ForEach-Object {
    Remove-ADGroupMember -Identity "Schema Admins" -Members $_ -Confirm:$false
}

# 4. Mark Domain Admins as sensitive and non-delegable
Get-ADGroupMember -Identity "Domain Admins" -Recursive | ForEach-Object {
    Set-ADUser -Identity $_.SamAccountName -AccountNotDelegated $true
}

# 5. Enforce NTLMv2 authentication only (refuse LM and NTLMv1)
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" `
    -Name "LmCompatibilityLevel" -Value 5 -PropertyType DWord -Force | Out-Null

# 6. Prevent non-admin domain workstation joins (MachineAccountQuota = 0)
$DomainDN = (Get-ADDomain).DistinguishedName
Set-ADObject -Identity $DomainDN -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }

# 7. Enable Active Directory Recycle Bin (if not already enabled)
$RecycleBin = Get-ADOptionalFeature -Filter 'Name -like "Recycle Bin Feature"'
if (-not $RecycleBin.EnabledScopes) {
    Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' `
        -Scope ForestOrConfigurationSet -Target (Get-ADDomain).DNSRoot -Confirm:$false
}

# 8. Harden Default Domain Password Policy
Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot `
    -MinPasswordLength 14 -PasswordHistoryCount 24 -LockoutThreshold 5

# 9. Disable Print Spooler service on the Domain Controller
if (Get-Service -Name "Spooler" -ErrorAction SilentlyContinue) {
    Stop-Service -Name "Spooler" -Force -ErrorAction SilentlyContinue
    Set-Service -Name "Spooler" -StartupType Disabled
}

Write-Output "[+] Active Directory baseline hardening completed successfully."
