<#
.SYNOPSIS
    Hunts Windows Security Event Logs (4768 & 4769) for AS-REP Roasting and Kerberoasting indicators.
#>

#Requires -RunAsAdministrator

Write-Output "=== Hunting Event ID 4768: AS-REP Roasting (Pre-Authentication Type 0) ==="
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4768 } -MaxEvents 200 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'Pre-Authentication Type:\s+0\b' -and $_.Message -notmatch 'Account Name:\s+\S+\$' } |
    Select-Object -First 5 TimeCreated, Id, Message |
    Format-List

Write-Output "=== Hunting Event ID 4769: RC4 Service Ticket Requests / Downgrade Rejections (0x17) ==="
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4769 } -MaxEvents 200 -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'Ticket Encryption Type:\s+0x17' -and $_.Message -notmatch 'Service Name:\s+(krbtgt|\S+\$)' } |
    Select-Object -First 5 TimeCreated, Id, Message |
    Format-List
