<#
 TP SMARTTECH - PC-WIN : cree le partage Windows "Direction".
 A lancer en PowerShell ADMINISTRATEUR. Relancable sans erreur ni doublon.
 Aucun mot de passe dans ce fichier : il est demande a l'ecran (jamais enregistre).
#>
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

$Groupe      = 'GrpDirection'
$Utilisateur = 'dirwin'
$Dossier     = 'C:\SMARTTECH\Direction'
$Partage     = 'Direction'
$Reseau      = '192.168.56.0/24'
$RegleFW     = 'SMARTTECH-SMB-445-hote-seul'
$Admins      = (New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([System.Security.Principal.NTAccount]).Value

Write-Host "[1/7] Groupe local $Groupe"
if (-not (Get-LocalGroup -Name $Groupe -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name $Groupe -Description 'SMARTTECH - direction' | Out-Null
    Write-Host "   + groupe cree"
} else { Write-Host "   = existe deja" }

Write-Host "[2/7] Utilisateur local $Utilisateur"
if (-not (Get-LocalUser -Name $Utilisateur -ErrorAction SilentlyContinue)) {
    $mdp = Read-Host "Choisis un mot de passe pour $Utilisateur (non affiche)" -AsSecureString
    New-LocalUser -Name $Utilisateur -Password $mdp -PasswordNeverExpires -UserMayNotChangePassword -Description 'SMARTTECH - acces partage Direction' | Out-Null
    Write-Host "   + utilisateur cree"
} else { Write-Host "   = existe deja" }
if (-not (Get-LocalGroupMember -Group $Groupe -Member $Utilisateur -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group $Groupe -Member $Utilisateur
    Write-Host "   + $Utilisateur ajoute a $Groupe"
}

Write-Host "[3/7] Dossier $Dossier"
New-Item -ItemType Directory -Path $Dossier -Force | Out-Null

Write-Host "[4/7] Droits NTFS (heritage coupe, aucun acces pour les autres)"
icacls $Dossier /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "${Groupe}:(OI)(CI)M" | Out-Null

Write-Host "[5/7] Partage SMB $Partage (droits de partage : $Groupe = Modifier)"
if (Get-SmbShare -Name $Partage -ErrorAction SilentlyContinue) { Remove-SmbShare -Name $Partage -Force }
New-SmbShare -Name $Partage -Path $Dossier -FullAccess $Admins -ChangeAccess "$env:COMPUTERNAME\$Groupe" -FolderEnumerationMode AccessBased | Out-Null

Write-Host "[6/7] SMBv1 desactive + service Serveur actif"
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false
Set-Service LanmanServer -StartupType Automatic
if ((Get-Service LanmanServer).Status -ne 'Running') { Start-Service LanmanServer }

Write-Host "[7/7] Pare-feu : port 445 seulement depuis $Reseau"
Get-NetFirewallRule -DisplayName $RegleFW -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName $RegleFW -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress $Reseau -Action Allow -Profile Any | Out-Null

Write-Host ""
Write-Host "=== Verification ===" -ForegroundColor Green
Get-SmbShare -Name $Partage | Format-Table Name, Path, FolderEnumerationMode -AutoSize
Get-SmbShareAccess -Name $Partage | Format-Table Name, AccountName, AccessRight -AutoSize
icacls $Dossier
Get-SmbServerConfiguration | Format-List EnableSMB1Protocol, EnableSMB2Protocol
Write-Host "Termine." -ForegroundColor Green
