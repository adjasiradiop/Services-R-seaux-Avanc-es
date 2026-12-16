# Restore-PC.ps1 : remet le PC Windows en etat apres le TP SMARTTECH.
# Supprime ce que Setup-Direction.ps1 et le TP ont cree. Relancable sans erreur.
# A lancer en PowerShell administrateur, a la FIN du TP seulement.
#
# Usage :
#   powershell -ExecutionPolicy Bypass -File .\Restore-PC.ps1              (demande confirmation)
#   powershell -ExecutionPolicy Bypass -File .\Restore-PC.ps1 -Simulation  (affiche sans rien supprimer)
param([switch]$Simulation)

$ErrorActionPreference = 'Stop'

# Memes noms que Setup-Direction.ps1
$Groupe      = 'GrpDirection'
$Utilisateur = 'dirwin'
$Dossier     = 'C:\SMARTTECH\Direction'
$Racine      = 'C:\SMARTTECH'
$Partage     = 'Direction'
$RegleFW     = 'SMARTTECH-SMB-445-hote-seul'
$Namespace   = '.glsi.lan'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
         ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "ERREUR : lancer PowerShell en administrateur." -ForegroundColor Red; exit 1 }

function Etape($texte, [scriptblock]$action) {
    Write-Host $texte
    if ($Simulation) { Write-Host "   (simulation : rien n'est supprime)"; return }
    try { & $action } catch { Write-Host "   ! $($_.Exception.Message)" -ForegroundColor Yellow }
}

if (-not $Simulation) {
    Write-Host "Ceci supprime le partage '$Partage', l'utilisateur '$Utilisateur', le groupe '$Groupe'," 
    Write-Host "le dossier '$Dossier' (et son contenu), la regle de pare-feu et la regle NRPT '$Namespace'."
    $rep = Read-Host "Taper OUI pour continuer"
    if ($rep -ne 'OUI') { Write-Host "Annule."; exit 0 }
}

Etape "[1/6] Partage SMB '$Partage'" {
    if (Get-SmbShare -Name $Partage -ErrorAction SilentlyContinue) {
        Remove-SmbShare -Name $Partage -Force
        Write-Host "   - partage supprime"
    } else { Write-Host "   = deja absent" }
}

Etape "[2/6] Dossier '$Dossier'" {
    if (Test-Path $Dossier) {
        Remove-Item -Path $Dossier -Recurse -Force
        Write-Host "   - dossier supprime"
    } else { Write-Host "   = deja absent" }
    if ((Test-Path $Racine) -and -not (Get-ChildItem $Racine -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -Path $Racine -Force
        Write-Host "   - dossier $Racine supprime (vide)"
    }
}

Etape "[3/6] Utilisateur local '$Utilisateur'" {
    if (Get-LocalUser -Name $Utilisateur -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name $Utilisateur
        Write-Host "   - utilisateur supprime"
    } else { Write-Host "   = deja absent" }
}

Etape "[4/6] Groupe local '$Groupe'" {
    if (Get-LocalGroup -Name $Groupe -ErrorAction SilentlyContinue) {
        Remove-LocalGroup -Name $Groupe
        Write-Host "   - groupe supprime"
    } else { Write-Host "   = deja absent" }
}

Etape "[5/6] Regle de pare-feu '$RegleFW'" {
    $r = Get-NetFirewallRule -DisplayName $RegleFW -ErrorAction SilentlyContinue
    if ($r) { $r | Remove-NetFirewallRule; Write-Host "   - regle supprimee" }
    else { Write-Host "   = deja absente" }
}

Etape "[6/6] Regle NRPT '$Namespace'" {
    $r = Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -contains $Namespace }
    if ($r) { $r | Remove-DnsClientNrptRule -Force; Write-Host "   - regle NRPT supprimee" }
    else { Write-Host "   = deja absente" }
    Clear-DnsClientCache
}

Write-Host ""
Write-Host "=== Verification ==="
"Partage    : " + $(if (Get-SmbShare -Name $Partage -ErrorAction SilentlyContinue) { 'PRESENT' } else { 'absent' })
"Dossier    : " + $(if (Test-Path $Dossier) { 'PRESENT' } else { 'absent' })
"Utilisateur: " + $(if (Get-LocalUser -Name $Utilisateur -ErrorAction SilentlyContinue) { 'PRESENT' } else { 'absent' })
"Groupe     : " + $(if (Get-LocalGroup -Name $Groupe -ErrorAction SilentlyContinue) { 'PRESENT' } else { 'absent' })
"Pare-feu   : " + $(if (Get-NetFirewallRule -DisplayName $RegleFW -ErrorAction SilentlyContinue) { 'PRESENTE' } else { 'absente' })
"NRPT       : " + $(if (Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Namespace -contains $Namespace }) { 'PRESENTE' } else { 'absente' })
"SMBv1      : EnableSMB1Protocol = " + (Get-SmbServerConfiguration).EnableSMB1Protocol
Write-Host "Termine."
