#!/usr/bin/env python3
"""Provisionne Samba a partir de spec/matrice-droits.yaml.

Cree ou met a jour : groupes, utilisateurs, comptes Samba, dossiers et smb.conf.
Relancable sans erreur ni doublon (idempotent).
Les mots de passe sont lus dans /etc/smarttech/secrets.env (hors depot, mode 600).

Usage : sudo python3 scripts/provision_samba.py [--dry-run]
"""
import argparse
import grp
import os
import pwd
import shutil
import subprocess
import sys
from pathlib import Path

import matrice

RACINE = Path(__file__).resolve().parent.parent
SPEC = RACINE / "spec" / "matrice-droits.yaml"
CONF_DEPOT = RACINE / "conf" / "samba" / "smb.conf"
CONF_SYSTEME = Path("/etc/samba/smb.conf")
SECRETS = Path("/etc/smarttech/secrets.env")

IP_SRV = "192.168.56.10"          # carte hote uniquement de srv
RESEAU = "192.168.56."            # reseau autorise (hosts allow)

DRY = False

ENTETE = """# Genere par scripts/provision_samba.py a partir de spec/matrice-droits.yaml
# NE PAS MODIFIER A LA MAIN : modifier le YAML puis relancer le script.
[global]
   workgroup = GLSI
   server string = SMARTTECH srv.{domaine}
   netbios name = SRV
   server role = standalone server
   security = user

   # Reseau : Samba n'ecoute que sur la carte hote uniquement
   interfaces = 127.0.0.1/8 {ip}/24
   bind interfaces only = yes
   hosts allow = 127. {reseau}
   hosts deny = ALL
   smb ports = 445
   disable netbios = yes

   # Securite : SMB3 minimum, signature obligatoire, aucun acces invite
   server min protocol = SMB3
   client min protocol = SMB3
   server signing = mandatory
   client signing = mandatory
   map to guest = Never
   restrict anonymous = 2

   # Pas d'imprimantes
   load printers = no
   printing = bsd
   printcap name = /dev/null
   disable spoolss = yes

   log file = /var/log/samba/log.%m
   max log size = 1000
"""

HOMES = """[homes]
   path = {chemin}/%S
   browseable = no
   read only = no
   guest ok = no
   valid users = %S
   create mask = 0600
   directory mask = 0700
"""


def sh(cmd, entree=None):
    """Affiche puis execute une commande (rien n'est execute avec --dry-run)."""
    print("   $", " ".join(cmd))
    if not DRY:
        subprocess.run(cmd, input=entree, text=True, check=True)


def lire_secrets():
    if not SECRETS.exists():
        if DRY:
            return {}
        sys.exit(f"ERREUR : {SECRETS} introuvable (voir README, section Secrets).")
    if SECRETS.stat().st_mode & 0o077:
        sys.exit(f"ERREUR : {SECRETS} doit etre en mode 600 (sudo chmod 600 {SECRETS}).")
    mdp = {}
    for ligne in SECRETS.read_text(encoding="utf-8").splitlines():
        ligne = ligne.strip()
        if ligne and not ligne.startswith("#") and "=" in ligne:
            nom, valeur = ligne.split("=", 1)
            mdp[nom.strip()] = valeur
    return mdp


def groupe_existe(nom):
    try:
        grp.getgrnam(nom)
        return True
    except KeyError:
        return False


def utilisateur_existe(nom):
    try:
        pwd.getpwnam(nom)
        return True
    except KeyError:
        return False


def groupes_voulus(spec, droits):
    """Groupes que chaque utilisateur doit avoir : ceux du YAML + celui des partages auxquels il accede."""
    voulus = {u: set(i.get("groupes", [])) for u, i in spec["utilisateurs"].items()}
    for (u, nom_p), niveau in droits.items():
        if niveau:
            voulus[u].add(matrice.groupe_du_partage(spec["partages"][nom_p], spec))
    return voulus


def creer_groupes(spec):
    print("[1/5] Groupes")
    for g in spec["groupes"]:
        if groupe_existe(g):
            print(f"   = {g} existe deja")
        else:
            sh(["groupadd", g])


def creer_utilisateurs(spec, voulus):
    print("[2/5] Utilisateurs et appartenance aux groupes")
    for u in spec["utilisateurs"]:
        if utilisateur_existe(u):
            print(f"   = {u} existe deja")
        else:
            sh(["useradd", "-M", "-N", "-g", "users", "-s", "/usr/sbin/nologin", u])
        actuels = {g for g in spec["groupes"]
                   if groupe_existe(g) and u in grp.getgrnam(g).gr_mem}
        for g in sorted(voulus[u] - actuels):
            sh(["usermod", "-aG", g, u])
        for g in sorted(actuels - voulus[u]):
            sh(["gpasswd", "-d", u, g])


def comptes_samba(spec, mdp):
    print("[3/5] Comptes Samba")
    for u in spec["utilisateurs"]:
        if u not in mdp and not DRY:
            sys.exit(f"ERREUR : aucun mot de passe pour '{u}' dans {SECRETS}")
        p = mdp.get(u, "")
        # -a ajoute le compte ou met a jour son mot de passe : relancable sans erreur
        sh(["smbpasswd", "-s", "-a", u], entree=f"{p}\n{p}\n")


def dossiers(spec):
    print("[4/5] Dossiers")
    for nom_p, p in spec["partages"].items():
        chemin = p["chemin"]
        if p.get("perso"):
            sh(["mkdir", "-p", chemin])
            for u in spec["utilisateurs"]:
                sh(["mkdir", "-p", f"{chemin}/{u}"])
                sh(["chown", f"{u}:users", f"{chemin}/{u}"])
                sh(["chmod", "0700", f"{chemin}/{u}"])
        else:
            g = matrice.groupe_du_partage(p, spec)
            sh(["mkdir", "-p", chemin])
            sh(["chown", f"root:{g}", chemin])
            sh(["chmod", "2770", chemin])


def generer_conf(spec, droits):
    sortie = [ENTETE.format(domaine=spec["domaine"], ip=IP_SRV, reseau=RESEAU)]
    for nom_p, p in spec["partages"].items():
        if p.get("perso"):
            sortie.append(HOMES.format(chemin=p["chemin"]))
            continue
        g = matrice.groupe_du_partage(p, spec)
        lecteurs = [u for u in spec["utilisateurs"] if droits[(u, nom_p)]]
        ecrivains = [u for u in spec["utilisateurs"] if droits[(u, nom_p)] == "rw"]
        lignes = [f"[{nom_p}]", f"   path = {p['chemin']}",
                  "   guest ok = no", "   browseable = yes", "   read only = yes"]
        if lecteurs:
            lignes.append("   valid users = " + " ".join(lecteurs))
        else:
            lignes.append("   available = no")
        if ecrivains:
            lignes.append("   write list = " + " ".join(ecrivains))
        lignes += [f"   force group = {g}", "   create mask = 0660", "   directory mask = 2770"]
        if p.get("chiffrement"):
            lignes.append(f"   smb encrypt = {p['chiffrement']}")
        sortie.append("\n".join(lignes) + "\n")
    return "\n".join(sortie)


def installer_conf(texte):
    print("[5/5] smb.conf")
    if DRY:
        print(texte)
        return
    CONF_DEPOT.parent.mkdir(parents=True, exist_ok=True)
    CONF_DEPOT.write_text(texte, encoding="utf-8")
    subprocess.run(["testparm", "-s", str(CONF_DEPOT)], check=True,
                   stdout=subprocess.DEVNULL)  # arrete le script si smb.conf est invalide
    shutil.copyfile(CONF_DEPOT, CONF_SYSTEME)
    os.chmod(CONF_SYSTEME, 0o644)
    sh(["systemctl", "disable", "--now", "nmbd"])
    sh(["systemctl", "enable", "smbd"])
    sh(["systemctl", "restart", "smbd"])


def main():
    global DRY
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true",
                    help="affiche ce qui serait fait, sans rien modifier")
    DRY = ap.parse_args().dry_run
    if os.geteuid() != 0 and not DRY:
        sys.exit("ERREUR : lancer avec sudo.")
    spec = matrice.charger(SPEC)
    droits = matrice.droits_effectifs(spec)
    voulus = groupes_voulus(spec, droits)
    mdp = lire_secrets()
    creer_groupes(spec)
    creer_utilisateurs(spec, voulus)
    comptes_samba(spec, mdp)
    dossiers(spec)
    installer_conf(generer_conf(spec, droits))
    print("Termine.")


if __name__ == "__main__":
    main()
