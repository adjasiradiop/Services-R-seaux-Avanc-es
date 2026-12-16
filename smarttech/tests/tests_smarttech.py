#!/usr/bin/env python3
"""Tests SMARTTECH, a lancer depuis cli-linux : python3 tests/tests_smarttech.py
Les droits testes sont generes a partir de spec/matrice-droits.yaml."""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "scripts"))
import matrice

SRV = "srv.glsi.lan"
SECRETS = "/etc/smarttech/secrets.env"
resultats = []


def run(cmd, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run(cmd, capture_output=True, text=True, env=e,
                       stdin=subprocess.DEVNULL, timeout=40)
    return p.returncode, p.stdout + p.stderr


def test(nom, ok, detail=""):
    resultats.append(bool(ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {nom}")
    if not ok and detail:
        print("       ->", detail.strip().replace("\n", " | ")[:200])


def smb(partage, user, mdp, commande):
    return run(["smbclient", f"//{SRV}/{partage}", "-U", user, "-c", commande],
               env={"PASSWD": mdp})


def tests_reseau():
    print("== DHCP ==")
    rc, o = run(["ip", "-4", "addr", "show"])
    test("DHCP : adresse 192.168.56.50 recue", "192.168.56.50/24" in o, o)
    rc, o = run(["resolvectl", "status"])
    test("DHCP : serveur DNS 192.168.56.10", "192.168.56.10" in o, o)
    test("DHCP : domaine glsi.lan", "glsi.lan" in o, o)

    print("== DNS ==")
    for nom, ip in {"srv.glsi.lan": "192.168.56.10", "pc-win.glsi.lan": "192.168.56.1",
                    "cli-linux.glsi.lan": "192.168.56.50"}.items():
        rc, o = run(["dig", "+short", nom])
        test(f"DNS : {nom} -> {ip}", ip in o.split(), o)
    for alias in ("bureau", "fichiers"):
        rc, o = run(["dig", "+short", f"{alias}.glsi.lan"])
        test(f"DNS : alias {alias} -> srv", "srv.glsi.lan." in o and "192.168.56.10" in o, o)
    rc, o = run(["dig", "+short", "-x", "192.168.56.10"])
    test("DNS inverse : 192.168.56.10 -> srv.glsi.lan.", "srv.glsi.lan." in o, o)

    print("== SSH ==")
    rc, o = run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
                 f"vboxuser@{SRV}", "echo ok"])
    test("SSH : connexion par cle", rc == 0 and "ok" in o, o)
    rc, o = run(["ssh", "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no",
                 "-o", "PreferredAuthentications=password", f"vboxuser@{SRV}", "true"])
    test("SSH : mot de passe refuse", rc != 0 and "Permission denied" in o, o)

    print("== Ports ==")
    for port, nom in ((22, "SSH"), (53, "DNS"), (445, "SMB"), (3389, "RDP"), (6080, "noVNC")):
        rc, o = run(["nc", "-z", "-w", "3", SRV, str(port)])
        test(f"Port {port} ouvert ({nom})", rc == 0, o)
    rc, o = run(["nc", "-z", "-w", "3", SRV, "5901"])
    test("Port 5901 ferme (VNC reserve a srv)", rc != 0)


def lire_secrets():
    rc, o = run(["sudo", "cat", SECRETS])
    if rc != 0:
        sys.exit("ERREUR : impossible de lire " + SECRETS)
    return dict(l.split("=", 1) for l in o.splitlines() if "=" in l and not l.startswith("#"))


def fichier_temp(contenu):
    f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    f.write(contenu + "\n")
    f.close()
    return f.name


def tests_matrice(spec, mdp):
    print("== Droits (generes a partir du YAML) ==")
    local = fichier_temp("test")
    for (u, p), niveau in sorted(matrice.droits_effectifs(spec).items()):
        nom = f"test_{u}.txt"
        if niveau is None:
            rc, o = smb(p, u, mdp[u], "ls")
            test(f"{u} sur {p} : aucun acces", "ACCESS_DENIED" in o, o)
        elif niveau == "r":
            rc, o = smb(p, u, mdp[u], "ls")
            test(f"{u} sur {p} : lecture", rc == 0 and "NT_STATUS" not in o, o)
            rc, o = smb(p, u, mdp[u], f"put {local} {nom}")
            test(f"{u} sur {p} : ecriture refusee", "ACCESS_DENIED" in o, o)
        else:
            rc, o = smb(p, u, mdp[u], f"put {local} {nom}; ls {nom}; del {nom}")
            test(f"{u} sur {p} : lecture et ecriture", rc == 0 and "NT_STATUS" not in o, o)
    os.unlink(local)


def tests_invite():
    print("== Acces invite ==")
    for p in ("projets", "direction"):
        rc, o = run(["smbclient", f"//{SRV}/{p}", "-N", "-c", "ls"])
        test(f"Invite refuse sur {p}", rc != 0, o)


def capture(partage, user, mdp, marqueur):
    """Capture le port 445 pendant un envoi de fichier, compte le marqueur dans la capture."""
    pcap = "/tmp/test_chiffrement.pcap"
    cap = subprocess.Popen(["sudo", "tcpdump", "-Z", "root", "-i", "any", "-w", pcap, "port", "445"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(3)
    local = fichier_temp(marqueur)
    rc, o = smb(partage, user, mdp, f"put {local} cap.txt; del cap.txt")
    os.unlink(local)
    time.sleep(2)
    subprocess.run(["sudo", "pkill", "-INT", "tcpdump"])
    cap.wait()
    rc2, o2 = run(["sudo", "grep", "-a", "-c", marqueur, pcap])
    envoi_ok = rc == 0 and "NT_STATUS" not in o
    return envoi_ok, int(o2.strip()) if o2.strip().isdigit() else -1


def tests_chiffrement(mdp):
    print("== Chiffrement (capture reseau) ==")
    ok, n = capture("projets", "bouki", mdp["bouki"], "MARQUEUR_CLAIR")
    test("projets : contenu visible dans la capture (non chiffre)", ok and n >= 1, f"envoi={ok} occurrences={n}")
    ok, n = capture("direction", "dg", mdp["dg"], "MARQUEUR_CHIFFRE")
    test("direction : contenu invisible dans la capture (chiffre)", ok and n == 0, f"envoi={ok} occurrences={n}")


def main():
    spec = matrice.charger(RACINE / "spec" / "matrice-droits.yaml")
    mdp = lire_secrets()
    tests_reseau()
    tests_matrice(spec, mdp)
    tests_invite()
    tests_chiffrement(mdp)
    reussis = sum(resultats)
    print(f"\nRESULTAT : {reussis}/{len(resultats)} tests reussis")
    sys.exit(0 if reussis == len(resultats) else 1)


if __name__ == "__main__":
    main()
