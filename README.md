# TP SMARTTECH : intégration des services réseaux autour d'un partage SMB/Samba

**Module :** Services Réseaux Avancés
**Professeur :** Dr Kéba Gueye
**Établissement :** Université Cheikh Anta Diop de Dakar, École Supérieure Polytechnique (ESP), L3 GLSI, 2026-2027
**Auteure :** Adja Sira Diop

Ce dépôt contient les fichiers de configuration, les scripts et les tests du TP SMARTTECH. Les services DHCP (Kea), DNS (Bind9), SSH, RDP et noVNC fonctionnent ensemble autour d'un partage de fichiers SMB/Samba pour la PME SMARTTECH (domaine `glsi.lan`).

## 1. Architecture

```
                 Réseau VirtualBox Host-Only 192.168.56.0/24
   +---------------------+      +----------------------+      +----------------------+
   | PC-WIN (Windows 11) |      | srv (Ubuntu Server)  |      | cli-linux (Ubuntu)   |
   | 192.168.56.1        |<---->| 192.168.56.10        |<---->| 192.168.56.50 (DHCP) |
   | partage "Direction" |      | Kea, Bind9, SSH,     |      | client, tests auto   |
   |                     |      | Samba, XRDP, noVNC   |      |                      |
   +---------------------+      +----------+-----------+      +----------------------+
                                           |
                                  carte en pont (Internet seulement,
                                  Kea n'y écoute jamais)
```

Le serveur DHCP intégré de VirtualBox est supprimé : Kea, sur srv, est le seul à distribuer les adresses.

## 2. Plan d'adressage

| Machine | Système | Adresse | Nom DNS | Rôle |
|---|---|---|---|---|
| PC-WIN | Windows 11 | 192.168.56.1 | pc-win.glsi.lan | poste d'administration, partage Windows `Direction` |
| srv | Ubuntu Server | 192.168.56.10 | srv.glsi.lan, alias `fichiers.glsi.lan` et `bureau.glsi.lan` | DHCP, DNS, SSH, Samba, RDP, noVNC |
| cli-linux | Ubuntu Desktop | 192.168.56.50 (réservation DHCP) | cli-linux.glsi.lan | client et tests |

Pool DHCP : 192.168.56.100 à 192.168.56.150. DNS distribué : 192.168.56.10. Domaine : `glsi.lan`.

## 3. Services

| Service | Machine | Détail |
|---|---|---|
| Kea DHCPv4 | srv | écoute sur la carte Host-Only uniquement, réservation 192.168.56.50 pour cli-linux |
| Bind9 | srv | zone `glsi.lan` directe et inverse, alias `fichiers` et `bureau` vers srv |
| SSH | srv | clé uniquement, mot de passe refusé (`conf/ssh/00-smarttech.conf`) |
| Samba | srv | partages `projets`, `direction`, `homes` ; SMB3 minimum, signature obligatoire, chiffrement exigé sur `direction`, aucun invité, accès limité à 192.168.56.0/24 |
| Partage Windows | PC-WIN | `C:\Shares\Direction`, groupe `Direction`, droits NTFS, SMBv1 désactivé, chiffrement SMB actif |
| noVNC | srv | `http://bureau.glsi.lan:6080/vnc.html` (TigerVNC sur 127.0.0.1:5901, non exposé) |
| XRDP | srv | port 3389, voir la section « Limite connue » |

Côté Windows, les noms `.glsi.lan` sont résolus par une règle ciblée : `Add-DnsClientNrptRule -Namespace ".glsi.lan" -NameServers "192.168.56.10"`. Côté Linux, cli-linux monte `//pc-win.glsi.lan/Direction` de façon permanente (SMB 3.1.1, chiffrement, automontage systemd) avec un fichier d'identifiants en permissions 600.

## 4. Matrice des droits

Elle est décrite dans `spec/matrice-droits.yaml` et appliquée par le script de provisionnement.

| Utilisateur | Groupes | `projets` | `direction` |
|---|---|---|---|
| bouki | glsi | lecture et écriture | aucun accès |
| toto | glsi | lecture seule | aucun accès |
| dg | glsi, direction | lecture et écriture | lecture et écriture |
| invité | aucun | refusé | refusé |

## 5. Contenu du dépôt

```
conf/
  bind/named.conf.local, named.conf.options   configuration DNS
  kea/kea-dhcp4.conf                          configuration DHCP
  ssh/00-smarttech.conf                       durcissement SSH
spec/matrice-droits.yaml                      matrice des droits
scripts/
  matrice.py                                  lecture de la matrice
  provision_samba.py                          utilisateurs, groupes, comptes Samba, dossiers (relançable)
tests/tests_smarttech.py                      tests automatisés
README.md
```

## 6. Utilisation

**Provisionner Samba depuis la matrice** (sur srv, relançable sans doublon) :

```bash
sudo python3 scripts/provision_samba.py
```

**Lancer les tests** (sur cli-linux, une seule commande) :

```bash
python3 tests/tests_smarttech.py
```

**Ajouter un utilisateur** : ajouter son entrée dans `spec/matrice-droits.yaml`, relancer le script de provisionnement sur srv, puis relancer les tests sur cli-linux.

## 7. Résultats des tests

`28/28` tests réussis.

| Catégorie | Tests |
|---|---|
| DHCP (adresse, serveur DNS, domaine) | 3 |
| DNS (directs, alias, inverse) | 6 |
| SSH (connexion par clé, mot de passe refusé) | 2 |
| Ports (22, 53, 445, 3389, 6080 ouverts ; 5901 fermé) | 6 |
| Droits générés à partir du YAML | 7 |
| Accès invité refusé (projets, direction) | 2 |
| Chiffrement par capture réseau | 2 |

La preuve du chiffrement repose sur une capture `tcpdump` (port 445) : le contenu envoyé vers `projets` est visible, celui envoyé vers `direction` ne l'est pas.

## 8. Sécurité et secrets

- Aucun mot de passe dans le dépôt, les captures ou le rapport.
- Les secrets sont conservés hors dépôt dans `/etc/smarttech/secrets.env` (permissions 600).
- Samba est limité au réseau Host-Only, sans accès invité, en SMB3 minimum avec signature obligatoire.
- Le port VNC 5901 n'écoute que sur 127.0.0.1 ; seul noVNC (6080) est exposé.

## 9. Limite connue : RDP

XRDP est actif et le port 3389 écoute, mais l'authentification depuis le client Windows (mstsc) échoue avec « User does not exist or could not be authenticated ». Vérifications effectuées : compte valide, configuration PAM standard, `pamtester xrdp-sesman sira authenticate` réussi, configuration XRDP par défaut. La cause n'a pas été identifiée. L'accès graphique distant est assuré par noVNC.

## 10. Branches

Le travail est sur la branche `Sira-Smarttech`. La branche `main` n'est pas modifiée.
