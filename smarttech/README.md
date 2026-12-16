# TP SMARTTECH (domaine glsi.lan)

Services reseau de la PME SMARTTECH : DHCP (Kea), DNS (BIND9), SSH par cle,
RDP (xrdp), noVNC et partage de fichiers SMB (Samba), pilotes par une matrice
de droits au format YAML. Auteure : Bineta SYLLA (ESP, L3 GLSI).

## Machines et plan d'adressage

| Machine   | Role                       | Adresse        |
|-----------|----------------------------|----------------|
| PC-WIN    | portable Windows 10 Home   | 192.168.56.1   |
| srv       | serveur (Kea, BIND, Samba) | 192.168.56.10  |
| cli-linux | client Ubuntu              | 192.168.56.50  |

Reseau hote uniquement 192.168.56.0/24. Pool DHCP : .100 a .200.
Alias DNS : `fichiers` et `bureau` pointent vers `srv`.
Regle absolue : Kea n'ecoute que sur enp0s8, jamais sur la carte en pont.

## Matrice des droits (spec/matrice-droits.yaml)

| Utilisateur | projets | direction | homes     |
|-------------|---------|-----------|-----------|
| bouki       | rw      | aucun     | le sien   |
| toto        | r       | aucun     | le sien   |
| dg          | rw      | rw        | le sien   |

## Contenu du depot

- `spec/matrice-droits.yaml` : qui accede a quoi
- `scripts/matrice.py` : lecture du YAML et calcul des droits effectifs
- `scripts/provision_samba.py` : cree groupes, utilisateurs, comptes Samba,
  dossiers et smb.conf (relancable sans doublon)
- `tests/tests_smarttech.py` : tests automatises, a lancer depuis cli-linux
- `conf/` : kea-dhcp4.conf, zones BIND, smb.conf, sshd_config

## Secrets

Aucun mot de passe dans le depot. Les mots de passe des comptes sont dans
`/etc/smarttech/secrets.env` (une ligne `utilisateur=motdepasse`, mode 600,
proprietaire root), a creer sur srv et sur cli-linux.

## Utilisation

Sur srv :

    sudo python3 scripts/provision_samba.py [--dry-run]

Sur cli-linux :

    sudo -v
    python3 tests/tests_smarttech.py

Pour ajouter un utilisateur : l'ajouter dans le YAML, ajouter son mot de passe
dans secrets.env sur les deux machines, relancer le script sur srv, copier le
YAML sur cli-linux, puis relancer les tests.

## Securite

SMB3 minimum, signature obligatoire, aucun acces invite, Samba limite au
reseau hote uniquement, chiffrement exige sur `direction`. SSH par cle
uniquement (PasswordAuthentication no).

## Tests

28 tests : DHCP, DNS, SSH, ports, droits generes depuis le YAML, refus de
l'invite, chiffrement (capture tcpdump avant/apres).
