"""Lecture de spec/matrice-droits.yaml et calcul des droits effectifs.

Module partage par le script de provisionnement (sur srv) et par les tests
(sur cli-linux) : les deux partent de la meme source, le fichier YAML.
"""
import yaml

NIVEAUX = {"none": 0, "r": 1, "rw": 2}


def charger(chemin):
    """Lit le YAML et verifie qu'il est coherent."""
    with open(chemin, encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    verifier(spec)
    return spec


def verifier(spec):
    groupes = spec.get("groupes", [])
    utilisateurs = spec.get("utilisateurs", {})
    for nom, infos in utilisateurs.items():
        for g in infos.get("groupes", []):
            if g not in groupes:
                raise ValueError(f"utilisateur {nom} : groupe inconnu '{g}'")
    for nom, p in spec.get("partages", {}).items():
        for cle, niveau in p.get("acces", {}).items():
            if niveau not in NIVEAUX:
                raise ValueError(f"partage {nom} : droit invalide '{niveau}' pour {cle}")
            if cle not in groupes and cle not in utilisateurs:
                raise ValueError(f"partage {nom} : '{cle}' n'est ni un groupe ni un utilisateur")
        if not p.get("perso") and groupe_du_partage(p, spec) is None:
            raise ValueError(f"partage {nom} : il faut au moins un groupe dans 'acces'")


def groupe_du_partage(partage, spec):
    """Groupe Linux proprietaire du dossier : le premier groupe cite dans 'acces'."""
    for cle in partage.get("acces", {}):
        if cle in spec.get("groupes", []):
            return cle
    return None


def droits_effectifs(spec):
    """Renvoie {(utilisateur, partage): 'rw' | 'r' | None} pour les partages de dossiers."""
    res = {}
    for nom_p, p in spec.get("partages", {}).items():
        if p.get("perso"):
            continue
        acces = p.get("acces", {})
        for u, infos in spec.get("utilisateurs", {}).items():
            niveau = None
            for g in infos.get("groupes", []):
                d = acces.get(g)
                if d in ("r", "rw") and (niveau is None or NIVEAUX[d] > NIVEAUX[niveau]):
                    niveau = d
            if u in acces:  # une regle sur l'utilisateur remplace celle du groupe
                niveau = None if acces[u] == "none" else acces[u]
            res[(u, nom_p)] = niveau
    return res
