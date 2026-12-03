# Reset-kbrtgt

Réinitialisation automatisée et contrôlée du mot de passe du compte `krbtgt` d'un domaine Active Directory, en **deux resets** espacés (le compte garde un historique de 2 mots de passe).

## Fonctionnement

| Étape | Condition | Action |
|---|---|---|
| Pré-contrôles | à chaque exécution | RPC (`rpcping`) + santé de réplication sur chaque DC inscriptible ; arrêt si KO |
| Reset n°1 | mot de passe plus vieux que `-FirstResetAgeDays` (29 j) | reset sur le PDC, réplication ciblée de l'objet, vérification sur chaque DC |
| Reset n°2 | reset n°1 fait par le script depuis au moins `-SecondResetDelayHours` (120 h) | idem |

- Les RODC sont exclus (ils ont leur propre compte `krbtgt_XXXXX`).
- Garde-fou : jamais deux resets à moins de `-SecondResetDelayHours` d'intervalle, même avec `-Force` (minimum 10 h, durée de vie par défaut d'un TGT).
- L'étape du cycle est mémorisée dans `krbtgt-reset-State.json`. Si le mot de passe a été changé par un autre moyen, cet état est ignoré.

## Utilisation

```powershell
# Simulation (aucune modification)
.\reset-krbtgt.ps1 -WhatIf

# Exécution (tâche planifiée quotidienne recommandée, compte Admins du domaine)
.\reset-krbtgt.ps1 -Confirm:$false
```

Codes de sortie : `0` OK / rien à faire, `1` pré-contrôle ou reset en échec, `2` reset fait mais nouvelle clé absente d'au moins un DC.

Journal : `krbtgt-reset-Log.txt` à côté du script (ou `-LogPath`).

## Prérequis

- Module PowerShell `ActiveDirectory` (RSAT), Windows PowerShell 5.1 ou PowerShell 7.
- `rpcping.exe` dans le PATH.
- Droits de reset sur `krbtgt` (Admins du domaine).
