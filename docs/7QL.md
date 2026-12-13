# 7QL — langage de chasse de 7at7utX

Écrit pour : les analystes DFIR qui utilisent 7at7utX et veulent interroger un cas au-delà des vues prêtes à l'emploi.

7QL est un langage en pipeline (dans l'esprit de KQL ou SPL) qui interroge **tous les artefacts d'un cas** : mémoire, données volatiles, journaux, disque, cloud. On l'utilise dans l'onglet **Chasse avancée**, ou depuis la palette de commandes (`Ctrl+K`, puis on tape directement une requête).

```
processus | where ParentName in ("winword.exe", "excel.exe") and Name in ("cmd.exe", "powershell.exe")
          | fields PID, ParentName, Name, CommandLine
```

## Garanties

- **Lecture seule** : chaque requête s'exécute sur une connexion SQLite ouverte en mode `ro`. Une requête ne peut pas modifier la preuve.
- **Aucune injection** : toutes les valeurs sont passées en paramètres, et les noms de champ refusent les guillemets.
- **Délai maximal de 20 s** : une requête trop coûteuse est interrompue avec un message clair. Elle ne bloque pas le serveur.
- **Traçabilité** : chaque requête est inscrite au journal des consultations, avec l'utilisateur et l'IP. Un marquage de résultats est inscrit au journal d'audit chaîné, avec la requête qui l'a produit.
- **Erreurs localisées** : une erreur de syntaxe indique la position fautive dans la requête.

## Sources

| Source | Contenu | Champs unifiés |
|---|---|---|
| `processus` | Processus (mémoire et volatiles de l'agent) | `PID`, `PPID`, `Name`, `ParentName`, `Path`, `CommandLine`, `Owner`, `CreateTime` |
| `connexions` | Connexions réseau (mémoire et volatiles) | `PID`, `Owner`, `LocalAddr`, `LocalPort`, `ForeignAddr`, `ForeignPort`, `State` |
| `dll` | DLL chargées (mémoire) | `PID`, `Process`, `Name`, `Path` |
| `injections` | Régions malfind | `PID`, `Process`, `Protection`, `has_pe_header`, `Tag` |
| `services` | Services (mémoire et volatiles) | `Name`, `State`, `Start`, `Binary` |
| `fichiers` | Handles mémoire, $MFT, fichiers extraits | |
| `evenements` | Journaux Windows (EVTX) | `EventID`, `Channel`, `Computer`, `EventData.*` |
| `persistance`, `execution`, `web`, `email`, `cloud`, `registre`, `memoire` | Catégories entières | |
| `artefacts` | Tout le cas | |

Les champs unifiés masquent les différences de nommage entre sources. Par exemple, `PID` correspond à `PID` en mémoire et à `ProcessId` dans les données volatiles.

## Champs

- **Colonnes communes** : `id`, `ts`, `type`, `category`, `summary`, `user`, `host`, `evidence`, `tags`, `alerts`, `alert`.
- **Données brutes** : n'importe quelle clé de l'artefact. Les clés sont sensibles à la casse (`CommandLine`).
- **Clés imbriquées** : `EventData.LogonType`.
- **Clés avec espaces** : entre accents graves, par exemple `` `Start VPN` ``.

## Opérateurs

| Opérateur | Sens |
|---|---|
| `=` | égal, sans tenir compte de la casse (`Name = "SVCHOST.EXE"` trouve `svchost.exe`) |
| `==` | égal, exact |
| `!=` | différent |
| `<`, `<=`, `>`, `>=` | comparaison numérique (y compris quand le nombre est stocké en texte, comme `EventData.LogonType`) |
| `~` / `!~` | contient / ne contient pas (sans tenir compte de la casse) |
| `=~` | expression régulière (sans tenir compte de la casse) |
| `startswith`, `endswith` | début ou fin de chaîne |
| `in (…)`, `not in (…)` | appartenance à une liste |
| `is null`, `is not null` | présence du champ |
| `and`, `or`, `not`, `( )` | logique |

Un champ seul vaut vrai s'il est présent et non faux : `where alert`, `where has_pe_header`.

**Sémantique des champs absents** : un champ absent ne satisfait aucune comparaison positive. Les négations (`!=`, `!~`, `not in`) sont vraies pour un champ absent.

**Chaînes et antislash** : `\\` donne `\`, et `\"` donne `"`. Tout autre antislash reste littéral, donc un chemin Windows s'écrit tel quel (`Path ~ "\temp\\"`). Dans une expression régulière, un antislash littéral s'écrit `\\\\`, ou plus simplement `\x5c`.

## Fonctions

| Fonction | Effet |
|---|---|
| `lower(x)`, `upper(x)` | change la casse |
| `len(x)` | longueur |
| `basename(x)` | nom de fichier d'un chemin |
| `public(ip)` | vrai pour une adresse routable sur Internet (exclut le privé, le CGNAT, les plages de documentation, le multicast) |
| `private(ip)` | vrai pour une adresse privée, de bouclage ou de lien local |

## Étapes

| Étape | Exemple |
|---|---|
| `where` | `where Name = "rundll32.exe" and CommandLine !~ ","` |
| `search` | `search "rad5163B"` : recherche plein texte (FTS5) dans les artefacts |
| `fields` | `fields PID, Name, len(CommandLine) as longueur` |
| `sort` | `sort longueur desc, PID` |
| `limit` / `head` | `limit 50` (500 par défaut, 5 000 au maximum ; le résultat signale s'il est tronqué) |
| `dedup` | `dedup Name` : garde la première occurrence |
| `stats` | `stats count() as n, dcount(PID), values(Owner) by ForeignAddr` |
| `top` / `rare` | `top 10 Path`, `rare 5 ParentName` : analyse de fréquence (stacking) |

Agrégations disponibles : `count()`, `dcount(x)`, `min(x)`, `max(x)`, `sum(x)`, `avg(x)`, `values(x)`. Après un `stats`, les étapes suivantes portent sur les colonnes produites.

## Exemples

```
# Interpréteurs lancés, regroupés par parent
processus | where Name in ("cmd.exe", "powershell.exe", "wscript.exe") | stats count() as n, values(Name) by ParentName | sort n desc

# Sessions vers Internet par processus et destination
connexions | where public(ForeignAddr) | stats count() as sessions, values(ForeignPort) as ports by Owner, ForeignAddr

# DLL rares hors System32
dll | where Path !~ "\windows\" | top 25 Path

# RDP par adresse source
evenements | where EventID = 4624 and EventData.LogonType = 10 | stats count() by EventData.IpAddress, EventData.TargetUserName
```

## Pack de chasse

L'onglet **Chasse avancée** embarque **38 hypothèses d'analyste** écrites en 7QL. Elles couvrent :

- la dissimulation (DKOM) et l'injection (PE, RWX) ;
- l'usurpation de processus système ;
- les droppers lancés par Office ou par un moteur de script ;
- le PowerShell offensif et les LOLBins ;
- le vol d'identifiants et la suppression des clichés (rançongiciel) ;
- le C2 (ports offensifs, interpréteurs vers Internet, destinations rares) ;
- la persistance ;
- les journaux (effacement, services 7045, RDP public, force brute, Script Block 4104).

Chaque chasse porte :

- sa technique MITRE ATT&CK et sa gravité ;
- sa **justification** ;
- ses **faux positifs connus** ;
- ses **étapes de validation**.

Le bouton « Lancer les N chasses » les exécute toutes, en général en moins d'une seconde, et classe les chasses positives par gravité. **Rien n'est marqué automatiquement** : c'est l'examinateur qui décide.

Vérité terrain : un test automatisé plante une chaîne d'attaque complète et vérifie deux choses. Chaque chasse attendue doit se déclencher, et les binaires Windows légitimes (`smss.exe` sous `\SystemRoot\`, `dasHost.exe`) ne doivent pas être signalés.

## Règles de détection

Une requête qui renvoie des artefacts (sans `stats`, `top` ni `rare`) peut devenir une **règle** : bouton « Promouvoir en règle » de la console (administrateurs), puis page « Règles 7QL ».

- **Déclenchement** : après chaque traitement de preuve, et à la demande sur tous les cas (rétro-chasse).
- **Alerte posée** : `Regle 7QL (<gravité>) : <nom> [<technique>] #<id> v<version>`.
- **Versions** : une modification du nom, de la requête, de la gravité ou de la technique incrémente la version. Une modification de la description seule ne la change pas.
- **Rejeu** : il remplace toutes les alertes de règles du cas. Une règle désactivée ou supprimée voit donc ses alertes disparaître au rejeu suivant.
- **Audit** : chaque application inscrit `rules.applied` dans l'audit chaîné du cas, avec pour chaque règle sa version, l'empreinte SHA-256 de la requête et le nombre de correspondances.

## Multi-cas

`GET /api/hql/multi?q=…&cases=id1,id2` exécute la requête sur les cas lisibles par l'utilisateur (tous par défaut).

- Une colonne `cas` est ajoutée en tête, et `refs` donne `{case_id, id}` pour chaque ligne.
- Les agrégats sont calculés **par cas** : les preuves de cas différents ne sont jamais mélangées.
- Le délai maximal est partagé entre les cas, et un cas en erreur n'interrompt pas les autres.

## Dossier de processus et signatures de shellcode

- `GET /api/cases/{cid}/processes/{aid}/dossier` renvoie la lignée, le score expliqué, le réseau, les injections (hexdump et signatures), les DLL avec leurs indices, la rareté (dans le cas et dans les autres cas accessibles), les chasses qui le ciblent et une chronologie.
- Les signatures de shellcode sont appliquées aux 512 premiers octets de chaque région malfind. Elles sont posées en alerte au traitement et cherchées par la chasse MEM-010, qui fonctionne aussi sur les cas déjà traités.

## API

| Requête | Rôle |
|---|---|
| `GET /api/cases/{cid}/hql?q=…` | Exécute une requête. Renvoie `columns`, `rows`, `ids` (artefacts), `truncated`, `elapsed_ms` et `sql`. |
| `POST /api/cases/{cid}/hql/tag` `{query, tag, note}` | Marque les artefacts renvoyés. L'opération est auditée. |
| `GET /api/cases/{cid}/hunts` | Liste la bibliothèque de chasses. |
| `GET /api/cases/{cid}/hunts/run?ids=` | Exécute le pack, ou une sélection. |
| `GET /api/hql/help` | Aide intégrée : sources, champs, opérateurs. |
