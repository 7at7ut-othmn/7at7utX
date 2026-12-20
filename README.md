<p align="center">
  <img src="docs/images/logo.jpg" alt="7at7utX" width="180">
</p>

<h1 align="center">7at7utX</h1>
<p align="center"><b>Memory. Malware. Truth.</b><br>
Plateforme d'investigation numérique (DFIR) hors-ligne, sous Windows : analyse de postes Windows et de machines Linux (mémoire vive et disques), détection de malwares, enquête automatique et rapports d'incident signés.</p>

<p align="center">
  <a href="../../raw/main/7at7utX-Setup.exe"><b>⬇ Télécharger l'installeur</b></a> ·
  <a href="docs/GUIDE-UTILISATEUR.md">Guide d'utilisation</a> ·
  <a href="docs/LINUX.md">Preuves Linux</a> ·
  <a href="docs/7QL.md">Langage de chasse 7QL</a> ·
  <a href="docs/VALIDATION.md">Résultats de validation</a>
</p>

---

## Sommaire
- [En bref](#en-bref)
- [Installation](#installation)
- [Premier démarrage](#premier-démarrage)
- [Fonctionnalités](#fonctionnalités)
- [Ce que contient un rapport d'incident](#ce-que-contient-un-rapport-dincident)
- [Formats de preuves pris en charge](#formats-de-preuves-pris-en-charge)
- [Sécurité et garanties forensiques](#sécurité-et-garanties-forensiques)
- [Fiabilité mesurée](#fiabilité-mesurée)
- [Limites connues](#limites-connues)
- [Configuration requise](#configuration-requise)
- [Vérifier l'installeur](#vérifier-linstalleur)
- [Licences des composants tiers](#licences-des-composants-tiers)

---

## En bref

7at7utX analyse une **image mémoire** ou une **collecte disque** d'un poste Windows ou d'une machine Linux et répond à la question : *ce poste a-t-il été compromis, par quoi, depuis quand, et que faut-il faire ?*

- **Tout reste sur votre poste.** Aucune donnée n'est envoyée à un service tiers ; l'outil fonctionne sans Internet (air-gap). Seule exception, désactivable : les symboles du noyau de la machine analysée sont téléchargés s'ils manquent, ce qui révèle sa version, jamais son contenu.
- **Une seule installation.** Volatility 3, les règles YARA et Sigma, le moteur de rapport et l'interface sont embarqués : rien d'autre à installer.
- **Pour l'analyste comme pour la direction.** Le résultat est donné en clair (« Oui, ce poste a été piraté »), puis justifié preuve par preuve dans un rapport d'incident en 7 parties.

```
 Image mémoire (.mem .vmem .raw .dmp .lime)  ─┐
 Collecte d'agent / KAPE (ZIP, dossier)      ─┼─▶  7at7utX  ─▶  verdict en clair
 Image disque (E01, raw), journaux, exports   ─┘     │          rapport d'incident signé (HTML / PDF / Word)
                                                     │          IOC (CSV, STIX 2.1, MISP)
                                                     └────────▶ chasse 7QL, timeline, graphe d'attaque
```

## Installation

1. Téléchargez **[`7at7utX-Setup.exe`](../../raw/main/7at7utX-Setup.exe)** (environ 55 Mo).
2. Vérifiez son empreinte SHA-256 (voir [Vérifier l'installeur](#vérifier-linstalleur)).
3. Lancez l'installeur et suivez l'assistant (français ou anglais).
   - Installation **par utilisateur** : aucun droit administrateur n'est demandé.
   - Raccourci dans le menu Démarrer, raccourci Bureau en option.
   - Désinstallation depuis *Paramètres › Applications installées*.

> Windows SmartScreen peut afficher « Windows a protégé votre ordinateur », car l'installeur n'est pas signé par un certificat commercial. Cliquez sur *Informations complémentaires › Exécuter quand même*, après avoir vérifié l'empreinte.

## Premier démarrage

1. Ouvrez **7at7utX** depuis le menu Démarrer : l'interface s'ouvre dans une fenêtre, sans navigateur.
2. Au premier lancement, un compte **admin** est créé avec un mot de passe provisoire. La page de connexion l'affiche dans la carte **Premier démarrage**, avec un bouton **Copier** et un bouton **Remplir automatiquement**. Cette carte n'apparaît que sur le poste où tourne 7at7utX.
   À la première connexion, vous devez choisir votre propre mot de passe (12 caractères minimum). Le mot de passe provisoire et le fichier `%LOCALAPPDATA%\7at7utX\data\PREMIER-DEMARRAGE.txt` sont alors supprimés.
3. Créez un **cas**, ajoutez une **preuve** (par exemple une image mémoire `.mem`), et laissez le traitement se faire. Une barre de 0 à 100 % suit l'envoi du fichier puis l'analyse, étape par étape, jusqu'à « terminée ».
4. L'onglet **Résultat** donne la réponse ; l'onglet **Rapport** produit le rapport d'incident.

**Mot de passe oublié ?** Le bouton de la page de connexion affiche un code à usage unique dans votre session Windows et permet de choisir un nouveau mot de passe. Les cas sont conservés.

Les données (cas, bases, rapports) sont dans `%LOCALAPPDATA%\7at7utX\data`. Sauvegardez ce dossier.

Le guide complet est dans [docs/GUIDE-UTILISATEUR.md](docs/GUIDE-UTILISATEUR.md).

## Fonctionnalités

### Analyse de la mémoire vive
- **14 analyses Volatility 3** en parallèle : processus (actifs, cachés, terminés), lignes de commande, comptes, DLL, modules non liés, connexions réseau, code injecté, services, handles, mutex, fichiers ouverts.
- **Identification de familles de malwares** en mémoire par signatures YARA : Cobalt Strike (avec extraction de la configuration du beacon : serveur C2, port, watermark), AsyncRAT, njRAT, NimPlant, MasonRAT, Meterpreter, Mimikatz.
- **Détection comportementale, sans signature** :
  - DLL chargée de façon réflexive (image PE complète dans une région privée, même déclarée en lecture/écriture, que malfind ne voit pas) ;
  - stubs de chargeur réflectif (`MZARUH`, `MZ + call $+5`), prologues de shellcode, en-têtes PE effacés ;
  - module système écrasé (*module stomping*) ;
  - processus caché (DKOM), parent anormal, usurpation de nom, exécutable dans le profil utilisateur ;
  - balises C2 (communications répétées et périodiques vers un même serveur).
- **Nature et confiance par processus** : *binaire malveillant*, *processus légitime injecté* (à traiter en mémoire, pas à supprimer), *chargeur*, *lancé par le malware*, *application exploitée*, *anomalie à confirmer* — chacun avec un niveau de confiance de 0 à 100 %.
- **Extraction** des binaires et des régions injectées depuis l'image, hachés, sans écrire le code malveillant en clair sur le disque d'analyse.

### Machines Linux (mémoire et disques)
- **Disques** : ext2/3/4, XFS, Btrfs, LVM, RAID logiciel. Connexions SSH, comptes, sudo, journal systemd, cron, services, historiques, modules, binaires système modifiés.
- **Mémoire** : processus, connexions, commandes tapées, programmes déguisés ou effacés du disque, shells inverses.
- **Rootkits noyau** : modules cachés, appels système, fonctions (ftrace), filtres réseau et clavier détournés, avec le nom du module responsable.
- Détails, limites et validation : [docs/LINUX.md](docs/LINUX.md).

### Enquête automatique (« pilote automatique »)
- Part des processus les plus suspects, suit leur descendance, leurs connexions et l'infrastructure de l'attaquant, et reconstitue la chaîne d'attaque.
- Ne propage pas la suspicion aux enfants ordinaires d'un processus légitime injecté (explorateur, navigateur), ni au trafic web normal.
- **Contre-expertise intégrée** : chaque constat est confronté à des hypothèses alternatives (faux positif, acquisition pendant l'activité, logiciel de sécurité).
- **Rejouable** : une analyse peut être rejouée et vérifiée étape par étape (empreinte de reproductibilité).

### Chasse et détection
- **7QL**, langage de chasse en pipeline (dans l'esprit de KQL/SPL), en lecture seule sur tous les artefacts d'un cas — [documentation](docs/7QL.md).
- **51 hypothèses de chasse** prêtes à l'emploi (injection, persistance, mouvement latéral, accès aux identifiants, exfiltration…), associées à MITRE ATT&CK.
- **Moteur Sigma** : règles intégrées + paquet SigmaHQ (≈ 2 100 règles Windows) appliqués aux journaux et aux processus issus de la mémoire.
- **Une trentaine de détections heuristiques** : effacement de journaux, PowerShell encodé, LOLBins, dump de LSASS, suppression des clichés VSS, timestomping…
- **IOC et YARA** sur tous les fichiers collectés ; chasse sur plusieurs cas.

### Collecte
- **Agent de collecte** Windows (avec ou sans connexion au serveur) : volatiles, journaux, registre, `$MFT`, `$UsnJrnl`, clichés VSS, capture mémoire.
- **Compatible KAPE** : lecture des cibles `.tkape` et modules `.mkape` du dépôt KapeFiles, cibles composées (`KapeTriage`, `!SANS_Triage`…), journaux de copie vérifiés à l'import.

### Restitution
- **Rapport d'incident en 7 parties** (HTML, PDF, Word), signé (Ed25519), avec IOC, chronologie, ATT&CK et recommandations.
- **Accents et langage clair** : résumé pour la direction, lexique des termes techniques.
- **Exports** : super-timeline, STIX 2.1, MISP, JSON, CSV d'IOC.
- **Timeline unifiée**, **graphe d'investigation**, **matrice ATT&CK**, comparaison avant/après.
- **Traçabilité** : droits par cas (responsable, analyste, lecteur), commentaires, double validation des actions de réponse.

## Ce que contient un rapport d'incident

| Partie | Contenu |
|---|---|
| 1. Synthèse | Verdict, période, poste, familles identifiées, résumé pour la direction |
| 2. Processus malveillants | Chemin, ligne de commande, compte, **nature et confiance**, raisons, binaires extraits et empreintes |
| 3. Réseau | Serveurs C2, balises, connexions de l'implant |
| 4. Persistance et code injecté | Services, clés Run, tâches, régions injectées, modules écrasés |
| 5. Chronologie | Déroulé de l'attaque horodaté (UTC) |
| 6. IOC et ATT&CK | Indicateurs à bloquer et à rechercher, techniques MITRE |
| 7. Recommandations | Actions triées (urgent, important, conseil), commandes de reproduction |

## Formats de preuves pris en charge

| Source | Contenu exploité |
|---|---|
| Image mémoire Windows (`.mem`, `.vmem`, `.raw`, `.dmp`, `.lime`, core dump VirtualBox/QEMU `.elf`, VMware `.vmsn`/`.vmss`) | Processus, injections, réseau, familles, configuration C2, handles, services |
| Image mémoire Linux (raw, LiME, ELF, VMware, AVML) | Processus, réseau, historique bash, modules et tables du noyau, rootkits |
| Journaux `.evtx` | Connexions, services, tâches, PowerShell 4103/4104, Sysmon, Defender… |
| Registre (SYSTEM, SOFTWARE, SAM, NTUSER.DAT, Amcache…) | ShimCache, Amcache, BAM, UserAssist, USB, persistance, MRU |
| `$MFT`, `$UsnJrnl`, Prefetch, LNK, Jump Lists, Corbeille | Fichiers (y compris supprimés), exécutions, timestomping, chiffrement de masse |
| Navigateurs (Chrome, Edge, Brave, Firefox) | Visites, téléchargements, redirections |
| SRUM, tâches planifiées, WMI, BITS, historique PowerShell | Exfiltration, persistance furtive, commandes tapées |
| Messagerie (`.eml`, `.msg`, `.mbox`, `.pst`) | Chaîne Received, SPF/DKIM/DMARC, pièces jointes, hameçonnage |
| Serveurs web (Apache, IIS, nginx, Tomcat) | sqlmap, injection de commande, webshells |
| Disques Linux (ext2/3/4, XFS, Btrfs, LVM, RAID logiciel) | Journaux, comptes, SSH, sudo, persistance, paquets, inventaire des fichiers |
| macOS, Microsoft 365, Entra ID, Google Workspace | Connexions, persistance, règles de boîte, consentements OAuth |
| Images disque : E01/Ex01, VMDK, VHD, VHDX, VDI, QCOW2, raw (`.dd`, `.img`, `.001` découpé, ou sans extension) | Extraction par profil ou par cibles KAPE |
| Archives : ZIP, 7z, RAR/RAR5, tar, gz, bz2, xz — protégées par mot de passe et imbriquées comprises | Ouvertes automatiquement ; les images mémoire et disque qu'elles contiennent sont analysées |

## Sécurité et garanties forensiques

- **Les preuves ne sont jamais modifiées** : SHA-256 calculé à l'import et comparé aux empreintes d'origine quand elles sont fournies, lecture seule, copies avant lecture des bases et des ruches.
- **Journal d'audit chaîné par hash** : toute modification a posteriori est détectée ; rapport signé et vérifiable indépendamment.
- **Comptes protégés** : mots de passe PBKDF2-SHA256, double authentification TOTP, LDAP/AD en option, protection CSRF, interface sans injection HTML.
- **Droits par cas** et journal des consultations (qui a ouvert quoi, depuis quelle IP).

## Fiabilité mesurée

Les résultats ci-dessous sont publiés tels qu'ils ont été mesurés, y compris les échecs. Détails : [docs/VALIDATION.md](docs/VALIDATION.md).

**Jeu de développement** — *Memory Forensics Attack Simulation Dataset* (6 images Windows 10) : 5 attaques sur 5 identifiées (NimPlant, Cobalt Strike ×2, AsyncRAT, MasonRAT) avec leurs serveurs C2, aucun faux positif sur l'image saine. Les règles ont été ajustées sur ces images : ce résultat **n'est pas** une mesure de fiabilité sur des attaques inconnues.

**Test à l'aveugle** — 3 images jamais vues, vérité terrain fixée avant l'analyse :

| Image | Résultat |
|---|---|
| Zeus (Windows XP) | ✅ Détecté : processus injectés retrouvés, serveur C2 identifié ; 2 faux positifs |
| WannaCry (Windows 7) | ❌ Manqué : l'échantillon est signalé « suspect » mais n'atteint pas le seuil |
| Alina (Windows 7) | ❌ Manqué : le processus est signalé « suspect » mais n'atteint pas le seuil |

Ces échecs ne sont pas encore corrigés (voir [Limites connues](#limites-connues)).

**Mémoires Linux infectées** — jeu CrySyS, 55 images portant chacune un rootkit noyau réel : 50 identifiés et nommés, 5 signalés comme activité suspecte, aucun manqué. Les règles ont été ajustées sur ces images (4 n'étaient pas signalés au premier passage) : ce n'est **pas** un taux attendu sur un rootkit inconnu.

## Limites connues

- **Réglages encore trop prudents sur des attaques inconnues** : un binaire lancé depuis le profil utilisateur ou le Bureau peut rester au stade « suspect ». Consultez toujours la liste des processus suspects, pas seulement le verdict.
- **Familles reconnues par signature** : 7 familles seulement ; les autres ne sont détectées que par leur comportement.
- **Windows XP** : seuls les symboles du noyau de XP SP2 x86 sont inclus ; pour les autres versions, fournir le pack de symboles Volatility (variable `VIGIE_VOL_SYMBOLS`). Pas d'analyse réseau sur XP.
- **Mémoire Linux** : les symboles du noyau exact sont nécessaires. Ils sont téléchargés pour la plupart des noyaux Debian et Ubuntu ; pour CentOS et Oracle Linux, il faut les fournir. Format AVML non testé sur une image réelle.
- **Disques Linux** : volumes LUKS non déchiffrés ; comparaison des binaires aux paquets pour Debian/Ubuntu seulement.
- **Un seul compte dans la version installée** : la création d'autres comptes analystes depuis l'interface n'est pas encore disponible.
- **Non validé en conditions réelles** : collecte en administrateur et actions de réponse de l'agent, images E01, exports cloud réels.

## Configuration requise

| | Minimum | Conseillé |
|---|---|---|
| Système | Windows 10 64 bits | Windows 10/11 64 bits |
| Mémoire vive | 8 Go | 16 Go et plus (l'analyse d'une image de 8 Go en utilise une partie) |
| Disque | 2 Go pour l'application | Espace libre ≥ 2 × la taille des images analysées |
| Composant | Microsoft Edge WebView2 (présent sur Windows 10/11 à jour) | |
| Réseau | Aucun | Internet facultatif : symboles du noyau, pour des versions de Windows récentes et pour la mémoire Linux |

## Vérifier l'installeur

Dans PowerShell, dans le dossier de téléchargement :

```powershell
Get-FileHash .\7at7utX-Setup.exe -Algorithm SHA256
```

Comparez le résultat avec [SHA256SUMS.txt](SHA256SUMS.txt).

## Licences des composants tiers

7at7utX embarque des composants open source soumis à leurs propres licences (Volatility 3, dissect, yara-x, règles SigmaHQ…). La liste et les conditions sont dans [LICENCES-TIERS.md](LICENCES-TIERS.md).

---

<p align="center"><b>BY HATHOUTE</b> · Memory. Malware. Truth. · Advanced Memory Forensics & Malware Analysis</p>
