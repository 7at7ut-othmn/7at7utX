# Preuves Linux : disques et mémoire

L'application tourne sous Windows ; elle analyse les **images disque** et les **images mémoire** de machines Linux comme celles de Windows : on importe le fichier, la reconnaissance est automatique.

## Disques

- **Systèmes de fichiers** : ext2/3/4, XFS, Btrfs (sous-volumes), avec ou sans table de partitions, derrière LVM ou un RAID logiciel (md). Conteneurs : E01, qcow2, VMDK, VHD(X), VDI, raw, et les mêmes dans une archive.
- Les volumes séparés (`/var`, `/home`…) sont replacés à leur emplacement d'après `/etc/fstab`, sinon d'après leur contenu.
- **Volume chiffré (LUKS)** : signalé, non déchiffré. Il faut importer le volume en clair.

| Ce qui est lu | Ce qui est signalé |
|---|---|
| `auth.log`, `secure`, journal systemd, `wtmp`, `btmp`, auditd | force brute SSH, connexion réussie après des échecs, compte créé avec l'UID 0 |
| `passwd`, `shadow`, `group`, `sudoers`, SSH, PAM | second compte root, mot de passe vide, compte de service autorisé à utiliser sudo, PAM ouvert |
| cron, systemd, `rc.local`, `ld.so.preload`, `.bashrc`, `profile.d` | téléchargement ou programme temporaire lancé automatiquement, bibliothèque injectée |
| historiques shell, paquets installés, syslog, noyau | effacement d'historique, outils d'attaque, module noyau non signé |
| journaux et scripts web (Apache, nginx, `/var/www`) | mêmes détections que pour un serveur Windows |
| inventaire des fichiers | programme dans `/tmp` ou `/dev/shm`, SUID sur un shell, nom trompeur, **binaire système différent de son paquet** |

Limites : la comparaison aux paquets n'existe que pour Debian/Ubuntu (dpkg), pas encore pour RPM. Les journaux syslog classiques n'indiquent ni l'année ni le fuseau : ils sont déduits de la date du fichier et de `/etc/localtime`. Les fichiers effacés ne sont pas récupérés. L'empreinte des mots de passe n'est pas recopiée dans les artefacts, mais elle reste dans la copie de `/etc/shadow` placée dans le cas.

## Mémoire

Formats : raw, LiME, ELF core, VMware, AVML. Sont extraits : processus (y compris cachés), lignes de commande, connexions, historique bash, bibliothèques, modules du noyau, tables du noyau détournées, régions injectées.

| Ce qui est signalé | Comment |
|---|---|
| module noyau caché | structure du module retrouvée en mémoire alors qu'il a disparu de la liste officielle |
| appel système, fonction (ftrace), filtre réseau, clavier, terminal ou liste des connexions détournés | l'adresse appelée n'appartient ni au noyau ni à un module déclaré ; le module responsable est nommé |
| module visible étranger à la distribution | marqué « hors distribution » par le noyau, hors pilotes courants (VirtualBox, NVIDIA, ZFS…) |
| programme déguisé | nom à un caractère d'un outil système (`nettstat`), fichier renommé et déplacé après son lancement, faux thread du noyau |
| shell inverse, shell lancé par un serveur web, programme temporaire ou sans fichier, bibliothèque injectée | processus, connexions et environnement |

**Fichiers gardés en mémoire.** Linux conserve en mémoire les pages des fichiers récemment lus ou écrits. 7at7utX les relit avec les mêmes analyseurs que pour un disque : `/etc/passwd`, `shadow`, `group`, sudoers, cron, services systemd, `.bash_history`, `auth.log`, journaux systemd, `wtmp`, clés SSH, historique Firefox et Chromium, pages du site web. S'y ajoute la liste des fichiers modifiés depuis le démarrage. Ce que cela permet de signaler :

| Ce qui est signalé | Comment |
|---|---|
| origine du malware | l'historique du navigateur contient l'adresse d'où vient le programme déguisé |
| persistance | une tâche cron ou un service relance un programme signalé en mémoire |
| compte ajouté à la main | groupe inexistant, mot de passe d'un autre algorithme que celui de la machine, nom de service avec un shell |
| date falsifiée | `/etc/passwd`, `shadow` ou `group` : date de modification antérieure à la dernière écriture |
| programme de `/usr/bin` appartenant à un simple utilisateur | propriétaire du fichier |

Cette récupération est partielle par nature : un fichier que Linux n'avait plus en mémoire est absent, et un grand fichier peut être troué. Les programmes ne sont pas copiés par cette étape. L'absence d'un élément ici ne prouve rien.

**Interpréteurs.** Un `sh` lancé par cron pour exécuter un malware est présenté comme « légitime (relais) », pas comme un programme malveillant.

**VMware.** Un `.vmem` de plus de 3 Go ne se lit correctement qu'avec la carte de la mémoire, contenue dans le `.vmsn` ou `.vmss`. Si ce fichier manque, la carte est reconstruite d'après la taille de l'image. Gardez l'extension `.vmem` : c'est elle qui déclenche cette reconstruction.

**Image illisible.** Si la liste des processus ne peut pas être lue, la preuve est marquée en échec et le résultat est « Impossible de conclure », jamais « aucun signe de piratage ».

**Symboles.** Volatility a besoin des symboles du noyau exact de la machine. Ordre de recherche :

1. `VIGIE_VOL_SYMBOLS`, puis `<données>/symbols/linux` ;
2. le dépôt public `Abyss-W4tcher/volatility3-symbols` (environ 12 000 noyaux de distribution). Seul le fichier de symboles est demandé : aucune donnée de la preuve n'est envoyée, mais l'adresse demandée révèle la version du noyau. `VIGIE_SYMBOLES_EN_LIGNE=0` interdit ce téléchargement.

Le dépôt couvre bien Debian et Ubuntu. Les noyaux **CentOS et Oracle Linux** que nous avons cherchés n'y étaient pas (RHEL non vérifié) : il faut alors fournir le fichier de symboles.

Si le noyau est introuvable (recompilé, distribution rare), l'application l'indique avec sa version exacte et le dossier où déposer le fichier ISF, à fabriquer avec `dwarf2json`.

## Validation

- Systèmes sains (images officielles Ubuntu 24.04, Rocky 9 LVM/XFS, Fedora 43 Btrfs) : aucune compromission annoncée.
- Serveur compromis de synthèse, en ext4, XFS, Btrfs et LVM : mêmes constats sur les cinq images.
- Mémoire saine : échantillon public de Volatility (Debian, noyau 3.2), aucune fausse alerte.
- **Mémoires réellement infectées** (20 décembre 2026) : les 55 images du jeu CrySyS, chacune infectée par un rootkit noyau différent ou une variante (35 projets publics, 20 échantillons capturés dans la nature), noyaux 2.6.32 à 6.10, Debian, Ubuntu, CentOS et Oracle Linux.

| Résultat sur les 55 images | Nombre |
|---|---|
| rootkit noyau identifié et module nommé (« compromission probable ») | 50 |
| dont module caché retrouvé | 49 |
| rootkit resté visible, signalé comme module étranger ou plantage au chargement (« activité suspecte ») | 5 |
| manqué | 0 |
| module légitime accusé à tort | 0 |

- **Poste de bureau compromis** (défi 13Cubed, VMware, Ubuntu 22.04, 4 Go) : adresse IP de la machine, malware `youtube_downloader.elf` et sa copie `/usr/bin/nettstat` relancée par cron retrouvés.

Limites de cette validation :

- Les règles ont été corrigées **à partir de ces mêmes images**. Au premier passage, 4 des 55 rootkits n'étaient pas signalés, et la recherche de modules cachés ne fonctionnait pas sur les images VMware. Le 55/55 mesure donc l'absence de trou connu, pas le taux attendu sur un rootkit inédit.
- Les fausses alertes ne sont mesurées que sur une seule mémoire saine et sur les programmes légitimes des images ci-dessus.
- Pour CentOS, Oracle Linux et un noyau Ubuntu, les symboles venaient du jeu de données et non du dépôt public.
- Le format AVML n'est pas encore testé sur une image réelle.
- Durée : 3 à 8 minutes pour 2 Go, une dizaine de minutes pour le poste de bureau de 4 Go, avec deux analyses en parallèle.

Sources : R. Nagy, *Detecting Hidden Kernel Modules in Memory Snapshots*, DFRWS USA 2025, [jeu de données CrySyS](https://www.crysys.hu/~rnagy/datasets/rootkit.html) ; [13Cubed Linux Memory Forensics Challenge](https://cdn.13cubed.com/downloads/linux_challenge.zip).
