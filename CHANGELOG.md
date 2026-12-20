# Historique des versions

## 0.1.9 — 20 décembre 2026
- **Programmes détournés séparés du malware** : un programme légitime du système (bash, sh, cmd.exe…) lancé par le malware, sans indice propre, est classé « légitime détourné ». Il reste dans la chaîne d'attaque, en gris sur le schéma, mais n'est plus compté parmi les programmes malveillants.
- **Indépendance des preuves** : des familles d'artefacts lues dans un même dump (processus, navigateur, fichiers en cache, cron) se complètent sans être indépendantes. Elles pèsent maintenant deux fois moins dans l'indice de résistance que des sources distinctes (mémoire, disque, journaux). Une image mémoire seule mène donc plus souvent à « Compromission probable — à corroborer ».
- **Scores expliqués** : le rapport distingue l'indice de résistance de chaque constat, la résistance moyenne (avec son minimum et son maximum) et le score de risque du poste.
- **Rapport d'analyse Linux plus complet** : il affiche les adresses IP, l'utilisateur qui a lancé le programme via sudo, les comptes, les commandes tapées, les tâches cron, les téléchargements et les fichiers modifiés depuis le démarrage.
- **Programme renommé** : une étape datée explique pourquoi un processus affiche le nouveau chemin de son fichier (`./youtube_downloader.elf` déplacé en `/usr/bin/nettstat`).
- **Copies identiques** : une image mémoire déjà lue dans une autre preuve du cas (par exemple la même image dans un ZIP) n'est plus relue en double ni signalée comme « non lue ».
- **Pour en profiter sur un cas existant** : régénérez le rapport. Il n'est pas nécessaire de retraiter les preuves.

## 0.1.8 — 20 décembre 2026
- **Mémoire Linux, fichiers retrouvés** : 7at7utX relit les fichiers que Linux garde en mémoire : comptes, cron, sudo, historiques, journaux, navigateur, site web. Il en tire l'adresse de téléchargement du malware, la tâche cron qui le relance et les comptes ajoutés à la main.
- **Rapport d'incident Linux** : adresses IP, comptes, commandes tapées, téléchargements, connexions et fichiers modifiés. Les plugins cités et les recommandations sont ceux de Linux ; avant, ils portaient des noms Windows.
- **Indicateurs (IOC) Linux** : chemins, adresses, comptes, tâches cron et empreintes ; la liste était vide.
- **Moins de faux positifs** : un `sh` lancé par cron est présenté comme un relais légitime. Un shell ouvert puis fermé par le malware est rattaché à celui-ci.
- **Conclusions** : les traces concordantes d'un même programme renforcent l'indice de robustesse ; tout ce qui vient d'une même image compte pour une seule source.
- **Pour en profiter sur un cas existant** : retraitez l'image mémoire Linux.

## 0.1.7 — 20 décembre 2026
- **Rapports** : ils s'ouvrent dans l'application avec un bouton **Retour** (aussi : Échap, « précédent » de la souris), **Imprimer** et **Télécharger**. Avant, le rapport remplaçait l'application, sans moyen de revenir.
- **Téléchargements** : ils étaient bloqués sans message dans la fenêtre de l'application (rapports, exports, sauvegardes).
- **Onglet Rapports** : il plantait à l'ouverture ; la liste des rapports, la sauvegarde du cas et le rapport d'incident complet s'affichent de nouveau.

## 0.1.6 — 20 décembre 2026
- **Mémoire VMware** : un `.vmem` de plus de 3 Go importé sans son `.vmsn` ou `.vmss` est maintenant lu correctement. Avant, presque rien n'en était extrait.
- **Verdict** : si une image mémoire est illisible, le résultat est « Impossible de conclure ». Les versions précédentes pouvaient afficher « Aucun signe de piratage » : **retraitez les images mémoire dont l'analyse avait échoué ou donné très peu d'éléments.**

## 0.1.5 — 20 décembre 2026
- **Mot de passe oublié** : bouton sur la page de connexion. Un code à usage unique s'ouvre dans la session Windows et permet de choisir un nouveau mot de passe, sans perdre les cas. La double authentification reste demandée si elle est activée.
- **Empreinte SHA-256 à l'import** : l'écran distingue désormais le calcul de l'empreinte d'une vérification, et le guide explique ce qui est comparé selon le type de preuve.

## 0.1.4 — 20 décembre 2026
- **Disques Linux** : ext2/3/4, XFS, Btrfs, LVM et RAID logiciel. Journaux, comptes, SSH, sudo, persistance, paquets, binaires système modifiés.
- **Mémoire Linux** : processus, connexions, commandes tapées, modules et tables du noyau ; symboles du noyau téléchargés automatiquement quand ils existent.
- **Rootkits noyau Linux** : modules cachés et détournements, avec le nom du module responsable. Testé sur 55 mémoires réellement infectées (voir [docs/LINUX.md](docs/LINUX.md#validation)).
- **Programmes déguisés** : nom presque identique à un outil système, fichier renommé et déplacé après son lancement.
- **10 nouvelles hypothèses de chasse** pour Linux (48 au total).
- L'installeur affiche désormais son vrai numéro de version dans Windows.

## 0.1.3 — 14 décembre 2026
- **Archives** : ZIP, 7z, RAR/RAR5, tar, gz, bz2, xz, y compris protégées par mot de passe et imbriquées (3 niveaux).
- **Mot de passe** : champ dans l'écran d'import, recherche automatique dans un fichier `password.txt` livré avec l'archive, essai de `infected` ; « Retraiter » le demande en cas d'échec.
- **Disques virtuels** : VMDK, VHD, VHDX, VDI, QCOW2 ; raw découpé (`.001`, `.002`…) et raw sans extension.
- **Mémoire** : core dumps VirtualBox/QEMU (`.elf`), VMware (`.vmsn`/`.vmss`) ; reconnaissance par le contenu, même si le fichier est renommé.
- **Ouverture des archives en arrière-plan**, avec sa barre de progression ; espace disque vérifié avant chaque extraction.
- La liste des preuves affiche le contenu de chaque archive et la raison d'un échec.

## 0.1.2 — 14 décembre 2026
- **Images disque au téléversement** : le bouton « Téléverser » accepte `.E01`, `.Ex01`, `.dd`, `.img`, `.001`.
- **Image disque dans un ZIP** : elle est détectée, ajoutée comme preuve séparée et analysée (avant : 0 artefact, sans message).
- **Archives `.7z` / `.rar` dans un ZIP** : signalées au lieu d'être ignorées.
- **Image disque illisible** : message clair, sans laisser de preuve vide dans le cas.

## 0.1.1 — 13 décembre 2026
- **Mot de passe initial copiable** : carte « Premier démarrage » sur la page de connexion (boutons Copier et Remplir automatiquement), visible uniquement sur le poste local.
- **Changement de mot de passe obligatoire** à la première connexion ; le mot de passe provisoire et `PREMIER-DEMARRAGE.txt` sont ensuite supprimés.
- **Barre d'avancement de 0 à 100 %** à l'import d'une preuve : envoi du fichier (avec temps restant), puis analyse étape par étape jusqu'à « terminée ».

## 0.1.0 — 13 décembre 2026
- **Nature et confiance par processus** : binaire malveillant, processus légitime injecté, chargeur, lancé par le malware, application exploitée, anomalie à confirmer, avec un niveau de confiance.
- **Détection comportementale du code chargé sans fichier** : DLL réflexive (image PE complète en mémoire privée), stubs de chargeur réflectif, en-tête PE effacé. Nouvelle chasse MEM-014 (ATT&CK T1620).
- **Rapports accentués** et colonne « Nature (confiance) » dans le rapport d'incident.
- Moins de faux positifs : enfants ordinaires et trafic web d'un processus légitime injecté, résidus de démarrage de services, services d'agents de supervision.
- Analyse mémoire plus rapide : moteurs antivirus et mémoire compressée exclus du scan.
- Symboles du noyau Windows XP SP2 inclus.
- Règles de détection versionnées dans des fichiers de configuration.

## 10 décembre 2026
- Rapport d'incident en 7 parties pour l'analyse mémoire ; extraction de la région portant une signature (image en mémoire, module écrasé).
- Compatibilité KAPE (cibles, modules, journaux de copie).
