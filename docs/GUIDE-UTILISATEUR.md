# Guide d'utilisation de 7at7utX

Ce guide s'adresse aux analystes qui utilisent la version installée de 7at7utX (`7at7utX-Setup.exe`).

## 1. Démarrer

1. Lancez **7at7utX** depuis le menu Démarrer. Le service démarre en local et l'interface s'ouvre dans une fenêtre.
2. **Premier lancement** : un compte `admin` est créé avec un mot de passe provisoire.
   - La page de connexion affiche la carte **Premier démarrage** : identifiant et mot de passe, chacun avec un bouton
     **Copier**, et un bouton **Remplir automatiquement**. Cette carte n'apparaît que sur le poste où tourne 7at7utX.
   - À la première connexion, un écran impose de choisir votre mot de passe (12 caractères minimum, à confirmer).
     Rien d'autre n'est accessible avant ce changement.
   - Ensuite, le mot de passe provisoire ne fonctionne plus et le fichier
     `%LOCALAPPDATA%\7at7utX\data\PREMIER-DEMARRAGE.txt` est supprimé automatiquement.
   - Activez si possible la double authentification (TOTP) depuis la page de votre compte.

### Mot de passe oublié

1. Sur la page de connexion, cliquez sur **Mot de passe oublié ?**, puis sur **Afficher mon code de récupération**.
2. Un code s'ouvre dans le Bloc-notes. Il est valable 10 minutes, pour une seule utilisation et 5 essais au maximum.
3. Saisissez le code et votre nouveau mot de passe (12 caractères minimum), puis connectez-vous.

Les cas et les preuves ne sont pas modifiés, et la double authentification reste demandée si elle est activée.
Toute personne ayant accès à votre session Windows peut utiliser cette fonction : verrouillez votre poste.

> La version installée fonctionne avec ce compte administrateur. La création d'autres comptes analystes depuis
> l'interface n'est pas encore disponible.

Toutes les données sont dans `%LOCALAPPDATA%\7at7utX\data`. Sauvegardez ce dossier ; il contient les cas, les preuves copiées, les rapports et la clé de signature des rapports.

## 2. Notions

| Notion | Définition |
|---|---|
| **Cas** | Un dossier d'investigation isolé, avec son équipe, sa base et son journal d'audit chaîné. |
| **Preuve** | Un objet ajouté à un cas : image mémoire, collecte (ZIP d'agent ou KAPE), image disque, dossier, journaux. Son empreinte SHA-256 est calculée et enregistrée (voir [Empreintes](#empreintes-des-preuves)). |
| **Artefact** | Un élément extrait d'une preuve : processus, connexion, événement, clé de registre, fichier… |
| **Constat** | Une conclusion de l'enquête automatique, avec sa certitude et ses preuves. |

### Empreintes des preuves

L'empreinte SHA-256 identifie le contenu d'un fichier : un seul octet modifié la change complètement.

| Preuve | Ce qui est fait |
|---|---|
| Image mémoire seule | Empreinte calculée et enregistrée. Elle n'est comparée à rien : comparez-la vous-même à celle notée lors de l'acquisition (`Get-FileHash fichier.mem` dans PowerShell). |
| Collecte de l'agent | Chaque fichier est comparé à l'empreinte relevée sur le poste d'origine. Un écart affiche « ERREUR D'INTEGRITE ». |
| Archive avec un fichier d'empreintes | Les fichiers sont comparés à ces empreintes. |
| Disque E01 | Empreinte du fichier calculée à l'import. Pour un cas disque + mémoire, l'analyse complète compare aussi le contenu aux empreintes MD5/SHA-1 de l'E01. |

## 3. Analyser une image mémoire

1. **Cas › Nouveau cas** : nom, numéro, description.
2. **Preuves › Ajouter** : choisissez l'image (`.mem`, `.vmem`, `.raw`, `.dmp`, `.lime`).
   - Les images mémoire **Linux** s'importent de la même façon ; le système est reconnu automatiquement (voir [LINUX.md](LINUX.md)).
   - Les core dumps VirtualBox (`.elf`) et les états VMware (`.vmsn`, `.vmss`) sont acceptés tels quels.
   - VMware : gardez le `.vmsn` ou `.vmss` avec le `.vmem`, sous le même nom, dans un même ZIP ou dans le même dossier (import par chemin). S'il manque, la carte de la mémoire est reconstruite : gardez alors l'extension `.vmem`.
   - Un fichier d'empreintes livré dans la même archive que l'acquisition (`hash.txt`, `*.md5`, `*.sha1`) est vérifié automatiquement.
3. Le traitement démarre seul. Comptez quelques minutes pour une image de 2 à 8 Go.
   - Pendant l'envoi, une barre de 0 à 100 % indique l'avancement et le temps restant, puis le calcul de l'empreinte.
   - Pendant l'analyse, chaque preuve a sa barre avec l'étape en cours (par exemple « analyses Volatility : 7/13 »).
     Elle affiche « 100 % — terminée » en vert à la fin, ou passe en rouge en cas d'échec.
4. Ouvrez l'onglet **Résultat** :
   - la réponse en clair (« Oui, ce poste a été piraté » / « Aucun signe de piratage ») ;
   - ce qui a été établi, avec la certitude et, si besoin, pourquoi c'est « à confirmer » ;
   - les actions à mener, triées : urgent, important, conseil.
5. **Analyse détaillée** : le raisonnement complet de l'enquête automatique et sa contre-expertise.

> **Important.** Lisez aussi la liste des processus **suspects**, pas seulement le verdict. Sur des attaques inconnues, un malware peut rester au stade « suspect » (voir [VALIDATION.md](VALIDATION.md)).

### Lire la nature d'un processus

| Nature | Signification | Que faire |
|---|---|---|
| Binaire malveillant | Le fichier exécutable appartient à l'attaquant | Supprimer le binaire et sa persistance, bloquer son empreinte |
| Processus légitime injecté | Un programme Windows porte du code étranger en mémoire | Ne pas supprimer le fichier : redémarrer le processus ou le poste, traiter l'implant à la source |
| Chargeur | A lancé un processus malveillant | Remonter à l'origine (document, script, tâche) |
| Lancé par le malware | Enfant d'un processus malveillant | Vérifier ce qu'il a fait (commandes, fichiers) |
| Application exploitée | Point d'entrée de l'attaque | Corriger la vulnérabilité, vérifier les autres postes |
| Anomalie à confirmer | Indice isolé | Vérifier manuellement avant de conclure |

La confiance (0 à 100 %) monte avec les preuves directes (famille identifiée, code injecté, C2) et baisse pour ce qui n'est que déduit.

## 4. Analyser une collecte disque

- **Collecte d'agent ou KAPE** : importez le ZIP ou le dossier de sortie. Les journaux de copie KAPE (`_CopyLog.csv`) sont vérifiés.
- **Image disque E01 / raw** : choisissez un profil (`quick`, `triage`, `full`) ou des cibles KAPE (`KapeTriage`, `!SANS_Triage`…).
  - Un `.E01` d'un seul fichier peut être **téléversé** directement (profil `triage`).
  - Un E01 en plusieurs segments (`.E02`, `.E03`…) s'importe **par chemin** (champ « Chemin côté serveur »), les segments restant dans le même dossier.
- **Archives** (ZIP, 7z, RAR/RAR5, tar, gz, bz2, xz) : téléversez-les telles quelles, le format est reconnu d'après le contenu.
  - Elles sont ouvertes pendant le traitement, avec une barre « ouverture des archives » ; les archives contenues dans l'archive aussi (3 niveaux).
  - **Mot de passe** : saisissez-le dans le champ prévu. Un fichier `password.txt` (ou « Password-… ») livré avec l'archive et le mot de passe usuel `infected` sont essayés automatiquement. Si le mot de passe manque, la preuve passe en échec avec la raison ; cliquez sur **Retraiter** pour le saisir. Il n'est pas conservé après ouverture.
  - Chaque image disque trouvée devient une preuve séparée, analysée à son tour ; les images mémoire sont analysées dans la collecte.
  - L'espace disque est vérifié avant chaque extraction : une archive de 2 Go peut occuper 15 Go une fois ouverte.
  - **RAR protégé par mot de passe** : installez 7-Zip (gratuit). Sans lui, seuls les RAR non protégés s'ouvrent (outil intégré à Windows).
- **Formats d'image disque** : E01/Ex01, VMDK, VHD, VHDX, VDI, QCOW2, raw (`.dd`, `.img`, `.001`, `.002`… ou sans extension).
- **Disques Linux** (ext2/3/4, XFS, Btrfs, LVM, RAID logiciel) : même import ; les volumes sont remis à leur place automatiquement. Un volume LUKS doit être importé déchiffré.
- **Fichier d'hibernation** (`hiberfil.sys`) : non pris en charge par Volatility 3 ; convertissez-le d'abord en image brute.
- Les artefacts apparaissent dans **Artefacts** (arbre par catégorie, recherche plein texte), **Timeline** (histogramme cliquable) et **Enquête**.

## 5. Chasser

- **Chasse avancée** : lancez les 51 hypothèses prêtes à l'emploi, ou écrivez vos requêtes en [7QL](7QL.md).
  ```
  processus | where Path ~ "\\appdata\\" and ParentName = "explorer.exe" | fields PID, Name, Path, CommandLine
  ```
- **IOC & YARA** : collez vos indicateurs (une IOC par ligne, formes « défangées » acceptées : `evil[.]com`, `hxxp`).
- **Détection** : règles Sigma (mise à jour du paquet SigmaHQ en un clic) et détections heuristiques.
- **Palette de commandes** : `Ctrl+K`.

## 6. Produire le rapport

Le rapport s'ouvre dans l'application. **← Retour** (ou la touche Échap) ramène à la page précédente ; **Imprimer** et **Télécharger** sont à côté.

**Rapport › Générer** : HTML, PDF ou Word.

- Le rapport d'incident (images mémoire) comporte 7 parties : synthèse, processus malveillants, réseau, persistance et code injecté, chronologie, IOC et ATT&CK, recommandations.
- Il commence par un **résumé en clair pour la direction** et se termine par les commandes permettant de reproduire chaque constat.
- Il est **signé** (Ed25519). Son empreinte est consignée dans le journal d'audit du cas.
- Les IOC sont aussi exportés en CSV ; le cas peut être exporté en STIX 2.1, MISP, JSON ou super-timeline.

## 7. Suivi et traçabilité

- **Équipe du cas** : les rôles *responsable*, *analyste* et *lecteur* existent par cas ; ils servent dès que plusieurs comptes sont présents.
- **Commentaires et checklist** par cas.
- **Actions de réponse** de l'agent (isolement, arrêt de processus, quarantaine) : validées par un second analyste.
- **Audit** : toute modification est chaînée par hash ; toute consultation est journalisée (utilisateur, IP).

## 8. Bonnes pratiques

- Travaillez sur une **copie** des preuves originales ; conservez l'original et son empreinte.
- Analysez sur un poste dédié, idéalement hors réseau.
- Ne publiez pas un rapport sans avoir relu les constats « à confirmer ».
- Sauvegardez régulièrement `%LOCALAPPDATA%\7at7utX\data`.

## 9. Dépannage

| Symptôme | Cause probable | Solution |
|---|---|---|
| « Image mémoire Windows non reconnue » | Symboles du noyau introuvables (poste hors ligne, ancienne version de Windows) | Télécharger le pack de symboles Volatility et définir la variable d'environnement `VIGIE_VOL_SYMBOLS` vers son dossier |
| « Image mémoire Linux reconnue […] mais les symboles de ce noyau manquent » | Noyau absent du dépôt public (CentOS, Oracle Linux, noyau recompilé) ou poste hors ligne | Déposer le fichier de symboles (`.json.xz`) dans le dossier indiqué par le message, puis **Retraiter** |
| La fenêtre ne s'ouvre pas | Microsoft Edge WebView2 absent | Installer « Microsoft Edge WebView2 Runtime » |
| Export PDF impossible | Edge ou Chrome introuvable | Ouvrir le rapport HTML et l'imprimer en PDF |
