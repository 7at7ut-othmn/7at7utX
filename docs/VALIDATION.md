# Résultats de validation de 7at7utX

Les résultats sont publiés tels qu'ils ont été mesurés, échecs compris. Une mesure faite sur des données qui ont servi à régler l'outil ne prouve pas sa fiabilité : les deux jeux sont donc séparés.

## 1. Jeu de développement — Memory Forensics Attack Simulation Dataset

Six images mémoire Windows 10 publiques (Zenodo, enregistrement 23575239). Empreintes MD5 publiées vérifiées au téléchargement. **Les règles ont été ajustées sur ces images.**

| Image | Attaque | Résultat de 7at7utX |
|---|---|---|
| Win10_Unknown | aucune en mémoire | Aucune compromission établie, aucun faux positif |
| attack2 | NimPlant chargé de façon réflexive dans explorer.exe et msedge.exe | Famille, 2 processus injectés et C2 `192.168.135.57:8070` identifiés |
| ColbaltStrike_memdump | Beacon Cobalt Strike, module stomping (bcryptprimitives.dll) | Famille, chaîne PowerShell et C2 identifiés |
| AsyncRAT_Win10 | AsyncRAT déposé dans AppData | Famille, 2 binaires et C2 `192.168.135.20:8808` identifiés |
| MasonRATmemdump | MasonRAT (7zFM.exe usurpé) | Famille, binaire et C2 `185.91.127.173:505` identifiés |
| CobaltStrike_Injection_2 | Beacon Cobalt Strike dans PowerShell | Famille, processus et C2 identifiés |

Ces six cas sont rejoués automatiquement à chaque modification (test de non-régression) : processus attendus et interdits, familles, C2.

## 2. Test à l'aveugle — 13 décembre 2026

Trois images jamais vues par l'outil. La vérité terrain a été fixée à partir de sources publiques **avant** la première analyse, et aucune règle n'a été modifiée entre l'analyse et la mesure.

| Image | Système | Vérité terrain | Résultat |
|---|---|---|---|
| Zeus (*Malware Analyst's Cookbook*) | Windows XP SP2 | svchost.exe 856 et winlogon.exe 632 injectés, C2 `193.104.41.75` | ✅ **Détecté** : les 2 processus attendus et le C2 sont retrouvés. 24 processus retenus : 22 portent la même image injectée de 155 648 octets (Zeus se copie dans tous les processus), 2 sont de vrais faux positifs (outils VMware). Famille non nommée, verdict « probable ». |
| WannaCry | Windows 7 SP1 | Composants `@WanaDecryptor@.exe`, `tasksche.exe` | ❌ **Manqué** : l'échantillon initial est signalé « suspect » (code chargé sans fichier) mais reste sous le seuil ; `@WanaDecryptor@.exe` n'est pas retenu. |
| Alina (point de vente) | Windows 7 SP1 | Un processus porte ALINA | ❌ **Manqué** : `ALINA_CJLXYJ.exe`, lancé depuis `AppData\Roaming`, est signalé « suspect » mais le verdict est « aucune compromission établie ». |

Sources : images de l'Université de Saragosse (cours *malware memory forensics*), analyse publique de l'image Zeus, atelier IMF 2025, documentation Trustwave sur Alina.

### Lacunes révélées et corrections prévues
1. **Seuils trop prudents** sur des attaques inconnues : un exécutable lancé depuis le profil ou le Bureau, avec code chargé sans fichier ou des processus enfants, doit pouvoir conclure.
2. **Peu de familles reconnues par signature** : Zeus, WannaCry et Alina ne le sont pas ; les mutex de famille ne sont pas exploités.
3. **Windows XP** : symboles à fournir, pas d'analyse réseau ; la règle « parent inattendu » doit tenir compte de la version de Windows.
4. **Core dumps VirtualBox `.elf`** non reconnus à l'import : corrigé dans la version 0.1.3.

Une version corrigée sera mesurée sur un **nouveau** lot d'images jamais vues : corriger puis re-mesurer sur ces trois images ne prouverait rien.

## 3. Preuves Linux — 20 décembre 2026

Disques et mémoires Linux, dont 55 mémoires infectées par un rootkit réel : méthode, résultats et limites dans [LINUX.md](LINUX.md#validation).
