# Historique des versions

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
