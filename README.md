# Analyse-Forensic

Runtrack La Plateforme « Inspecteur Debug : résolution d'un crime informatique » — Alexandre Kegresse (solo).

Une entreprise a détecté une activité suspecte. J'ai analysé 2 captures réseau et 1 dump RAM, et j'ai fait un rapport d'incident pour chacun.

| Job | Preuve | Outil | Ce que j'ai trouvé |
|---|---|---|---|
| 01 | `job01.pcap` | Wireshark | RAT STRRAT |
| 02 | `2024-09-04-traffic-analysis-exercise.pcap` | Wireshark | Koi Loader / Koi Stealer |
| 03 | `memdump.mem` | Volatility 3 | Porte dérobée Meterpreter (Metasploit) |

---

## Concepts et architecture

**Concepts utilisés**
- **pcap** : enregistrement de tout le trafic réseau d'une machine.
- **Dump RAM** : copie de la mémoire vive. On y voit les processus et les connexions au moment de la copie.
- **IOC** (indicateur de compromission) : une trace qui permet de repérer l'attaque ailleurs (IP, domaine, nom de fichier…).
- **C2** (serveur de commande) : le serveur de l'attaquant, que le malware contacte pour recevoir des ordres.
- **Empreinte SHA-256** : identifiant unique d'un fichier. Elle prouve que la preuve analysée n'a pas été modifiée.

**Architecture de l'analyse**
- Tout est fait sur mon PC Windows : Wireshark 4.6, Volatility 3 (2.28) et Python 3.
- Les preuves sont dans `preuves/`, exclues du dépôt (`.gitignore`) : elles sont trop lourdes et contiennent des malwares.
- Démarche identique pour chaque job : empreinte de la preuve → analyse → captures → rapport.
- Heures toujours en UTC.

**Veille**
- [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) : l'exercice du Job 02 vient de ce site, il a servi à identifier Koi.
- Documentation de Volatility 3 : liste des plugins Windows.

---

## Job 01 — `job01.pcap`

Empreinte : `SHA256 c48854c24223cf7b4e9880ea72a21a877e4138e4ce36df7b7656e5c6c4043f68`

### Outil : Wireshark
- **Pourquoi** : c'est l'outil de référence pour lire un pcap, il est gratuit et décode les protocoles Windows (NBNS, Kerberos).
- **Fonctions décisives** : les filtres d'affichage, l'ajout d'un champ en colonne (Server Name, CNameString) et « Suivre le flux TCP ».
- **Adapté ?** Oui, parce que le malware parle en clair. Limite : le HTTPS est chiffré, on voit le nom du site mais pas le fichier téléchargé.

### Résumé analytique
- **Quand** : le 30/07/2024, entre 02:39 et 02:48 UTC.
- **Qui** : le poste `DESKTOP-SKBR25F` de l'utilisateur `ccollier`.
- **Quoi** : infection par **STRRAT**, un RAT (cheval de Troie d'accès à distance) écrit en Java. À 02:39:52, le poste télécharge des fichiers depuis GitHub et Maven. À 02:40:05, il se connecte au serveur de l'attaquant. Ensuite, toutes les 5 secondes, il envoie un message en clair `ping|STRRAT|…` qui contient le nom du poste, le compte et le titre de la fenêtre ouverte.
- **Ce qu'on ne sait pas** : le serveur ne répond jamais pendant la capture (0 paquet), donc on ne voit ni commande ni vol de fichier. Le début de l'infection n'est pas dans la capture.

![Flux STRRAT](captures/job01-flux-strrat.png)

### Détails de la victime

| Nom d'hôte | IP | MAC | Compte Windows |
|---|---|---|---|
| `DESKTOP-SKBR25F` | `172.16.1.66` | `00:1e:64:ec:f3:08` | `ccollier` |

![Victime](captures/job01-victime.png)

### IOC

| Type | Valeur |
|---|---|
| IP | `141.98.10.79` port `12132` (serveur de l'attaquant) |
| URL | `http://ip-api.com/json/` (localisation de la victime) |
| Domaines | `github.com`, `objects.githubusercontent.com`, `repo1.maven.org` (téléchargements) |

![IOC](captures/job01-ioc.png)

---

## Job 02 — `2024-09-04-traffic-analysis-exercise.pcap`

Empreinte : `SHA256 8fee06d0b1686faab4364f5b7a741e736ad7e713d5ca9299ff9161a4b4d4862e`

### Outil : Wireshark
- **Pourquoi** : même outil qu'au Job 01, la preuve est aussi un pcap.
- **Fonctions décisives** : le filtre `http.request` (le serveur de l'attaquant parle en HTTP non chiffré) et « Suivre le flux TCP » pour lire le contenu des requêtes.
- **Adapté ?** Oui pour retrouver la victime et le serveur. Limite : le nom du malware n'est pas écrit dans le trafic. Je l'ai trouvé en cherchant l'IP et l'URL sur Internet (veille).

### Résumé analytique
- **Quand** : le 04/09/2024, de 17:35 à 18:31 UTC.
- **Qui** : le poste `DESKTOP-RNVO9AT` de l'utilisateur `afletcher`.
- **Quoi** : infection par **Koi Loader / Koi Stealer**, un programme qui en installe un deuxième chargé de voler des données. À 17:35:04, le poste télécharge environ 700 Ko depuis `www.bellantonicioccolato.it`. À 17:35:06, il s'enregistre auprès du serveur de l'attaquant (`POST /foots.php`, message `101|<identifiant>`). Ensuite, il le contacte toutes les minutes environ, 48 fois en tout.
- **Ce qu'on ne sait pas** : les données envoyées sont chiffrées, on ne peut pas dire ce qui a été volé.

![Flux C2](captures/job02-http-c2.png)

### Détails de la victime

| Nom d'hôte | IP | MAC | Compte Windows |
|---|---|---|---|
| `DESKTOP-RNVO9AT` | `172.17.0.99` | `18:3d:a2:b6:8d:c4` | `afletcher` |

![Victime](captures/job02-victime.png)

### IOC

| Type | Valeur |
|---|---|
| IP | `79.124.78.197` (serveur de l'attaquant) |
| URL | `http://79.124.78.197/foots.php`, `http://79.124.78.197/index.php` |
| Domaine | `www.bellantonicioccolato.it` (`46.254.34.201`, site qui a servi le malware) |

![IOC](captures/job02-ioc.png)

---

## Job 03 — `memdump.mem`

Empreinte : `SHA256 e35a660421752b58989ee575566ff42a7c16ed3c9869a69dbce0bc23405d3a7c`

### Outil : Volatility 3
- **Pourquoi** : c'est l'outil de référence pour un dump RAM. Il est gratuit et s'installe avec `pip`.
- **Fonctions décisives** : `pstree` (qui a lancé quoi), `netscan` (connexions), `envars` (nom du poste, compte), `registry.printkey` (registre) et `malfind` (code injecté).
- **Adapté ?** Oui, sauf pour la MAC : Volatility ne la donne pas. J'ai écrit un petit script Python (`scripts/trouver_mac.py`) qui la cherche dans les morceaux de trames réseau restés en RAM. Je l'ai testé sur les pcap des Jobs 01 et 02, où il retrouve les bonnes MAC.

### Résumé analytique
- **Quand** : le 31/07/2019, de 12:45 UTC jusqu'au dump à 13:45 UTC.
- **Qui** : le poste `JOHNOC-PC` de l'utilisateur `johnoc`.
- **Quoi** : un document Word piégé installe une porte dérobée **Meterpreter**.
  - À 12:45, `johnoc` ouvre `invoice.docm`. La macro du document lance `rad5163B.tmp.exe`, qui se connecte à l'attaquant.
  - L'attaquant explore ensuite la machine avec `net`, `systeminfo`, `reg` et `whoami`.
  - À 12:53, il ajoute un `.vbs` dans la clé `Run` pour revenir à chaque ouverture de session.
  - `malfind` trouve du code Metasploit injecté en mémoire.
- **Ce qu'on ne sait pas** : les commandes lancées sont terminées, on ne voit pas de vol de fichier précis.

![Processus](captures/job03-processus.png)
![malfind](captures/job03-malfind.png)

### Détails de la victime

| Nom d'hôte | IP | MAC | Compte Windows |
|---|---|---|---|
| `JOHNOC-PC` | `172.16.169.167` | `00:0c:29:fd:e6:c5` | `johnoc` |

![Victime](captures/job03-victime.png)

### IOC

| Type | Valeur |
|---|---|
| IP | `172.16.169.164` port `4444` (serveur de l'attaquant, IP interne) |
| Fichiers | `invoice.docm`, `rad5163B.tmp.exe`, `rfhyMVOQxfc.exe`, `krtYMkVgyjNdd.vbs` |
| Registre | clé `Run` de `johnoc`, valeur `YPDKhVAXzZSU` |
| Domaines / URL | aucun trouvé avec ces plugins |

![IOC](captures/job03-ioc.png)

---

## Conclusion

**1. Événements suspects** : 3 postes infectés. Chaque malware contacte régulièrement un serveur de l'attaquant.

**2. Outils et techniques de l'attaquant**
- Job 01 : RAT Java téléchargé via GitHub.
- Job 02 : malware téléchargé depuis un site piraté.
- Job 03 : document Word avec macro, Metasploit et persistance par le registre.
- Dans les 3 cas, le malware envoie des infos sur la victime à son serveur.

**3. Dommages**
- Prise de contrôle à distance des 3 postes.
- Informations sur les victimes envoyées à l'attaquant (poste, compte, système).
- Registre modifié sur `JOHNOC-PC`.
- Je n'ai pas de preuve d'un vol de fichiers précis : soit les données sont chiffrées, soit elles ne sont pas visibles.

**4. Recommandations**
- Isoler les 3 postes, les réinstaller et changer les mots de passe des 3 comptes.
- Bloquer les IOC sur le pare-feu (IP et domaines ci-dessus).
- Bloquer les macros des documents Office venant d'Internet.
- Sensibiliser les utilisateurs aux pièces jointes et téléchargements.
- Surveiller les connexions sortantes inhabituelles (port 4444, HTTP vers des IP sans nom de domaine).
