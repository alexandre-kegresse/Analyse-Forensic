# Analyse-Forensic

Runtrack La Plateforme « Inspecteur Debug : résolution d'un crime informatique ».
Projet solo — Alexandre Kegresse.

Objectif : analyser deux captures réseau (pcap) et un dump de RAM, et faire pour chacun un rapport d'incident (résumé, victime, IOC).

> Les fichiers de preuve ne sont pas dans le dépôt (trop lourds, traces de malwares). Leur empreinte SHA-256 est notée dans chaque job pour prouver qu'on a travaillé sur le bon fichier.

---

## Job 01 — Capture réseau `job01.pcap`

**Outil : Wireshark 4.6**
- Pourquoi : c'est l'outil de référence pour lire un pcap, gratuit, et il décode presque tous les protocoles (NBNS, Kerberos, DNS, TLS…).
- Fonctions décisives : les filtres d'affichage, *Statistiques > Points de terminaison* pour trouver la machine qui parle le plus, et *Suivre > Flux TCP* pour lire le contenu d'une connexion.
- Limite : le trafic HTTPS est chiffré, on voit le nom du site (SNI) mais pas l'URL complète ni le fichier téléchargé.

Empreinte du fichier : `SHA256 c48854c24223cf7b4e9880ea72a21a877e4138e4ce36df7b7656e5c6c4043f68`
Capture du 30/07/2024, de 02:38:48 à 02:48:34 UTC (10 minutes, 11 562 paquets).

### Résumé analytique

- **Quand** : le 30/07/2024 à partir de 02:39:52 UTC.
- **Qui** : le poste `DESKTOP-SKBR25F` de l'utilisateur `ccollier`, dans le domaine `wiresharkworkshop.online`.
- **Quoi** : le poste est infecté par **STRRAT**, un RAT (cheval de Troie d'accès à distance) écrit en Java.
  0. 02:39:12 : `ccollier` s'authentifie sur le domaine (Kerberos AS-REQ, paquet 913).
  1. 02:39:52 : téléchargement depuis `github.com` / `objects.githubusercontent.com`, puis de bibliothèques Java sur `repo1.maven.org` (≈ 8,8 Mo).
  2. 02:40:05 : connexion au serveur de l'attaquant `141.98.10.79` sur le port TCP `12132`.
  3. 02:40:06 : requête vers `ip-api.com/json/` pour connaître l'IP publique et le pays de la victime.
  4. Ensuite et jusqu'à la fin de la capture : un message « ping » toutes les 5 secondes environ vers le serveur, en clair.

Le message envoyé au serveur contient : `ping|STRRAT|1BE8292C|DESKTOP-SKBR25F|ccollier|Microsoft Windows 11 Pro|64-bit|Windows Defender|...|1.6|US:United States|...`
Le nom du malware, le poste, l'utilisateur, le système et l'antivirus sont envoyés en clair. Un des champs est encodé en Base64 : c'est le titre de la fenêtre active de l'utilisateur (décodé avec CyberChef : `Program Manager`, `Documents`, `Pictures`, `pounds-formula [Compatibility Mode] - PowerPoint`). L'attaquant voit donc ce que fait l'utilisateur.

Constat : dans ces 10 minutes, le serveur n'envoie aucune commande et on ne voit pas de vol de fichier. Le point de départ de l'infection (mail, clic sur un fichier ?) n'est pas dans la capture.

![Flux TCP STRRAT](captures/job01-flux-strrat.png)

En bas de la fenêtre : `204 client pkt(s), 0 server pkt(s)`. La victime parle, le serveur ne répond jamais pendant la capture : aucune commande reçue.

### Détails de la victime

| Élément | Valeur | Où je l'ai trouvé |
|---|---|---|
| Nom d'hôte | `DESKTOP-SKBR25F` | NBNS |
| Adresse IP | `172.16.1.66` | Points de terminaison |
| Adresse MAC | `00:1e:64:ec:f3:08` | NBNS (couche Ethernet) |
| Compte Windows | `ccollier` | Kerberos (`CNameString`) |
| Domaine | `wiresharkworkshop.online` (contrôleur `WIRESHARK-WS-DC`, `172.16.1.4`) | Kerberos / NBNS |

![Victime](captures/job01-victime.png)

### Indicateurs de compromission (IOC)

| Type | Valeur | Rôle |
|---|---|---|
| IP:port | `141.98.10.79:12132` (TCP) | Serveur de commande STRRAT (C2) |
| URL | `http://ip-api.com/json/` (`208.95.112.1`) | Géolocalisation de la victime (site légitime détourné) |
| Domaines | `github.com`, `objects.githubusercontent.com` | Téléchargement d'un fichier (URL exacte non visible, HTTPS) |
| Domaine | `repo1.maven.org` | Téléchargement des bibliothèques Java du malware |
| User-Agent | `Chrome/73.0.3683.86` | Navigateur de 2019 utilisé par le malware pour `ip-api.com` |
| Chaîne réseau | `ping\|STRRAT\|` | Signature du message envoyé au C2 |

Attention : GitHub, Maven et ip-api sont des services légitimes. On ne peut pas les bloquer, ils sont utiles comme indice dans l'enchaînement, pas seuls.

![IOC](captures/job01-ioc.png)

---

## Job 02 — Capture réseau `2024-09-04-traffic-analysis-exercise.pcap`

**Outil : Wireshark 4.6** (même choix qu'au Job 01). Ici c'est surtout le filtre `http.request` qui a été décisif : le serveur de l'attaquant parle en HTTP non chiffré, donc on lit directement les requêtes.

Empreinte du fichier : `SHA256 8fee06d0b1686faab4364f5b7a741e736ad7e713d5ca9299ff9161a4b4d4862e`
Capture du 04/09/2024, de 17:32:31 à 18:32:07 UTC (1 heure, 5 091 paquets).

### Résumé analytique

- **Quand** : le 04/09/2024 à partir de 17:35:04 UTC.
- **Qui** : le poste `DESKTOP-RNVO9AT` de l'utilisateur `afletcher`, dans le domaine `bepositive.com`.
- **Quoi** : le poste est infecté par **Koi Loader / Koi Stealer** (un « loader » qui installe ensuite un voleur de données).
  1. 17:35:04 : connexion HTTPS au site `www.bellantonicioccolato.it` (`46.254.34.201`), un site italien probablement piraté. Environ 700 Ko reçus. C'est sans doute le téléchargement du malware, mais le contenu est chiffré.
  2. 17:35:06 : premier `POST /foots.php` vers `79.124.78.197` en HTTP. Le message commence par `101|30168213-3be0-a751-81a0-cf3b228c8654|…` : la victime s'enregistre auprès du serveur avec un identifiant unique.
  3. 17:35:11 : `GET /index.php?id=&subid=qIOuKk7U` puis `POST /index.php` : deuxième étape (le stealer). Les données envoyées (105 octets) sont chiffrées.
  4. Ensuite jusqu'à 18:31:53 : un `POST /foots.php` toutes les 1 à 1,5 minutes (`102|<identifiant>`), 48 requêtes au total. La machine attend des ordres.

Comment j'ai trouvé le nom du malware : contrairement au Job 01, le nom n'est pas écrit dans le trafic. J'ai cherché l'IP `79.124.78.197` et l'URL `/foots.php` : plusieurs analyses publiques de ce même exercice et le site malware-traffic-analysis.net associent ce schéma (`/foots.php`, puis `index.php?id=&subid=`) à Koi Loader / Koi Stealer.

Constat : on ne peut pas dire précisément quelles données ont été volées. Tout ce qui est envoyé est chiffré, et les envois sont petits.

![Requêtes HTTP vers le C2](captures/job02-http-c2.png)

### Détails de la victime

| Élément | Valeur | Où je l'ai trouvé |
|---|---|---|
| Nom d'hôte | `DESKTOP-RNVO9AT` | NBNS (confirmé par DHCP) |
| Adresse IP | `172.17.0.99` | NBNS / DHCP |
| Adresse MAC | `18:3d:a2:b6:8d:c4` | NBNS (couche Ethernet) |
| Compte Windows | `afletcher` | Kerberos (`CNameString`) |
| Domaine | `bepositive.com` (contrôleur `WIN-CTL9XBQ9Y19`, `172.17.0.17`) | Kerberos / NBNS |

![Victime](captures/job02-victime.png)

### Indicateurs de compromission (IOC)

| Type | Valeur | Rôle |
|---|---|---|
| IP | `79.124.78.197` (HTTP, port 80) | Serveur de commande Koi (C2) |
| URL | `http://79.124.78.197/foots.php` | Enregistrement puis « battement de cœur » de la victime |
| URL | `http://79.124.78.197/index.php?id=&subid=qIOuKk7U` et `/index.php` | Deuxième étape (stealer) |
| Domaine / IP | `www.bellantonicioccolato.it` (`46.254.34.201`) | Site qui a servi le malware (HTTPS) |
| User-Agent | `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; …)` | Faux Internet Explorer 7 utilisé par le malware |
| Identifiant | `30168213-3be0-a751-81a0-cf3b228c8654` | Identifiant de la victime chez l'attaquant |

![IOC](captures/job02-ioc.png)

---

## Job 03 — Dump RAM `memdump.mem` (Windows infecté par un trojan)

**Outil : Volatility 3** (2.28)
- Pourquoi : c'est l'outil de référence pour analyser un dump RAM. Il est gratuit, s'installe avec `pip` et reconnaît Windows tout seul (il télécharge les symboles chez Microsoft).
- Plugins utilisés : `windows.info` (système et heure), `windows.pstree` (qui a lancé quoi), `windows.netscan` (connexions), `windows.cmdline`, `windows.envars` (nom du poste, compte), `windows.registry.printkey` (clé Run), `windows.malfind` (code injecté).
- Limite : Volatility ne donne pas l'adresse MAC. J'ai écrit un petit script Python (`scripts/trouver_mac.py`) qui cherche dans la RAM des morceaux de trames réseau contenant l'IP de la victime. Je l'ai d'abord testé sur les pcap des Jobs 01 et 02 : il retrouve bien les bonnes MAC.

Empreinte du fichier : `SHA256 e35a660421752b58989ee575566ff42a7c16ed3c9869a69dbce0bc23405d3a7c`
Dump pris le 31/07/2019 à 13:45:40 UTC. Windows 7 SP1 32 bits.

### Résumé analytique

- **Quand** : le 31/07/2019 à 12:45 UTC.
- **Qui** : le poste `JOHNOC-PC`, compte `johnoc`.
- **Quoi** : un document Word piégé installe une porte dérobée **Metasploit (Meterpreter)**, qui donne à l'attaquant le contrôle à distance du poste.
  1. 12:45:34 : `johnoc` ouvre `C:\Users\johnoc\Downloads\invoice\invoice.docm` (document Word avec macro).
  2. 12:45:47 : Word lance `rad5163B.tmp.exe` depuis le dossier Temp. Word ne devrait jamais lancer un .exe : c'est la macro qui l'a fait.
  3. Ce programme ouvre une connexion vers `172.16.169.164` sur le port `4444`.
  4. 12:51 à 12:52 : l'attaquant explore la machine. Le trojan lance `cmd`, `netstat`, `net`, `systeminfo` et `reg`.
  5. 12:53:57 : **persistance**. Une valeur `YPDKhVAXzZSU` est ajoutée dans la clé `Run` de `johnoc` et pointe vers `krtYMkVgyjNdd.vbs` : le malware se relance à chaque ouverture de session. Ce script lance `rfhyMVOQxfc.exe`, qui se reconnecte au même serveur.
  6. 13:38 à 13:40 : 9 commandes `whoami`. L'attaquant vérifie avec quel compte il a la main.

Pourquoi Meterpreter : `malfind` trouve, dans les 2 processus suspects, des zones mémoire à la fois inscriptibles et exécutables. Elles commencent par `fc e8 82 00 00 00 60 89 e5…`, le début connu du shellcode Metasploit. D'autres zones commencent par `MZ` suivi de `e8 00 00 00 00 5b 52 45 55`, le chargeur de la DLL Meterpreter injectée en mémoire. On retrouve aussi le port 4444 (port par défaut de Metasploit) et des noms de fichiers au hasard.

Dommages constatés : contrôle à distance du poste, reconnaissance du système et du réseau, modification du registre (persistance). Je ne vois pas de vol de fichier précis dans la RAM. Les commandes `cmd` sont terminées, donc leur contenu n'est plus visible.

À noter : `FTK Imager.exe` (lancé à 12:46) n'est pas malveillant. C'est l'outil qui a servi à faire ce dump.

![Chaîne des processus](captures/job03-processus.png)

![Code injecté (malfind)](captures/job03-malfind.png)

### Détails de la victime

| Élément | Valeur | Où je l'ai trouvé |
|---|---|---|
| Nom d'hôte | `JOHNOC-PC` | `windows.envars` (COMPUTERNAME) |
| Adresse IP | `172.16.169.167` | `windows.netscan` |
| Adresse MAC | `00:0c:29:fd:e6:c5` (carte réseau VMware) | `scripts/trouver_mac.py` |
| Compte Windows | `johnoc` | `windows.envars` (USERNAME) |

![Victime](captures/job03-victime.png)

### Indicateurs de compromission (IOC)

| Type | Valeur | Rôle |
|---|---|---|
| IP:port | `172.16.169.164:4444` (TCP) | Serveur Metasploit de l'attaquant. C'est une IP interne : l'attaquant est sur le même réseau |
| Fichier | `C:\Users\johnoc\Downloads\invoice\invoice.docm` | Document piégé (point d'entrée) |
| Fichier | `C:\Users\johnoc\AppData\Local\Temp\rad5163B.tmp.exe` | Trojan lancé par Word |
| Fichier | `C:\Users\johnoc\AppData\Local\Temp\krtYMkVgyjNdd.vbs` | Script de persistance |
| Fichier | `…\Temp\rad41020.tmp\rfhyMVOQxfc.exe` et `bVwHCYX.exe` | Nouvelles copies du trojan (connectées au port 4444) |
| Registre | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` → `YPDKhVAXzZSU` | Relance au démarrage de session |

Domaines et URL : aucun trouvé avec ces plugins. Tout passe par l'IP interne de l'attaquant.

![IOC](captures/job03-ioc.png)
