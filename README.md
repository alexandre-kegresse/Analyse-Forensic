# Analyse-Forensic

Runtrack La Plateforme « Inspecteur Debug » — Alexandre Kegresse (solo).

Analyse de 2 captures réseau et d'un dump RAM, avec un rapport d'incident pour chacun.
Les fichiers de preuve ne sont pas dans le dépôt (trop lourds, contiennent des malwares).

| Job | Preuve | Outil | Malware trouvé |
|---|---|---|---|
| 01 | `job01.pcap` | Wireshark | STRRAT (RAT Java) |
| 02 | `2024-09-04-traffic-analysis-exercise.pcap` | Wireshark | Koi Loader / Koi Stealer |
| 03 | `memdump.mem` | Volatility 3 | Meterpreter (Metasploit) |

---

## Job 01 — `job01.pcap`

**Outil** : Wireshark, avec les filtres d'affichage et « Suivre le flux TCP ».

**Résumé** : le 30/07/2024 vers 02:40 UTC, le poste de `ccollier` télécharge des fichiers depuis GitHub et Maven, puis se connecte à `141.98.10.79:12132`. Il envoie toutes les 5 secondes un message en clair qui commence par `ping|STRRAT|`. Le serveur ne répond jamais pendant la capture.

| Victime | |
|---|---|
| Nom d'hôte | `DESKTOP-SKBR25F` |
| IP | `172.16.1.66` |
| MAC | `00:1e:64:ec:f3:08` |
| Compte | `ccollier` |

![Victime](captures/job01-victime.png)

| IOC | |
|---|---|
| Serveur de l'attaquant | `141.98.10.79:12132` |
| Géolocalisation | `http://ip-api.com/json/` |
| Téléchargements | `github.com`, `objects.githubusercontent.com`, `repo1.maven.org` |

![IOC](captures/job01-ioc.png)
![Flux STRRAT](captures/job01-flux-strrat.png)

---

## Job 02 — `2024-09-04-traffic-analysis-exercise.pcap`

**Outil** : Wireshark, avec le filtre `http.request` (le serveur de l'attaquant parle en HTTP non chiffré).

**Résumé** : le 04/09/2024 à 17:35 UTC, le poste de `afletcher` télécharge un fichier sur `www.bellantonicioccolato.it`. Il s'enregistre ensuite auprès de `79.124.78.197` (`POST /foots.php`), puis le contacte toutes les minutes jusqu'à la fin de la capture. Le nom Koi vient de recherches sur l'IP et l'URL : il n'est pas écrit dans le trafic.

| Victime | |
|---|---|
| Nom d'hôte | `DESKTOP-RNVO9AT` |
| IP | `172.17.0.99` |
| MAC | `18:3d:a2:b6:8d:c4` |
| Compte | `afletcher` |

![Victime](captures/job02-victime.png)

| IOC | |
|---|---|
| Serveur de l'attaquant | `79.124.78.197` (`/foots.php`, `/index.php`) |
| Site qui a servi le malware | `www.bellantonicioccolato.it` (`46.254.34.201`) |
| User-Agent | faux Internet Explorer 7 (`MSIE 7.0`) |

![IOC](captures/job02-ioc.png)
![Flux C2](captures/job02-http-c2.png)

---

## Job 03 — `memdump.mem`

**Outil** : Volatility 3 (`pstree`, `netscan`, `envars`, `malfind`, `registry.printkey`). Pour la MAC, Volatility ne la donne pas : j'ai utilisé un petit script Python (`scripts/trouver_mac.py`).

**Résumé** : le 31/07/2019 à 12:45 UTC, `johnoc` ouvre `invoice.docm`. La macro du document lance `rad5163B.tmp.exe`, qui se connecte à `172.16.169.164:4444`. L'attaquant explore ensuite la machine (`net`, `systeminfo`, `reg`, `whoami`). Il ajoute aussi un `.vbs` dans la clé `Run` pour revenir à chaque ouverture de session. `malfind` trouve du code Metasploit injecté en mémoire.

![Processus](captures/job03-processus.png)
![malfind](captures/job03-malfind.png)

| Victime | |
|---|---|
| Nom d'hôte | `JOHNOC-PC` |
| IP | `172.16.169.167` |
| MAC | `00:0c:29:fd:e6:c5` |
| Compte | `johnoc` |

![Victime](captures/job03-victime.png)

| IOC | |
|---|---|
| Serveur de l'attaquant | `172.16.169.164:4444` |
| Document piégé | `invoice.docm` |
| Trojan | `rad5163B.tmp.exe`, `rfhyMVOQxfc.exe` |
| Persistance | clé `Run` → `krtYMkVgyjNdd.vbs` |

![IOC](captures/job03-ioc.png)
