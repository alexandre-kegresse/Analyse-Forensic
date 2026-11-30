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
