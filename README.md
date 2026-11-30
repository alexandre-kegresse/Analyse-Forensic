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
