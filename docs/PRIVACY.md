# Privacy

What the LinuxGSM Panel keeps, for how long, and what leaves your server. The panel is software you
run yourself: there is no service behind it, no account to make, and nothing is sent to its authors.

## In short

- **Everything stays on your server.** The panel's data lives in `data/` on the host it runs on
  (`chmod 700`), and secrets in it are encrypted.
- **No telemetry, no analytics, no tracking.** The panel never reports usage, errors or anything else
  to anyone. Its pages load no third-party scripts, fonts or images: everything is served from the
  panel itself.
- **No e-mail.** The panel sends none.
- **Local first.** Where the panel can answer a question from your own server, it does; it asks an
  outside service only when it has to, and keeps working when that service does not answer.

## What the panel stores

| What | Why | Protected by |
| --- | --- | --- |
| Accounts: username, display name, group, e-mail if you enter one | Signing in, permissions | Password stored only as an Argon2id hash; e-mail, 2FA secret and linked Telegram chat encrypted (AES-256-GCM) |
| Sign-in sessions: when, from which address, which browser | "Sign out everywhere", spotting a stolen session | Address and browser text encrypted |
| Audit log: who changed what, when, from which address | Accountability; the sign-in attack counter | The address is reduced to its network (a /24 for IPv4, a /64 for IPv6) after `audit_ip_retention_days` (90 by default) |
| Remote hosts: address, SSH user, SSH password or key **path**, pinned host key | Managing them over SSH | Encrypted; an SSH key file stays where you keep it |
| Game servers, their settings and stats history (CPU, memory, players; a host's CPU, memory, disk and network traffic) | The dashboard and the History charts | Per-minute stats older than 14 days are deleted; hourly summaries older than a year are deleted; both go when you delete the server or host |
| Database logins for game databases | The Databases page | Encrypted |
| Kept copies of databases (made before a game server's or a website's database is deleted) | Getting a deleted database back | On the database's own host, readable by root only; removed after 30 days (checked daily) |
| Alert devices (browser push subscriptions) and linked Telegram chats | Sending you your alerts | Encrypted; removed when you remove the device, unlink, or the account is deleted |
| Alert channel tokens (Telegram, Discord, ntfy) | Sending alerts | Encrypted |
| API tokens, 2FA backup codes, invite links | Signing in, inviting people | Stored only as hashes |
| SFTP keys: each user's SSH public keys, their label and when each was last used | Signing in to the panel's [SFTP service](sftp.md) | A public key is not a secret and is stored as it is; removed with the key or the account |
| The SFTP service's host key | Proving the SFTP service is this panel's | Encrypted in `config.json` (AES-256-GCM); never leaves the server |
| The HTTPS certificate and its private key (`data/ssl`), your own or a Let's Encrypt one if you put one in | Serving HTTPS | The key is readable by the panel's account only (mode 0600); it never leaves the server and is not in the audit log, which records the certificate's name, issuer, expiry and fingerprint |
| Websites: each site's name, kind, domains, limits and settings; who it is granted to | Running the sites on the Websites page | Each site's proxy token, object-cache password and app environment variables, an operator's own certificate key and a host's tunnel token are encrypted (AES-256-GCM); the site's files and database stay on its host, in the site's own account |
| Websites' visitor logs | Only when you turn a site's access log on (off by default) | Kept in the host's journal for the days set in the websites' Security settings (7 by default, 1 to 90), with each visitor's address reduced to its network (/24, /48) |
| Websites' blocked visitors | While a host's blocking is on (on by default): only sign-in attempts, requests for paths only scanners ask for, and the refused requests of an address while it is blocked, never other visits | The web proxy's security log, root only, kept two days: the time, the visitor's full address (a ban needs it), the method, the site's name and the status, no path, query, header or cookie. A blocked address, why and until when, is kept on the host while it is blocked; every ban and its end is in the audit log |
| Panel backups | Restoring the panel | Kept 14 days by default (1–365, Panel Server → Panel → Backups); can be encrypted with a passphrase |

The encryption key ring is `data/cred_key`, on the same host so the panel can start unattended. It
protects a copied database or backup, not a server someone has taken over; full-disk encryption covers
a stolen disk.

## How long

| Data | Kept |
| --- | --- |
| Full IP addresses in the audit log | 90 days (`audit_ip_retention_days`; 0 keeps them), then reduced to the network |
| Audit log entries | Until you set `audit_log_retention_days` in `config.json` (off by default) |
| Stats history | Per-minute samples 14 days; hourly summaries (average, peak, low) 1 year |
| Panel backups | 14 days by default (1–365) |
| "Remember me" sign-in | 3 days by default (Settings → Sessions & Security) |
| Device cookie (in your browser: your account's number and a random value, so wrong passwords sent from elsewhere do not pause your sign-in) | 180 days from your last sign-in; signing out clears it |
| Everything else | Until you delete it |

## What leaves your server

Each of these connects from your server to the service named, which sees your server's IP address and
the request. Nothing in them names you or your players. The web requests the panel makes itself name
`linuxgsm-panel` as their user agent; the update check's `git fetch` and the public-address lookup
(`curl`, then `dig`) are those tools' own requests and say what they always do.

| Service | When | What it is sent | Can it be turned off? |
| --- | --- | --- | --- |
| **GitHub** (`api.github.com`, `github.com`, `raw.githubusercontent.com`) | Checking for panel updates (at most every 5 minutes while a page shows the badge, and in the background every 30 minutes, or less often as set in Settings → Schedules), listing and switching branches, and the signed add-on catalog (daily, and on the Add-ons card's Refresh) | Which commit is newest | Yes: Settings → Outside services → *Panel update check*. Off: no "Update available"; update from the shell with `install.sh` |
| **GitHub** (`raw.githubusercontent.com`, `api.github.com`) | LinuxGSM's list of supported games and their package lists (re-read weekly), its newest version (daily) and its release notes (daily) | Which list or release notes to fetch | Yes: Settings → Outside services → *LinuxGSM game list and release notes*. Off: the copy already downloaded is used (a new install has none) |
| **Image registries and app publishers** (`registry-1.docker.io`, `auth.docker.io`, `ghcr.io`, `mcr.microsoft.com`, `api.github.com`, `api.wordpress.org`, `version.phpbb.com`, `download.phpbb.com`, `updates.drupal.org`, `classic.drupal.org`, `mybb.com`) | Once a day, to find newer releases of the images, add-ons and website apps the panel installs (docs/websites-runtime.md, "Newer releases from their publishers") | Which image tag or release list is asked for | Yes: Settings → Outside services → *App and add-on releases from their publishers*. Off: only the versions in the signed catalog are offered |
| **linuxgsm.com** | Game icons on the install page | Which icon | Yes: Settings → Outside services → *Game icons*. Off: icons already downloaded, initials for the rest |
| **Steam Web API** | Opening a server's Workshop card | The Workshop item and collection ids shown | Yes: Settings → Outside services → *Steam Workshop titles*. Off: the ids are shown without titles |
| **Modrinth** | Searching for or installing a Minecraft plugin or datapack | The search words and your Minecraft version | Yes: Settings → Outside services → *Minecraft plugins and datapacks*. Off: no search or install from Modrinth |
| **api.ipify.org**, then OpenDNS | Finding a host's public address for players' connect line, **only** when the host has no public address of its own (behind a router) | Nothing but the request | Yes: Settings → Outside services → *Public address lookup*. Off: the host's own address is shown |
| **Have I Been Pwned** (`api.pwnedpasswords.com`) | Setting or changing a password (setup, Account, Users, `manage.py`), **only** after the panel's own lists have passed it | The first 5 characters of the password's SHA-1 hash, never the password or the rest of its hash (k-anonymity), with padding so the answer's size says nothing; only to `api.pwnedpasswords.com/range/`, redirects refused | Yes: Settings → Outside services → *Have I Been Pwned password check*. Off: only the panel's own lists are checked; no answer within 3 seconds keeps their result |
| **Telegram, Discord, ntfy** | Sending an alert, when you set the channel up. With a command bot on (Notifications → *Commands from Telegram*, *Two-way command bot* for Discord), the panel also keeps a connection open to Telegram or Discord to receive commands | The alert's short text. By default it names no person and no address (Notifications → *Include details* adds them). A command bot's answers go to the chat they were asked in | Yes: each channel's on/off switch, and the command bot's own. ntfy can be [your own server](NTFY-SELF-HOST.md) |
| **Your browser's push service** (Mozilla, Apple, Google, Microsoft) | Sending an alert to a device you turned alerts on for | The alert, encrypted end to end between the panel and your browser; the push service sees only its size and time | Yes: per device (Account → Alerts on this device) |
| **Your own Telegram chat** | Alerts, once you link it (Account → Link my Telegram) | The same short text as a browser alert | Yes: Unlink Telegram |
| **Tailscale** | If you use Tailscale, its client on your server talks to Tailscale's coordination server, or to your own Headscale server when you set one (the `/tailscale` page's *Control server*); then no Tailscale coordination server is involved | Tailscale's own traffic, under Tailscale's terms, or your Headscale's | Yes: don't use it, or log the host out |
| **Ubuntu package mirrors** | OS updates you start, and the daily check for them (an `apt update` on every host the panel manages, as Ubuntu's own daily apt timer also does) | Which packages are available | Yes: Settings → Schedules → *OS update check* (the daily check; updates you start still fetch). Off: no alert for waiting updates; a host's Maintenance tab checks when you press Check. The mirrors are the ones your system is set to use |
| **Add-on images and the add-ons themselves** | Installing an add-on (a server's Add-ons tab): Podman from Ubuntu's archive, then the add-on's image. IW4MAdmin: built on the host, which fetches Microsoft's ASP.NET Core runtime image from `mcr.microsoft.com` (by digest), curl and unzip from Ubuntu's archive (its first stage only) and IW4MAdmin's release archive from GitHub (`RaidMax/IW4M-Admin`, one release, checked by its sha256). BlueMap: from its author's registry (`ghcr.io/bluemap-minecraft/bluemap`, pinned by digest). B3: built on the host, which fetches the Python base image from Docker Hub, git from Debian's archive, B3's source from GitHub (`FMSMITH91/big-brother-bot`, one commit) and its Python packages from PyPI. An add-on's Update fetches the same again at the new pin. Once running, an add-on's network reaches only the game and its database: IW4MAdmin's own calls to its author's master server (`master.iw4.zip`) fail, so it sends nothing there | The downloads' usual requests | Yes: add-ons are installed only when you install one; remove it to stop it |
| **Websites you install** (Podman from Ubuntu's archive; images from `registry-1.docker.io`; apps from `github.com` and its download hosts `codeload.github.com`, `objects.githubusercontent.com` and `release-assets.githubusercontent.com`, `download.phpbb.com`, `ftp.drupal.org`, `downloads.wordpress.org` and `download.simplemachines.org`) | Installing or updating a website or a host's web proxy: the host downloads the app, its container image and Ubuntu's or Debian's updates for it. The page cache's proxy is built on the host, which also asks Go's module proxy (`proxy.golang.org`) and checksum service (`sum.golang.org`) | The usual download requests | Yes: they happen only when you install or update one, or the nightly window does. Nightly updates have their own switches on the Updates page; the page cache's build has one in the websites' Security settings |
| **A running website's own project** (WordPress: `api.wordpress.org`, `developer.wordpress.org`, `downloads.w.org`, `downloads.wordpress.org`; MyBB: `mybb.com`; phpBB: `version.phpbb.com`; Drupal: `updates.drupal.org`; a Node.js app's build: `registry.npmjs.org`) | While a one-click app runs, its own update and file checks, and WordPress's own downloads; a Node.js app, only while it is built. Any other site reaches nothing outside, unless a superadmin gives it full internet access: then it may reach anything | What that app sends its project (WordPress's version check names the site's address and its versions) | Not in Outside services: these are the app's own requests. Stop the website, or turn its update checks off in the app where it lets you |
| **ipwho.is** (B3's online geolocation) | Only when a B3 add-on's *Geolocation* is set to *Online: city* (off by default): each player who joins the game | The player's IP address, to look up their city, which B3 shows in the game (`!locate`, the join message) | Yes: B3's settings on the Add-ons tab → *Geolocation* → Off or Offline |
| **Mojang** (`piston-meta.mojang.com`, `piston-data.mojang.com`; BlueMap) | Only when you install BlueMap, after ticking that you accept Mojang's EULA, and on its Update: the panel's host reads Mojang's list of Minecraft versions and that version's details, and the game's host downloads that version's client file (about 30 MB), which BlueMap textures the map with. BlueMap itself reaches no network, and its map shows no players | Nothing but the requests: which Minecraft version | Yes: BlueMap is installed only when you install it, and never without the EULA ticked; remove it to stop it |
| **db-ip.com** (B3's offline geolocation) | Only when a B3 add-on's *Geolocation* is set to *Offline: country*: the panel's host downloads DB-IP's free "IP to Country Lite" database (CC BY 4.0) from db-ip.com, once a month by itself (one download for all servers; between tries it waits, 6 hours or more), and puts it in the add-on's folder. B3 then finds each player's country on the game's host | Nothing but the request: **no player address** is sent; the lookups stay on the host | Yes: Settings → Outside services → *Country database for B3*. Off: no download, and B3 keeps the copy it has. Geolocation Off downloads nothing either |
| **The address you give for a website allow list** | Only when a host's web proxy is in Restricted mode and a superadmin set *A list from an address* on the proxy card: the panel's host reads that list when the address is saved and once a day (https only, port 443, public addresses only, no redirect, at most 256 KB) | Nothing but the request | Yes: Settings → Outside services → *Website allow lists read from an address*. Off: nothing is read, and the host keeps the last list it read. Clearing the address stops it too |
| **Let's Encrypt** (`acme-v02.api.letsencrypt.org`) | Only while a website is online with an automatic certificate: the host's web proxy asks for and renews a certificate for each of the site's domains | The domain names, the host's IP address, and a contact e-mail only if you set one (none by default) | Yes: put no site online, or give a site your own or your CDN's certificate instead |
| **Your CDN or tunnel provider** (for example Cloudflare) | Only when you choose the Restricted mode behind a CDN, or the Tunnel mode, for a host's websites | Every visitor's request to those sites passes through the provider, which sees it as a CDN does | Yes: the Public mode uses no provider |
| **Cloudflare's API** (`api.cloudflare.com`) | Only after a superadmin connects Cloudflare on the Websites page with an API token: checking the token, listing its zones, reading a website's domain records on its Domains tab, and creating or deleting the records the superadmin confirms | The token (in a header), the domain names and the host's public addresses in the records created | Yes: Settings → Outside services → *Cloudflare DNS*, or Disconnect on the card. Off: nothing is sent; create records by hand |
| **Steam, or a game's own release source, from each game host** | The daily game update check: LinuxGSM's `check-update` on each game server, once a day, so the Updates page can say when a newer game build is out (and the nightly window can install it) | Which build of the game is newest (the host's address, as for any download) | Yes: Settings → Outside services → *Daily game update check*. Off: no game update is found or installed by itself; Check games now and a server's check-update still ask when you press them |
| **Software you install through the panel** | Installing or updating a game server (LinuxGSM from `linuxgsm.sh` and GitHub, then the game from Steam or its own source), preparing a host (gamedig from the npm registry, and Node.js from NodeSource's repository when the host has no recent one), installing Tailscale (`tailscale.com`), attaching Ubuntu Pro (Canonical) | The usual download requests of that software; Ubuntu Pro also gets the token you give it | Yes: they happen only when you start them |

Every switch is on by default and is checked where the request is made, so nothing in the panel
reaches a service while its switch is off. Turning off the update check or the breached-password check
asks first, because each is a security control.

The installer, run by you, also downloads the panel from GitHub and its dependencies from their usual
sources, and asks one service for the host's public address only when the host is behind a router. A
fresh install and every update also download the list of 100,000 common passwords the breached-password
check uses (`data/common-passwords-100k.txt`, from the SecLists project on `raw.githubusercontent.com`,
pinned to one commit and checked against its SHA-256), but only when the file is missing or does not
match: a host that has it downloads nothing. If the download fails, the install or update carries on
and that list is skipped until it is there.

## Your controls

- **Alert text:** Notifications → *Include details (IP addresses, usernames)*, off by default.
- **IP ageing:** `audit_ip_retention_days` in `data/config.json` (90 by default).
- **Audit log length:** `audit_log_retention_days` in `data/config.json`.
- **Backups:** how many days to keep, and a passphrase to encrypt them.
- **Alert devices and Telegram:** remove a device, unlink Telegram, or tick *Stop alerts on this device*
  when you sign out.
- **Your browser:** signing out clears the panel's cookies, its saved pages and its browser storage
  (the console's command history among them). When you keep alerts on that device, its alert
  subscription stays.
- **Outside services:** Settings → Outside services has one switch per service the panel itself asks, each with a
  note of what stops working when it is off.
- **Accounts:** deleting an account removes its devices, sessions and linked chat.

## Changes

This page changes with the panel. What is new in each release is in the [changelog](CHANGELOG.md).
