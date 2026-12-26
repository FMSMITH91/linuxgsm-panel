# Websites: how they run

This page is for operators. It says where a website runs, what limits it, how the web proxy is set up,
and where every pinned image and download comes from.

## Where websites run

A website runs on the panel's own host or on any host the panel manages. You pick the host in the **Add a
website** dialog (the picker shows when there is more than one); sites you already have stay where they are.
Each host with sites runs its own web proxy, its own blocked-visitors jails and its own egress guard, and its
exposure mode (Public, Restricted or Tunnel) is set on the web proxy card for that host.

A website needs the panel's root helper: it creates the site's own Linux account, the web proxy's service, the
jails and the egress guard. The panel's own host gets the helper from install.sh. On a managed host the panel
puts **its own copy** there itself, over the host's existing SSH connection, at
`/usr/local/lib/linuxgsm-panel/panel-helper` (root-owned, 0755):

- The copy is sent on the connection's standard input, written to a root-only temporary file and checked against
  its SHA-256 on the host before it is moved into place. Nothing is placed if the check fails.
- The panel checks it before the first website action after each start (a panel update restarts the panel) and
  every 30 minutes for each host with a web proxy, and replaces it when it is not the running panel's. A managed
  host runs the same helper as the panel, with no install.sh to run there.
- Only the website verbs are sent to it. Every other action on a managed host works as before.
- The first panel to place the helper writes its mark beside it (`websites-owner`): a host carries the websites
  of one panel only.

A host that cannot run websites is refused when you add a site, before anything is made, with the reason and
the fix:

| The host | What the panel says to do |
|------|------------|
| The panel's sign-in cannot become root | Give that account sudo without a password, or sign in as root |
| Not Ubuntu 22.04, 24.04 or 26.04, or not 64-bit Intel/AMD or ARM | Use a supported host |
| No `/usr/bin/python3` or no systemd | Install python3 (`sudo apt install python3`); systemd is needed |
| It runs its own panel | Add websites from that panel: it owns that host's web proxy, ports 80 and 443 and its website accounts |
| Another panel already runs websites there | Remove them from that panel first |

Podman is installed on the host when a first site needs it, as on the panel's own host. An administrator below
a superadmin adds sites on the managed hosts their ordinary group holds `manage_websites` on, never on the
panel's own host. A site goes online only once a superadmin has installed the web proxy on its host.

## One account and one container per site

Each site runs under its own account (`ws` followed by the site's number), in rootless Podman, from an
image the panel builds on the host from a base pinned by digest in the signed catalog (see "Images built on the
host" below). The container runs as that account's own user,
with every capability dropped, no new privileges, a read-only system and limits on memory (no swap), processes
and open files. Its server listens only on the host's loopback address, and it refuses any request that
does not carry the web proxy's secret token, so another account on the host cannot reach it directly.
A PHP site's server checks the token once per request: a path its `.htaccess` rewrites (WordPress sends every
path that is not a file to `index.php`) continues as the same request, so real visitors are never refused
there, while a request that did not come through the proxy is refused, its error page included. The token is
checked first in the server's own rewrite rules, before the site's `.htaccess` is read, so a site's own error page
(`ErrorDocument 403 /index.php`, written by a plugin or by hand) can no longer turn a refused request into one that
runs PHP. The token is made once, with the site, and no action changes it. Neither check names the token's
header in the answer's `Vary` header (a visitor sees only the `Vary` values Apache and the site set themselves).
A WordPress site's server also sends a path that is no file or folder to `index.php` on its own, whatever the
site's `.htaccess` holds, so saving WordPress's Permalinks settings can never leave its pretty links, `robots.txt`
or the REST API answering "Not Found"; the panel's plugin in the site also tells WordPress that its server rewrites
addresses, so the rules WordPress writes into `.htaccess` are complete.

A site has no route to the internet. WordPress reaches only the hosts its own update and Site Health checks use
(api.wordpress.org, downloads.wordpress.org, downloads.w.org for background updates, and developer.wordpress.org,
where api.wordpress.org redirects), through a small proxy that refuses any other host, port 443 only, and any name
resolving to a private or local address; each redirect is a new connection the proxy checks the same way. The
panel's must-use plugin lets WordPress's HTTPS requests to those hosts past its own name lookup
(the container has no name server, so update downloads failed), as the proxy checks the addresses itself. A
WordPress site with full egress has no proxy, and the plugin then sends nothing to it.

The other one-click PHP apps reach their own project's update hosts the same way, each its own list (the
panel's `APP_EGRESS_HOSTS` and the recipe's `egress` in the signed catalog, exact names only): MyBB mybb.com,
phpBB `version.phpbb.com`, Drupal `updates.drupal.org`. Simple Machines Forum gets none: its fetcher checks after
connecting that `primary_ip` is one of the host's own addresses, which a proxy's 127.0.0.1 never is. Their code
does not know about the proxy, so the panel tells PHP about it:

- the container's environment names it (`https_proxy`, `HTTPS_PROXY`, `http_proxy`; never `HTTP_PROXY`, which a
  request's `Proxy:` header can fake under CGI), which libcurl reads: Drupal's and phpBB's Guzzle and MyBB's
  curl;
- the `php.ini` prepends `/run/panel/egress-streams.php` (read-only, the panel's), which sets PHP's default stream
  context to the proxy, so `file_get_contents("https://...")` goes through it once `allow_url_fopen` is on (MyBB's
  File Verification). A site that sets its own `auto_prepend_file` replaces it, and its streams then have no way
  out;
- the proxy also answers name lookups (the container's resolver asks `127.0.0.1:53`, forwarded to the proxy's
  port over UDP) for the listed hosts only, with the same checked global addresses it connects to, and REFUSED
  for every other name: SMF and MyBB look a name up themselves and refuse to fetch without a public address;
- MyBB then asks for a tunnel to the address it got rather than the name. The proxy lets a tunnel to an address
  through only when its name service gave that address for a listed host in the last 5 minutes and the TLS hello
  the client sends names that host, so an address a CDN shares with other sites reaches only the listed name;
- phpBB asks for its version file over plain HTTP. The proxy fetches a GET or HEAD for that one host over HTTPS
  instead (the certificate checked against the host's trusted authorities), and passes the answer back. Port 80
  stays closed, and a redirect in the answer is a new request the proxy checks like any other.

MyBB's news feed (a third party's plain-HTTP feed host) is not an update host and stays blocked. A site whose
`php.ini` names no proxy (a plain PHP site) gets none of this. A Node.js app reaches npm's registry only while it
is being built. The egress guard (an
nftables table) keeps site accounts away from the host's other addresses (its LAN, tailnet and public
addresses), so a site cannot reach the panel's port or SSH. Its rules apply only to packets that carry a
site account's uid; a packet the kernel sends without a socket of its own (a reset for a closed port, a
ping reply, the last ACK of a closed connection) has no uid and is never dropped, so the host keeps
answering ping and refusing closed ports for every account while a website is online. With no website
on the host the guard holds no account at all, and it never holds root or a system account: the helper
refuses to load it with such a uid in its list, because the replies of every service that account runs
(SSH among them) would then be dropped too.

A site has no name server either. Its container gets a read-only `/etc/resolv.conf` from the panel
(`~/site/conf/resolv.conf`) that names no server and allows one try of one second, so a name lookup is
refused at once. Before, the container kept its image's own file (WordPress's names 1.1.1.1 and
1.0.0.1), which it cannot reach, and every lookup waited about 20 seconds. The same file is used by an
app's build and by an app's install steps. A site with **full egress** (a superadmin's switch) keeps the
name servers Podman gives it.

### WordPress's scheduled tasks

WordPress normally runs its scheduled tasks (publishing scheduled posts, update checks, plugins' jobs)
during a visitor's request, by sending a request to the site's own address. That visitor waited for it,
and with the page cache on the visit ended in an error. A WordPress site installed by the panel turns
that off (`DISABLE_WP_CRON` in its `wp-config.php`) and runs the tasks from a timer of the site's own
account instead (`lgsm-site-cron.timer`), every 5 minutes, inside the site's running container
(`podman exec lgsm-site php /var/www/html/wp-cron.php`). Each site keeps a fixed offset within the 5
minutes, so a host's sites do not all run at once. A run is skipped while the site is stopped or before
WordPress is installed. The page output is thrown away; PHP's errors go to the site account's journal,
without function arguments. The timer is written and started with the site, and removed with the site
(an install that fails and is undone removes it too).

Running the tasks in the running container costs about 0.13 s of Podman's own time per run, where a
separate wp-cli container took about 0.29 s and a second copy of PHP in memory (measured on Podman with
a Debian image).

The other apps need no timer. phpBB, MyBB and Simple Machines Forum start their tasks from an image in
the page that the visitor's browser fetches (`cron.php` or `task.php`), never from the server itself;
Drupal's automatic cron runs in the same PHP process after the page is sent. A task that looks a name up
now fails at once instead of waiting.

## CPU limits

A site's CPU limit is applied in one of three ways, which the panel picks for the host:

- **On the container**, when the host lets the site's account control its own CPU (the usual case on
  Ubuntu 24.04 and later).
- **On the whole account**, when the host does not delegate CPU control to user accounts. The panel then
  sets a CPU quota and weight on the account's user slice, which covers the site, its object cache and
  its gate together. The limit is just as strict; it is shared by those containers.
- **None**, only if neither could be set. The card says "this website runs without one" rather than
  hiding it.

## Disk

A site's disk limit (2048 MB unless an administrator changes it) counts the site's own folder: its files, its
backups and its settings. The panel measures it with `du`, as the site's account, before every upload and every
saved file. If `du` cannot read all of it, the panel does not guess: nothing is written, and the page says the use
could not be measured. A write that would pass the limit is refused.

A site's own code writes files without asking the panel, so the panel also measures every site about every five
minutes (a folder that takes long to measure, less often: at most hourly), one after another and at the lowest
priority:

| Its folder | What happens |
|---|---|
| 80 % of the limit | The site's page says so, and the *website disk limit* alert is sent |
| 100 % | Uploads, saved files and new backups are refused, with the same notice and alert |
| Its own files, without its backups, reach 120 % | The panel stops the site, writes it in the audit log and sends the alert. Delete files on the **Files** tab or raise the limit on the **Settings** tab, then press **Start**: it starts once its own files are under the limit |
| Part of it cannot be read, three times in a row | The page and an alert say that the limit is not being watched. The site is never stopped for it |

Backups count toward the limit but never stop a site. A host that does not answer changes nothing. During the nightly
updates a check waits for the item being updated.

The site's container images do not count toward that limit. They come from the signed catalog, they are the same
for every site of a kind, and old ones are removed after an update. Each site account keeps its own copy: about
1.1 GB for a WordPress site (its image and wp-cli's), about 1.1 GB for a PHP site, and about 0.3 GB for a Node.js
site (its image and the gate's nginx). On a host where `/home` has user quotas on, the panel also sets the site
account's quota, to the site's limit plus 4096 MB for those images. Where it has none, the site's **Settings** tab
says so under the disk limit: only the check above holds the site to it then, so a site can pass its limit for a few
minutes before it is stopped.

## The web proxy

One web proxy (Caddy) per host owns ports 80 and 443 while at least one site is enabled. It is
downloaded from Caddy's own release, checked against the sha256 in the signed catalog, and runs as its
own system user with only the right to bind low ports. Its admin interface is off. Any request for a name
it does not serve, including the bare IP address, is closed, so the panel itself is never reachable
through it.

### Page cache

The page cache needs Caddy built with the cache module. While it is on, Caddy's admin interface listens on a
unix socket in the proxy's runtime folder (owner-only; never a network port), so **Purge cache** empties one
site's pages through the cache module's own interface without restarting the proxy; with the page cache off
the admin interface stays off. The panel builds it on each host that has a web
proxy when a superadmin turns on **Page cache in the web proxy** in the Websites security settings (and again
after the plain proxy is installed while it is on). Turning it off applies at once: each host with an online
site loads the configuration without the cache, and its admin socket goes with it. The build runs in the
background and takes a few minutes;
a failure is shown on the security settings card, saying which part failed (the build, the check or the
install), with the reason and the build's last lines in the panel's log. A container
build from the pinned Caddy builder image runs `xcaddy` with the module at the exact version the catalog
names. Go checks every module against its checksum database. Where the pinned Caddy asks for a library version
with a known flaw, the build raises it to the fixed version (today golang.org/x/net to v0.62.0, and github.com/klauspost/compress to v1.20.5); that only sets a
minimum, so a later Caddy that needs a newer one still gets it. The build runs with every capability dropped
and on the host's own network, so Podman sets up no network of its own: it never turns on the host's IP
forwarding or adds firewall chains. The binary is then taken out of the image, written beside the installed
proxy with its owner and mode, run as the proxy's own unprivileged user to check that it contains the module,
and moved over the plain proxy. Every image the build made (its builder stage and the images it pulled, about
3 GB) is removed from root's image store afterwards, whether the build worked or not; no other image is
touched. Podman's small blob-info cache (`/var/lib/containers/cache`) is removed too, but only when the build
made it: one that was already there belongs to another tool and stays. Until then, a site's page cache is left out and nothing breaks, and a site's Performance tab says
whether the proxy is still being built or why its build failed.
The page cache is off by default. Logged-in visitors, form posts and admin pages always bypass it.

## Images built on the host

A pinned upstream image keeps every security issue its distribution has fixed since the image was last rebuilt,
and the official images are rebuilt days (Debian) or weeks (Alpine) after a fix is published. So the panel does
not run the pinned images as they are: it builds each site's image on the host, as the site's own account, from
a file in `panel/website_images/`, with the pinned image as the base. The build applies the distribution's
security updates, keeps no package lists or caches, and is built again only when the catalog pins a new base or
the panel ships a changed file. Only the built image stays in the account's store: the build makes no
intermediate images and removes its bases once it is done.

- **WordPress** (`wordpress/`): the official WordPress image for the site's PHP version, with Debian's updates.
- **Static sites and an app's gate** (`static/`): the official unprivileged nginx image (Alpine) with Alpine's
  updates. A static site runs it, and so does the token gate in front of a Node.js app. It runs as the site's
  account, like every site container.
- **The object cache** (`object-cache/`): the official Valkey image (Alpine) with Alpine's updates, built when
  the site's object cache is on.
- **wp-cli** (`wpcli/`), which WordPress's install steps run: the official wp-cli image (Alpine) with Alpine's
  updates. It runs as `www-data` (82), as upstream's does. It is built when the first step needs it.
- **Node.js** (`node/`): the official Node.js image for the app's version, with Debian's updates and npm at the
  exact version the catalog names (`sites.runtimes.node.npm`), which npm checks against the registry's sha512
  before installing it. A Node.js release keeps the npm it shipped with, and npm's bundled packages get their
  fixes in later npm releases. The app's `npm ci` runs this npm. npm's update notice is turned off for the
  app's build, so the build's last lines on the page are the build's own. Until an npm release bundles tar
  7.5.24 or later, the build puts tar 7.5.24 in place of npm's bundled 7.5.22 (same line, same dependencies,
  the registry's archive checked against its sha512); a newer npm's own tar is left as it is.
- **The tunnel connector** (`cloudflared/`): Cloudflare's image is a Debian "distroless" image with no package
  manager, so its libraries cannot be updated in place. cloudflared is a single static program that loads none
  of them, so the panel copies it onto an empty image with only the certificate authorities (from Debian's
  `ca-certificates`, upgraded in a pinned `debian:trixie-slim` stage, `sites.tunnel.cloudflare.certs`) and the
  account files. It runs as user 65532, as upstream's does, with no shell. After starting it, an apply watches
  it once a second for up to 20 seconds and reads cloudflared's log (the tunnel account's journal). It is
  updated once cloudflared logs a registered connection. If the unit stops being active or systemd restarts it,
  or the window ends with no connection, the apply fails with "The tunnel connector did not start on the host";
  if cloudflared logged that Cloudflare refused the tunnel (a well-formed token of no tunnel keeps cloudflared
  running and retrying for minutes, so the unit stays active), it says "Cloudflare refused the tunnel's token".
  Where the log cannot be read, the unit staying active for the window is what counts. The proxy's card shows
  that sentence. `/websites/proxy/status` reports the unit's state as `tunnel`, its restart count as
  `tunnel_restarts`, and what the log last said as `tunnel_link` (`connected` or `refused`); a refusal is stored
  as the card's error, cleared once a connection is registered.
- **PHP** (`php/`): see the next section.

Each build reaches the distribution's archive (and, for Node.js, npm's registry) through the host's network,
for the build only; the site's container never does. A first install takes a few minutes longer on a small
host. A build that fails says so ("The site's image could not be built") and shows the build's last lines.
CI builds every one of these files from the catalog's pins and scans the built images, which are what the
sites run (see "Pinned images and downloads").

## The PHP sites' image

PHP sites and the one-click apps other than WordPress run on the official PHP image (Apache) pinned in the
catalog, with the extensions the apps need added: mysqli and pdo_mysql (their database drivers), gd, intl and
zip. The official image has none of them. The panel builds this image on the host, as the site's own account,
from `panel/website_images/php/Containerfile` the first time a site needs it (a few minutes on a small host),
and again only when the catalog pins a new PHP image. It is built in Docker's image format, which keeps the
file's `SHELL` line (Podman's default format ignores it), and its commands are plain POSIX shell as well. The
build fetches Debian's packages, each checked by apt against Debian's signing keys, and keeps only the
libraries the extensions load, after applying Debian's security updates. CI builds the same file for every PHP
version the catalog pins and scans the built image.

## An app's variables

A Node.js app's environment variables are stored encrypted in the panel's database. On the host they are in
`~/site/conf/app.env` (0600, in a 0700 folder of the site's account), which its container reads as its
environment: the app's own processes, the site's account (`podman inspect`) and root can read them, and no
other account. They are never on a command line, in a unit file, in the journal or in an audit row.

## Pinned images and downloads

Every image and download a site uses is pinned in the signed catalog (`panel/addon_images/catalog.json`,
section `sites`): images by sha256 digest, downloads by sha256 and an https address on a fixed list of
hosts. A refused catalog changes nothing. A new upstream release reaches panels with no change to this
repository: each pin names in the catalog's `upstream` section what it follows, and each panel resolves it
from the publisher itself ("Newer releases from their publishers", below). CI scans what the sites run with Trivy and fails on a High or
Critical issue that has a fix: each image built on the host, built in CI from the same file and the catalog's
pins, and each image a site runs as pinned (a runtime or tunnel the panel has no file for). A pinned image
that is only a build's base is not scanned on its own, as no site runs it: the issues the build's updates fix
would fail the scan although no host has them.

### Known accepted findings

An issue CI's scan finds that cannot be fixed yet is accepted in `.github/trivyignore.yaml`, one entry per
issue, scoped to the package (and, where it can be, the file) it is in, with its reason and an expiry date
after which the scan fails again (OWASP Vulnerable Dependency Management Cheat Sheet, cases 2 and 5). For the
websites:

- **npm's bundled tar, in the Node.js images (until 2026-12-24).** CVE-2026-140118, CVE-2026-140119,
  CVE-2026-140229, CVE-2026-140230, CVE-2026-140231, CVE-2026-140234, CVE-2026-140235, CVE-2026-140236,
  CVE-2026-140238, CVE-2026-140239, CVE-2026-140240, CVE-2026-140241, CVE-2026-140244, CVE-2026-140245,
  CVE-2026-140246, CVE-2026-140247, CVE-2026-140248, CVE-2026-140249, CVE-2026-140250, CVE-2026-140251 and
  CVE-2026-140252. The newest npm
  releases (11.21.3 and 12.2.3) bundle tar 7.x, and these are fixed only in tar 8, a rewrite npm has not
  adopted; the image's tar 7.5.24 fixes CVE-2026-140242 alone. npm uses tar to unpack the packages an app's
  `npm ci` installs, which the app's lockfile pins by sha512 from npm's registry, so an attack needs a
  malicious package the app itself depends on. npm's releases are checked daily; the entries and the build's
  tar step go when npm bundles tar 8.
- **Go 1.27.4 and golang.org/x/net 0.62.0, in the page cache's Caddy build and the tunnel connector (until
  2026-12-24).** CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050 and
  CVE-2026-97053, published 2026-12-16: denial of service through crafted headers or host names, and an
  HTTPS-proxy information leak. The fixed builds (a Caddy builder image with Go 1.27.5, cloudflared 2026.12.1)
  are not out a week yet; they reach panels through the catalog when they are.

### Newer releases from their publishers

Once a day each panel resolves every track in the catalog's `upstream` section itself
(`panel/services/upstream_versions.py`, with `panel/services/upstream_sources.py`), keeps the result in
`data/upstream-versions.json` (0600) and lays it over the catalog's pins, so a site's install and Update, the
web proxy, the tunnel, the PHP, Node.js and object cache images all take the newer pin with no panel update,
no commit and no signed catalog:

- **Images** (PHP `8.3-apache` and the other series, Node.js `22-bookworm-slim` and the others, WordPress per
  PHP series, wp-cli, Valkey `9-alpine`, nginx-unprivileged `1.30-alpine-slim`, cloudflared, Debian
  `trixie-slim`, the page cache's Caddy base and builder): the digest of the tag the pin follows, read with a
  HEAD request (which Docker Hub does not count as a pull) and pinned by digest. A tag that names a version
  (WordPress's, Caddy's, cloudflared's, wp-cli's) follows the version taken.
- **Releases**: Caddy 2 (its GitHub release, with GitHub's recorded sha256 of each architecture's archive),
  the page cache module, cloudflared, wp-cli and npm (each on its major), from their GitHub releases.
- **One-click apps**, from each app's own release source on the line its recipe supports, with the checksum
  its publisher publishes: **phpBB** 3.3 (phpBB's update check, `version.phpbb.com`, and the `.sha256` file
  beside the archive), **Drupal** 11 (its release history, a release its security advisories cover, and the
  SHA-256 on its release page), **MyBB** 1.8 (mybb.com's version check and GitHub's recorded sha256 of that
  release's asset) and **WordPress** (its own version check; its code comes inside the official image, whose
  build checks the archive against wordpress.org's SHA-1). The install checks the archive against that sha256
  before it unpacks it.
- **Simple Machines Forum** is not followed: simplemachines.org's downloads sit behind a browser check that
  automated clients cannot pass, and the official repository's tag archive has no published checksum, so a
  new SMF release comes with the signed catalog.

A release is taken once it has been out the minimum release age (Settings → Outside services, 7 days by
default; OWASP gives no number, so the panel uses the cooldown its own dependencies wait): its publisher's
date where it gives one (its newest file's, when that is later), else the time the panel first saw it; an
image's new digest once it has been the tag's digest that long without a break. Only what the publisher still
offers is taken: a digest the tag has left, or a release no longer listed, is not, and starts its wait again if
it comes back. So an image rebuilt more often than the age is followed only when one of its builds stays that
long: a longer age can mean fewer updates, not only later ones. A pin in use is never replaced by an older one; a
release moves together with its archive, checksum and images or not at all; and a publisher that cannot be reached
changes nothing. A new signed catalog keeps every pin that is newer than its own. Only fixed https hosts are
reached, each name resolved and checked to be a public address before the request is bound to it, every
answer size-capped, and no XML parser is used (OWASP SSRF Prevention and XXE Prevention Cheat Sheets). The
result must still pass the catalog's own checks, or the catalog's pins are used; a failed check keeps the
last result. Turn "App and add-on releases from their publishers" off in Settings → Outside services to use
the signed catalog alone.

Daily, CI resolves the same tracks with the panels' own code (`.github/workflows/site-app-versions.yml`,
`.github/scripts/site_app_versions.py check`), downloads each newer app archive to check its checksum and the
folder its recipe unpacks, and fails when a source stops answering as the code expects; it writes nothing.
The daily image scan (`.github/workflows/addon-images.yml`) scans what panels resolve, as a warning: a finding
there cannot hold panels back, since they take upstream releases on their own after the release age.

The CDN network lists used by the "restricted" exposure mode (Cloudflare's and Fastly's presets) are also
part of the catalog. A daily CI job (`.github/workflows/cdn-ranges.yml`, `.github/scripts/cdn_ranges.py`)
reads each CDN's official list from fixed https URLs (no redirect, size capped), checks every entry is a
canonical public network, and pushes a branch and opens an issue when they change. Other CDNs are not presets: Amazon
CloudFront's list is over the 200-network cap (each network is two firewall rules), Bunny's and Gcore's
are single server addresses by the hundred that change often, and Sucuri and KeyCDN publish no official
machine-readable list. Add their networks by hand, or as a list from an address.
