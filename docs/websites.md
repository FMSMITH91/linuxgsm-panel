# Websites

Back to the [README](README.md). Who may do what: [permissions.md](permissions.md#permissions).

The **Websites** page (in the sidebar, beside Databases) hosts websites from the panel: a plain HTML
site, your own PHP code, a Node.js app, or a ready-made app (WordPress, phpBB, Drupal, Simple Machines
Forum, MyBB) installed in one step. Each site runs in its own locked-down container under its own
account on the host, and one web proxy on the host serves every site and gets their HTTPS certificates.

Not included: mail, DNS hosting, FTP accounts (use the panel's [SFTP service](sftp.md)), and a web
application firewall. Without mail, an app's "forgot password" email cannot be sent: an administrator
resets the password from the app's own admin page instead, and a WordPress administrator's password can be reset
from the site's Overview (see [Forgot the admin password](#forgot-the-admin-password)).

The sites need the panel. Uninstalling it leaves their accounts and files on the host, but the web proxy cannot
start again without the panel's helper, so back up and delete the websites first
([Uninstall](install.md#uninstall)).

## Adding a website

Press **Add a website** (top right; it is always there for anyone who may add one). Pick a kind, give
it a name and, if you have one, a domain, and press **Create**. Everything else (memory, CPU, disk,
processes, largest upload) takes the defaults from the web proxy card's Security settings.

| Kind | What it is |
|------|------------|
| Plain site | HTML, CSS and images. Nothing on it runs code. |
| PHP site | Your own PHP code, with the PHP version you pick. |
| Node.js app | Your own Node.js app: see [Node.js apps](#nodejs-apps). |
| Install an app | WordPress, phpBB, Drupal, Simple Machines Forum (SMF) or MyBB, set up for you. |

If something the host needs is missing (for example the web proxy is not installed yet), the dialog
says so on its first line, with one button that fixes it for a superadmin; anyone else is told to ask
a superadmin. The dialog offers every host you may add a site on, the panel's own first (see
[Where websites run](websites-runtime.md#where-websites-run)). An administrator below a superadmin gets the managed
hosts their group holds `manage_websites` on; one whose group holds none gets no **Add a website** button, and
the list says why instead. A host that cannot run websites is refused with the reason and the fix before anything
is made. A missing web
proxy does not hold **Create** back: a site can be made first and put online once
the proxy is installed. A site that fails to start shows why, its last log lines and a **Retry** button. Retry sets
the site up again (its account, files, image and container) and starts it, so it also recovers a site whose
first install failed. An app whose install stopped part-way cannot be set up again: an administrator
gets **Delete and add again** instead, and anyone else is told to ask one. In a site's log
lines, requests its server refused ("client denied", nearly always scanners trying private pages such as
`/server-status`) are counted in one line instead of being listed.

Websites run in Podman, like add-ons. The first website on a host installs Podman and its two helpers from
Ubuntu's archive; a host where that fails is refused before anything is made. A first install that fails
later removes the site's account and folders again, so nothing half-made is left behind. If the panel
stops while a site is still being set up (a restart in the first seconds of an add or an app install), the
site cannot finish: the next time the Websites page is read it shows as failed, saying to delete it and add
it again. The delete removes whatever part of it reached the host.

Each site has an account of its own on the host, `ws` and a number. After a panel backup is restored, or the panel is
installed again on a machine that kept its websites, the host can hold accounts of websites this panel no longer lists.
A new site gets a number above all of them, is refused when an account of its name is there all the same, and never
installs into, stops or removes one it did not make. Deleting a site removes its account and folder; when the host could
not delete the folder, the answer names it. On the Websites page, **Check the web proxy** names the accounts
that belong to no website here; the panel never deletes them by itself.

## Installing an app

Choose **Install an app**, pick the app, and enter its domain and the app's admin username and email.
Leave the password empty and the panel makes a strong one, shown once when the install starts, as dots
until you press Show (Copy copies it without showing it). A password you type needs at least 15 characters;
if Create first asks you to set up databases, the password you typed is kept for the install (the field says
so). The panel then:

1. creates the site's account and container, and the app's database (a scoped user with a generated
   password, stored encrypted, the same way as the [Databases](permissions.md#the-databases-manager)
   page makes one);
2. downloads the app's pinned release (the signed catalog's, or a newer one from its publisher) and checks its SHA-256 before unpacking;
3. writes the app's settings (WordPress gets fresh secret keys) and runs its installer inside the
   container, before the site is public. SMF and MyBB have no command-line installer, so the panel walks
   their install pages over the site's own local address, then removes their `install` folder: a
   leftover installer would let anyone take the site over;
   A fresh WordPress also has the bundled plugins (Akismet, Hello Dolly) and the default themes it does not use
   removed, keeping its active theme and WordPress's default one as the fallback, so its Site Health has none
   to recommend removing;
4. checks what the installer left before calling it done: the app's settings file is there and not empty,
   its tables are in its database, and its first page answers. An installer that reports success after
   failing is undone like any other failed step;
5. turns HTTPS on and shows **Open the site** and **Open the admin page** (the app's own admin address).

The app's settings file (with its database password) is made read-only once it is installed, so a hole in the
app cannot rewrite it. MyBB's own System Health page then says `inc/config.php` is not writable and asks for
CHMOD 777; that is the panel's doing, and the site's Overview says so: leave it read-only.

Every app needs a database server on the host. When it has none, the dialog says so before anything is made,
with **Set up databases** for a superadmin (MariaDB, reached from this machine only, the same setup as the
Databases tab of a game server). The dialog follows the setup and makes **Create** available once the server is
ready, with no reload; it reads the host's state again each time it opens. A database server that is installed
but stopped gets **Start the database server** instead, which starts it and enables it at boot. **Create**
asks the host again before anything is made, so a server that stopped after it was set up is caught there
(with the Start button), not at the install's database step. The site's Database tab offers Set up databases
too, and asks the host again before it creates a database.

The admin password and the database password never appear on a command line or in a log: each reaches the
installer as a file that only the site's account can read, removed when the step ends, and the installers'
output is never written to the system journal.

The dialog shows each step as it runs (a plain, PHP or Node.js site shows its own: the account, the image
built or downloaded, which takes a few minutes for PHP on a small host, and the container). If one fails, every step done before it is undone: no half
installed site, account, database or container is left behind. The dialog then says the install failed, why,
and that nothing was left on the host, with **Try again**, which brings the form back as you filled it in
(the password field empty). If a step cannot be undone (a database
server that does not answer, say), the dialog marks that step **Not undone** and says what is left; the
site stays in the list, and deleting it tries again. New app versions come from their
publishers or the signed catalog, like add-on updates: see [New app versions](#new-app-versions).

### Forgot the admin password

The Overview of a WordPress, phpBB, Drupal, MyBB or Simple Machines Forum site has **Reset admin password** for
whoever runs the site. After your panel password check it lists the app's administrators; pick one, and press
**Set the new password**. Leave the
password empty and the panel makes a 24-character one, shown once, as dots until you press Show (Copy copies it
without showing it; a shown password hides again after 30 seconds, or when you leave the tab). A password you
type needs 15 to 128 characters and is not shown back. On WordPress you can set the administrator's email in the
same step: an address that receives mail lets WordPress's own "Lost your password?" work later.

The panel runs WordPress's own command-line tool (wp-cli) in a one-off locked-down container as the site's
account, with plugins and themes not loaded: the administrator's name, the password and the email reach it as
files only the site's account can read, never on a command line or in a log. Only an account with the
administrator role can be changed, and it is signed out of WordPress everywhere. The panel never stores the
password; the audit log records who reset which administrator of which site, and whether the email changed,
never the password or the address.

For the other four apps the panel runs PHP in a one-off container of the site's own image, reads the app's own
settings file for its database, and stores the password the way the app does, so its own sign-in reads it:

- **phpBB**: phpBB's default hash (Argon2id with phpBB's settings; bcrypt when PHP lacks Argon2). phpBB's
  command-line tool has no command that sets a password. The administrator's sessions and "remember me" keys
  are deleted. An administrator is a founder or a member of the Administrators group.
- **Drupal**: Drupal's own user API, as `drush user:password` does (drush is not part of the site's files);
  Drupal ends the account's sessions itself. An administrator is user 1 or has a role marked administrator.
- **MyBB**: MyBB's own salted MD5 scheme, which is the only one its sign-in reads (the card says so); a new
  login key ends every "remember me" cookie. An administrator is in a group with Admin CP access.
- **Simple Machines Forum**: SMF's own bcrypt of the lower-cased name and the password; a new salt ends every
  login cookie. An administrator is in the Administrator group.

Drupal and SMF use bcrypt, which reads only the first 72 bytes: the panel refuses a longer typed password (for
SMF the name counts too) and makes a generated one fit. The email field is offered on WordPress only. Other apps'
cards say to use the app's own "Forgot password" link, which needs the site to send mail.

## New app versions

A new install always uses the newest app release and container images your panel has accepted, so a new
release of WordPress, phpBB, Drupal or MyBB reaches new installs with no panel update and no change to the
project. This is how a new release gets there:

1. Once a day your panel asks each app's own release source for its newest stable release on the version
   line the panel supports (phpBB 3.3, Drupal 11, MyBB 1.8; WordPress's newest release), with the checksum
   its publisher publishes: phpBB's `.sha256` file, the SHA-256 on Drupal's release page, the SHA-256 GitHub
   records for MyBB's release. WordPress comes inside the official WordPress image, so its new version is
   that image's. The site images (PHP, Node.js, WordPress, the static sites' web server, the object cache,
   the tunnel connector, the web proxy) and npm are followed the same way, each within its supported line.
2. A release is used once it has been out the minimum release age (Settings → Outside services, 7 days by
   default), so a bad release has time to be found and withdrawn first.
3. The next install uses the new release, and checks its archive against the publisher's checksum before it
   unpacks it.

SMF is the exception: its downloads have no published checksum, so a new SMF release comes with the signed
catalog the project publishes. Turn *App and add-on releases from their publishers* off in Settings → Outside
services to use only the signed catalog for every app. [websites-runtime.md](websites-runtime.md#newer-releases-from-their-publishers)
has the details.

**An existing site is not changed by any of this.** WordPress keeps itself up to date through WordPress's
own update servers, which its site may reach. The other apps' existing sites (phpBB, Drupal, MyBB, SMF) are
updated by you, from the app's own admin page: the panel's Update renews the site's container image (the web
server and PHP), never the app's files, and the panel does not say when an installed app is behind.

## How visitors reach your sites

A superadmin chooses this once per host, on the **Web proxy and public access** card at the bottom of
the Websites page:

- **Public**: anyone on the internet reaches your sites on ports 80 and 443.
- **Restricted**: ports 80 and 443 are open only to the networks you list. **Use Cloudflare's networks**
  and **Use Fastly's networks** add that CDN's official published ranges (they come with the signed
  catalog, so the panel fetches nothing extra; each list folds open under the buttons, with its source
  and the catalog's date); you can add any other network, IPv4 or IPv6, such as your own. The visitor's
  real address is read from a CDN's header only for requests from that CDN's networks: Cloudflare's
  `CF-Connecting-IP` while Cloudflare's are the only trusted networks, otherwise `X-Forwarded-For`, read
  from the right to the first address that is not a trusted network. Fastly adds the visitor's address
  only for HTTPS visitors, so turn on Force TLS for the service at Fastly. Your own networks are
  allow-only: they reach the sites, but the proxy reads no visitor's address from their requests unless
  you switch on **Trust my networks as proxies** (then `X-Forwarded-For` from them is believed, so turn
  it on only for proxies you run or trust: anyone on those networks could otherwise make your sites see
  any address). **A list from an address** reads more networks from an https address you give (one
  network a line; lines starting with `#` are skipped): when you save a new address, then once a day. A
  list is used only whole, when every line is a network no wider than /8 (IPv4) or /16 (IPv6) and there
  are at most 200; otherwise the save is refused naming the lines at fault, and a daily read that fails
  keeps the last good list and says why on the card. A changed list is applied at once. The address must
  be https on port 443 and resolve only to public addresses; Settings → Outside services → *Website allow
  lists read from an address* turns the reading off. These networks count as your own networks: allow-only
  unless trusted.
- **Tunnel**: no port is opened at all. The host connects out to Cloudflare with your tunnel's token,
  and Cloudflare brings visitors in. In Cloudflare's dashboard, give each website's domain a **Public
  Hostname** on that tunnel with the service `http://localhost:19080` (the card and each site's Domains tab
  show it). A domain needs no DNS check in this mode (its DNS points at Cloudflare, not the host): the web
  proxy serves every domain of an online site once its ownership record is in place (see
  [Domains and certificates](#domains-and-certificates)), and its Domains tab says HTTPS comes from the tunnel. Paste the token once: the panel stores it encrypted, never shows it
  again, and keeps it off every command line and log. Leave the box empty to keep the saved one. If the
  connector cannot start (a wrong token, or the host cannot reach the internet), the card says so;
  applying again tries at once, even after several failures in a row. An apply waits a few seconds after
  starting the connector and says it did not start when it stopped in that time (Cloudflare refuses a
  wrong token only once the connector has started). Switching to Tunnel closes ports 80 and 443 first, so
  the sites are never reachable straight at the host while the mode says Tunnel, even when the connector
  fails; a failed apply says the ports were closed (or, with the host's firewall off, that its stored rules were not changed). Switching away from Tunnel stops the connector and removes its unit and token
  from the host, so it does not come back at a reboot. **Check the web proxy** on the card shows the proxy's
  version and state and, in tunnel mode, the connector's; **Apply again** applies the host's settings again.

In Public and Restricted mode, ports 80 and 443 are opened in the host's firewall when the first site
goes online and closed again when the last one goes offline; the web proxy stops too, so nothing
listens. Only the websites' own rules (labelled `lgsmpanel-websites`) are ever closed: where a rule of
yours already decides 80 or 443 (an allow for a reverse proxy, a deny), it is left as it is and the
answer names it. Where 80 or 443 is also the panel's or SSH's port, sites cannot go online and those
rules are left alone; where the panel sits behind a reverse proxy (`trust_proxy`), the websites add no
rule on 80 or 443 and say so, so open them on the host's Network tab if the sites need them.
When the host's firewall is off, the page says so: the ports are then reachable regardless, and the panel
neither adds nor removes a rule for them (an inactive ufw lists none of its stored rules), so any stored
allow applies again once the firewall is turned on. A
cloud provider's own firewall is outside the panel's reach: open or close 80 and 443 there yourself.
The panel's own address and port are never served through the web proxy.

The web proxy listens only on the host's own public and local-network addresses, read again each time its
settings are applied: never on the host's Tailscale address, where Tailscale Serve keeps port 443 for the
panel. If another program already uses port 80 or 443 there, or the host has no address outside its
Tailscale network, the card says which and nothing changes. When the host's address changes, the proxy
follows: it reads its addresses again each time it starts (a reboot included) and every 10 minutes while
it runs. A request for a name the proxy does not serve, over HTTP or HTTPS, gets no answer at all. Every apply leaves the proxy running and started at boot, and says it worked only once the proxy
really runs; otherwise the previous settings are put back and the proxy's own error is shown.

### Security settings

The same card has a **Security settings** section (the **Web proxy & security settings** button at the top of the
Websites page leads to the card, and a site's Domains and Performance tabs link to it for a superadmin). It is drawn
open, like **How visitors reach your sites** and **Blocked visitors** above it; close one and it stays closed for you
(in this browser), and its label still says what is inside ("Security settings: 17 settings"). Every value can be changed; OWASP's recommended value is printed
beside the field, and a value outside it shows a note but is still saved. **Save settings** applies the proxy's
settings to every host with an online site at once; if a host's proxy refuses them, nothing is saved and the card
says why.

| Setting | Default | OWASP's recommendation |
|---------|---------|------------------------|
| HSTS max-age | 63072000 seconds | 63072000 (two years) |
| HSTS for every subdomain (includeSubDomains) | off | on, once every subdomain is served over HTTPS |
| Ask browsers to preload HTTPS (preload) | off | in OWASP's example header, with a warning that it is hard to undo |
| Lowest TLS version | TLS 1.2 | TLS 1.3 preferred; TLS 1.2 allowed for compatibility |
| Use the web proxy's own local certificates | off | off: a certificate authority visitors' browsers trust |
| Use Let's Encrypt's test service | off | off (browsers do not trust its certificates) |
| Page cache in the web proxy | off | none (not a security setting) |
| Customers must use two-factor sign-in | on | on |
| Access logs on for new sites | off | (privacy) |
| Let's Encrypt contact email | empty | optional |

**Why TLS 1.2 is the lowest version by default.** OWASP's Transport Layer Security Cheat Sheet ("Only
Support Strong Protocols") says web applications must default to TLS 1.3 and may support TLS 1.2 for
compatibility. With TLS 1.2 as the lowest version, every browser that has TLS 1.3 uses it, which is
the default OWASP asks for, and the older phones, computers and crawlers a public website still gets
visits from can connect over TLS 1.2. Choosing TLS 1.3 here leaves those visitors out; the card says so.
includeSubDomains and preload are off by default because the panel cannot know that every subdomain of
a customer's domain is served over HTTPS; the card notes each one while it is off. Preload only goes out
together with includeSubDomains. Turning on the page cache builds the web proxy with it on the host, which
takes a few minutes; until then the sites' page caches are left out and nothing breaks.

### Blocked visitors

A visitor that tries too many sign-ins on the websites, or asks for paths only scanners ask for, is blocked
for a while by the web proxy itself (fail2ban counts, the proxy refuses). It works behind Cloudflare or a
tunnel, where a firewall would only ever see Cloudflare's addresses: the proxy refuses the visitor's own
address, as the trusted-proxy rules above decide it (a CDN's header is believed only from that CDN's
networks). In Public mode the firewall blocks the address on ports 80 and 443 as well. A blocked visitor
gets a 403 from every website on the host, before anything else runs (no cached page, no redirect), and
nothing is reloaded or restarted for a ban.

What is counted, per address:

- **Sign-in attempts**: POSTs to the sign-in pages of the apps the panel installs (WordPress's
  `wp-login.php` and `xmlrpc.php`, Drupal's `/user/login`, phpBB's `ucp.php?mode=login`, MyBB's
  `member.php`, SMF's `index.php?action=login2`). WordPress answers 200 to a wrong password, so attempts
  are counted, not failures: 10 in 10 minutes by default.
- **Scanner requests**: paths nobody but a scanner asks for (`.env`, `.git`, backups of `wp-config.php`,
  `server-status`, phpMyAdmin and the like): 3 in 10 minutes by default. A request a browser was sent by
  another website (it says so in its `Sec-Fetch-Site` header) is refused as before but not counted, so a page
  elsewhere with a few hidden images cannot get its readers blocked from every site on the host.

A site's own **Block a path** rules are refused by that site alone and never counted: a ban holds for every
site on the host, so one customer's rule (blocking `/*`, say) must not block visitors from everyone else's
sites.

Only those requests are written to the web proxy's security log (`/var/log/lgsm-web-proxy/security.log`,
readable by root alone, kept two days), and only the time, the visitor's address, the method, the site's
name and the answer's status: no path, query, header or cookie. Every other request is logged only where a
site's own access log is on, as before (a blocked visitor's refused requests are written to the security log
too, with the same few fields). The log's folder is made, the web proxy's own, before the proxy checks a new
configuration, and each site's names are tied to its security log whether or not its access log is on.

Settings, per host, under **Blocked visitors** on the web proxy's card (superadmin): blocking on or off,
the two limits, the window, the first ban (10 minutes by default, OWASP's example of a fixed lockout), a ban
that grows for an address banned again (on by default, OWASP's exponential backoff), the longest ban (24
hours by default; OWASP asks for temporary blocks) and addresses never to block. OWASP gives no number for
a limit or a window; the card shows OWASP's words beside each field, and a note, never a block, when
blocking or the growing ban is off, or the first ban is shorter than OWASP's 10 minutes (OWASP Authentication Cheat Sheet, "Login Throttling"; Credential
Stuffing Prevention Cheat Sheet, "IP Mitigation and Intelligence"). Never blocked, whatever the settings:
the host's own addresses, the loopback, your tailnet, every CDN preset's networks, the allow list above and
the panel's login whitelist, so a CDN's own address is never blocked.

Each website's **Rules** tab lists the addresses blocked while attacking it (why, since when and until
when), with **Unblock**, and counts the host's other blocked addresses, which are kept off this website too
(they attacked another one, so they are not named). A ban is listed on every site its counted requests asked
for in the jail's window (never the site of a refused request), so an address that guessed passwords on two
websites is on both lists; a second ban of the same address adds to the first, and a ban fail2ban puts back
after a restart keeps its sites. Until when is fail2ban's own end: a growing ban is raised by fail2ban a moment
after it starts, and the list follows it. Unblock asks first, then lifts the address in fail2ban and in the web
proxy, and its row leaves the list at once; an address already lifted on the host (fail2ban's `unbanip`) answers
that it was already unblocked. A superadmin can unblock any address. Anyone else can unblock only a ban whose
every site is one they manage: a ban other websites were counted on too is greyed with the reason (only the
administrator can lift it), so one customer can never cancel the protection of another's sites. If a new ban
lands while they press it, nothing is lifted and the page says to look again; a customer's Unblock lifts only
the jails that ban was in. An Unblock is audited on every site the ban named. Every ban, every ban's end and every Unblock (one that found
the address already lifted, or not blocked for this site, included) is in the audit
log, each end in its own words: the ban ran its time, it was lifted on the host (fail2ban's `unbanip`), or
the jail stopped or restarted (a restart blocks the addresses whose ban is still running again). A ban is
recorded within 30 minutes even when nobody opens the list, with the time it happened. Switching the
exposure mode restarts the websites' two jails only, so the firewall ban comes or goes at once; live bans
are kept. Blocking needs fail2ban on the host (the panel's installer puts it there); the card says when it
is missing.

The proxy has no request rate limiting of its own: Caddy's rate-limit module is not one of its official
modules, has no tagged release to pin, would need the web proxy rebuilt on every host (as the page cache's
optional build is), and keys on the address the proxy is connected from, which behind a CDN is the CDN's.
The sign-in limit above is the throttle instead, keyed on the visitor's own address.

## Domains and certificates

On a site's **Domains** tab, add a domain and the page shows the exact DNS records to create at your
domain's provider (an A record and, when the host has IPv6, an AAAA record). Each record's name is shown
the way most providers ask for it, `@` for the domain itself or `www` for its www name, with the full
name beside it. The host's addresses are its interfaces' public IPv4 and IPv6 addresses, read again at
each check (never its Tailscale or temporary ones), plus the host's public address, which **Check again**
looks up again (at most every 10 minutes, with the same lookup as the Servers page: behind NAT it asks the
outside service only while Settings > Outside services allows it). A domain is checked as soon as it is
added, from the add dialog too; press **Check again** once the records are in place. The panel looks the domain up and compares the answer with the host's address; it
never connects to the domain itself. A domain that points at a private address is refused. A domain whose
answers are all inside one CDN's published networks (Cloudflare's or Fastly's today, the signed catalog's
allow-list presets) is shown as **going through** that CDN and is served too: see
[Behind a CDN](#behind-a-cdn). Answers split between two CDNs, or any other answer, are "points elsewhere",
and the web proxy does not serve that domain until a check finds it pointing here.
A check that got no answer (the DNS servers, or a host asked for its addresses, did not reply) changes nothing: the
domain keeps its last result, a site online stays served, and the page says to check again.
When a check finds a domain of a site that is already online pointing here for the first time, the web
proxy is updated at once and the site answers on it; nothing has to be taken offline and back.

**Showing a domain is yours.** A domain's DNS pointing at the host, or at a CDN in front of it, does not show
who owns the name: a CDN's addresses serve millions of other domains, and a wildcard record points every
subdomain at the host. So before the web proxy serves a domain, the panel asks for a TXT record that only the
domain's owner can create: its name is `_lgsm-verify.` followed by the domain, its value is the website's own
code, and the domain's line on the Domains tab shows both in a box, each with a **Copy** button (copy them
rather than selecting by hand, which can drop a character). Press **Check again** once it is in place
(the panel asks the host's own resolver; it never contacts the domain). The record is needed whenever the
domain is not an exact A/AAAA match of the host's addresses (behind a CDN, or in Tunnel mode), and always on
a customer's website. A domain of one of your own websites whose A/AAAA records point straight at the host
needs none. A customer cannot even add a subdomain of a domain another website uses (or its parent) until the
record is there. A superadmin can serve a domain without the record with **Serve without the record**, which
asks why: the reason is kept, shown beside the domain and recorded in the audit log. Domains that were already
served before the update keep being served; their line says the record will be asked for if the domain is
ever added again. (OWASP Subdomain Takeover Prevention Cheat Sheet, "Use Domain Verification Where
Available".)

One record covers one owner. A website in a folder of a domain (example.org/forums), or at the root beside a
folder, needs no record of its own when another website of the same owner on the host already shows that
domain is theirs (by its record, by pointing straight at the host, as a domain served before the update, or
by a superadmin's override): both your own websites (in no customer group), or both websites of the same
customer group. The domain's line names the website it is shown by. If that website's domain is removed,
the website is deleted or it changes owner, the folder is not served any more and its line asks for its own
record. A website of another owner (another customer, or a customer's website on your domain) always needs
its own record.

**Put online** checks every domain's DNS and ownership record again first, before it asks for your
password, so a site that cannot go online yet says why without a password typed for nothing. A website
goes online only when at least one of its addresses would be served. If none would be, it refuses and says,
address by address, what stops each one: its DNS (points somewhere else, which includes a CDN whose
networks the panel does not know; no A or AAAA record; a private address; not checked yet), or the TXT
record it still needs, with the record's exact name and value and a **Copy** button for each, and a link
to the Domains tab. A superadmin is also reminded of **Serve without the record**. A site is never shown
online while it answers on nothing. It also refuses, in words, while the web proxy is not installed on the
host: a superadmin gets a link to install it, anyone else is told to ask one. A new site starts offline:
when an app install finishes, the dialog's main button is **Put it online** (for an administrator of the
site, who can also tick **Put it online when it is installed** before Create, which asks for the password
then, if it will be needed, not when the install finishes), and the site's Overview says it is offline
with the same button. Under the button the dialog says at once what would stop it, or that it will ask for
your password first. When some of its addresses are served and others are not yet, the answer says what
stops each of the others. On a host in Tunnel mode there is no DNS rule: every domain of the site shown to
be its own is served through the tunnel (the web proxy must still be installed).

While a website is being set up, the dialog (and the site's Overview) shows each step: the one running
says **Running** with a spinner, how long it has run since its last progress, and what it is doing or
waiting on (the site image being built, the database server, the app's installer); steps not reached yet
say **Not started yet**. A step with no progress for 10 minutes says so and what to check (the host's
free memory and disk for an image build, the database server for a database step). Nothing is stopped
by that note: the step still ends on its own when it fails.

Certificates come from Let's Encrypt automatically, for the domains you added and no others. Their keys
are ECDSA P-384 (OWASP Transport Layer Security Cheat Sheet, "Use Strong Keys and Protect Them"); a
certificate issued before keeps its key until its next renewal.
Let's Encrypt sees your domain names, the host's address and, if you set one, the contact email. A
test service (certificates browsers do not trust) can be chosen in Security settings for trying things
out. A site has at most 5 domains, and at most 3 can be added per hour.

Each domain on the Domains tab shows the certificate the web proxy really serves for it: who issued it
and when it expires (read from the host at most every 5 minutes). A test or local certificate is
marked as one browsers do not trust. A certificate with fewer than 10 days left gets a warning, as does
an expired one. The proxy renews a certificate once a third of its lifetime is left, so a warning means
renewal has been failing for days, usually because ports 80 and 443 do not reach the host. A domain of an
online site that has no certificate shows the web proxy's own reason as soon as the proxy logs one (for
example the certificate authority's "Timeout during connect"), read from the proxy's own journal; still
without one 10 minutes after it was first served, it says so, as failed, with that reason or, when the proxy
said nothing, the usual one (ports 80 and 443 do not reach the host), instead of "pending".

**Make primary** decides which name the web proxy lists first. On a WordPress site it first sets
WordPress's own address (WordPress Address and Site Address, its home and siteurl options) to the new
domain, with WordPress's own code in the site's running container. If that cannot be done (the site is
stopped, say), the primary domain stays as it was and the answer says why. Removing the primary domain of a
WordPress site that has others does the same first, with the next domain that is served; if WordPress's address cannot
be changed, the domain is not removed.

A domain is removed, and a site taken offline, only when the host's web proxy took the change: otherwise the page
keeps the domain, or shows the site as online still, and says why. Press it again to try again.

### A website in a folder of a domain

One domain can hold several websites: one at its root (`example.org`) and others each in a folder
(`example.org/forums`, `example.org/wiki`). On a site's **Domains** tab, **Add a folder on a domain you
already have** lists the domains your websites already have on the same host; pick one and type the folder.
In the add dialog (Add a website, Install an app) type the folder after the domain, `example.org/forums`.

- A folder is lowercase letters, digits, `-` and `_`, one or more parts (`/docs/v2`), at most 64
  characters; no dots, so no `..` and no file name.
- A folder never holds, or sits inside, another website's folder on the same domain, and every address of
  one website is in the same folder (its app is told one base path).
- The domain must already be on one of **your** websites on the same host: nobody can put a site under a
  domain they do not run.
- Overview, the Websites list and **Open site** show and open the full address.

**OWASP recommends a separate subdomain for each app instead** (`forums.example.org`). Websites in folders
of one domain are one origin to a browser: a script one of them serves can read the others' pages and
stored data and set cookies for their folders, so a flaw in one app can reach another app's sign-ins. A
subdomain is a separate origin and does not have that problem. Each folder address on the Domains tab says
so. The panel still sets each app's cookie path to its folder, which keeps their cookies from colliding,
but a cookie path is not a security boundary. Putting a website of one customer on a domain another customer's
website (or one of the panel's own) uses asks for a confirmation first, naming both and saying each could
read the other's sign-ins; the audit log records that it was confirmed.

How it works:

- The web proxy gives the domain one block with a route per folder, the longest first, then the site at
  the root (or "not found" when no site holds the root). It works the same in Public, Restricted and Tunnel
  mode, and the certificate is the domain's (the root site's, when there is one). The folder without its
  slash (`example.org/forums`) is sent on to `example.org/forums/` by the web proxy itself, with the same
  address, https and any query kept.
- The folder stays in the path: each site's own server maps it to its files (Apache for PHP sites, nginx
  for static sites), so links, redirects and cookies name the folder the visitor asked for. A redirect
  Apache or nginx makes itself names the visitor's address over https, never their inside port. A Node.js app
  is sent the whole path: set its base path to the folder.
- The apps are installed for the folder: WordPress's address (WordPress Address and Site Address, from
  which it sets its cookie paths), phpBB's script path and cookie path, MyBB's board URL and cookie path,
  Simple Machines Forum's board URL with its cookies on the board's path, and Drupal, which reads its base
  path from each request.
- A site's rules, the page cache's skipped paths and Blocked visitors' watched sign-in and scanner paths are
  the folder's. A ban still holds for every site on the host; a site's Blocked visitors list names the folder
  address the visitor was refused on. **Purge cache** on a site in a folder empties the whole domain's cache
  (the other sites refill theirs on the next visit).
- A static, PHP or Node.js site with no address yet moves into a folder when you add the folder: its own
  server is written again (a running site restarts).
- A WordPress site with no address left moves to the first one you add: into a folder, out of one, or to
  another domain. The panel backs the site up first (Backups tab), reads WordPress's current address, tries
  wp-cli's `search-replace` of it with the new one as a dry run, then runs it for real (every link and setting,
  serialized values included; post GUIDs are left as they are, as WordPress advises) and sets WordPress Address
  and Site Address, then writes the site's own server for the folder. WordPress sets its cookie paths from its
  address, so they follow. If a step fails before the rewrite nothing changes and the address is not added; if
  the rewrite or the server fails, the backup is put back. Links to other sites on the same domain that start
  with the old address are rewritten too, so check them after a move from a domain's root into its folder.
- phpBB, Drupal, MyBB and Simple Machines Forum keep the address they were installed with in their own
  settings, so their folder is chosen when they are installed.

### Your own certificate

A website has one **Certificate** button, at the top of its Domains tab: **Automatic (Let's Encrypt)**,
the default, or **Your own certificate**. For your own, paste the certificate followed by its intermediate
certificates (a `fullchain.pem`), and its private key without a passphrase, once for the whole site, then
**Save**. The panel checks it against each of the site's domains: every domain it covers uses it (a
certificate for `example.org` and `*.example.org` covers both, pasted once), and every domain it does not
cover stays automatic, listed with the reason. A domain you add later that the certificate covers uses it
at once; its DNS check and when it goes online are unchanged. Each covered domain's line says **Uses the
site's certificate**. A [Cloudflare Origin CA](#cloudflare) certificate is this case. Switch the site
back to Automatic the same way at any time, one action for every domain; the web proxy then gets Let's
Encrypt certificates again, and its copy of your certificate and key is removed from the host the next
time its settings are applied (at once when the site is online). The certificate and key are stored once
for the site, whatever the number of domains on them; a certificate pasted for one domain before this
existed was moved to its site on the update (a domain whose certificate differed from the rest keeps its
own).

What is checked (OWASP Transport Layer Security Cheat Sheet, "Certificates"):

| Refused (nothing is saved) | Noted, and saved anyway (OWASP's value beside it) |
|----------------------------|----------------------------------------------------|
| a certificate or key that cannot be read, or input over 64 KB | an RSA key under 2048 bits, or an ECDSA key not on P-384 ("Use Strong Keys and Protect Them": RSA of at least 2048 bits, or ECDSA P-384) |
| a key protected by a passphrase | a certificate signed with SHA-1 or MD5 ("Use Strong Cryptographic Hashing Algorithms": SHA-256) |
| a key that is not the certificate's | a self-signed certificate ("Use an Appropriate Certification Authority": a well-known CA) |
| a certificate already expired, or not valid yet | only the server certificate, with no intermediates, or a chain out of order |
| a certificate that does not cover the domain (its subjectAltName; a wildcard covers one label) | 30 days or fewer left |

OWASP gives no number of days for the expiry warning and does not cover the chain; the chain's order is
the one TLS itself requires (RFC 8446, section 4.4.2) and 30 days is the panel's own warning, the same as
for the panel's own certificate. The private key is stored encrypted, is never shown again or returned by
any page, and never goes into a log, an audit row or a command line: it reaches the host on the
privileged helper's input and is written there readable by the web proxy alone. The audit log records
the domain, the certificate's issuer, its expiry and its SHA-256 fingerprint.

If the site is online, saving updates the web proxy at once. If the proxy does not take the new
certificate, the domain keeps the one it had, the proxy is put back as it was, and the page says why. The
panel never renews your certificate: the domain's line warns from 30 days before it expires, and so does
the **A TLS certificate is expiring soon** alert (once a week per domain, under Settings > Notifications).
A self-signed certificate is noted when it is saved, and the domain's line keeps saying that visitors'
browsers warn for as long as it is in use (a CDN's origin certificate is named as one instead).
A host in Tunnel mode serves no certificate of its own: the tunnel's provider serves the one visitors see.
Your certificate stays saved and its key is not sent to the host while the tunnel is in use; it is
served again if the host leaves Tunnel mode. In Tunnel mode no domain is marked as failing to get a
certificate, since the web proxy asks for none.

### Behind a CDN

A domain whose DNS goes through a CDN resolves to the CDN's addresses, not the host's. The panel
recognises each CDN whose published networks the signed catalog carries (the Restricted mode's presets:
Cloudflare and Fastly today) and serves the domain when every answer is inside ONE of them. The Domains
tab names the CDN and says what its certificate needs: if the CDN offers an origin certificate, paste it
as **Your own certificate** and use the CDN's strict TLS mode; otherwise the automatic certificate needs
the CDN to pass plain HTTP to the host for `/.well-known/acme-challenge/`. Where the catalog names a
CDN's own origin certificate and strict mode (Cloudflare's), the note names them.

#### Cloudflare

A domain whose DNS record is proxied by Cloudflare (the orange cloud) resolves to Cloudflare's
addresses. Two ways to give it a certificate:

1. **Recommended: a Cloudflare Origin CA certificate.** In Cloudflare, open SSL/TLS > Origin Server and
   create a certificate for the domain and its wildcard. Paste the certificate and its private key once,
   on the site's **Certificate** button as **Your own certificate**. Then set Cloudflare's SSL/TLS mode
   to **Full (strict)**, so Cloudflare checks the host's certificate on every connection. Only Cloudflare
   trusts an Origin CA certificate, so keep the record proxied; the panel notes this when you save.
2. **Automatic (Let's Encrypt) through Cloudflare.** It works only while Cloudflare passes plain HTTP to
   the host: turn off **Always Use HTTPS** in Cloudflare, and the first certificate can need the record
   set to **DNS only** (grey cloud) until it is issued. Set the SSL/TLS mode to Full (strict) once it is.
   The domain's line says this while it is on Automatic.

With either, the host's ports can be limited to Cloudflare in **Restricted** mode with **Use Cloudflare's
networks**. Cloudflare's "Flexible" mode sends visitors' traffic to the host unencrypted: use Full
(strict). (OWASP Transport Layer Security Cheat Sheet: "Use an Appropriate Certification Authority for
the Application's User Base", "Use Correct Domain Names".)

#### Cloudflare DNS from the panel

A superadmin can connect Cloudflare (Websites page → **Cloudflare DNS**) so the panel creates the DNS
records itself instead of you copying them by hand:

- **The A and AAAA records** that point a domain at its host: a domain's line on the Domains tab has
  **Create the DNS record in Cloudflare**. It shows the records first (proxied, the orange cloud, by
  default) and creates them only when you press Create. When Cloudflare fails part way, the message and the
  history name the records already deleted or created.
- **The ownership TXT record** (`_lgsm-verify.<domain>`): **Create the TXT record in Cloudflare** creates it
  and checks the domain at once. Once the domain is proven, the panel deletes the record it made, and the
  domain's line says so. A domain proven by a record you made yourself says you can delete it now; it is
  only needed again if the domain is added again.
- **Removing** a domain or a website offers (ticked) to delete the records the panel made for it. An
  address record another website still uses (a folder of the same domain) is kept and named. Records left
  behind are listed on the Cloudflare DNS card, each with Delete.
- The Domains tab shows what Cloudflare has for each domain (type, content, proxied, and whether the panel
  made it), with a warning when none of it points at the host.

The panel never edits a record. A record already at the name that points somewhere else is listed as
**in the way**, and nothing is created until you tick it to delete it (the password is asked again for
that). Customers never see any of this: their domains still prove themselves with the TXT record, made by
whoever runs their DNS.

**The token.** Only an API token limited to your zones' DNS is accepted; the Global API Key is refused
before anything is sent. To create one: in Cloudflare open My Profile → API Tokens → Create Token, use
the **Edit zone DNS** template, and under Zone Resources choose Include → Specific zone → your domain (a
line per domain, never All zones). Optionally limit it to the host's address (Client IP Address
Filtering) and give it an end date. The panel checks it with Cloudflare, lists the zones it reaches, notes
when it can do more than DNS, and keeps it encrypted with the panel's key ring. It is never shown again:
the card offers Replace and Disconnect only, both asking for the password again and both audited without
the token. After Disconnect, delete the token in Cloudflare too. (OWASP Secrets Management Cheat Sheet:
"2.3 Access Control", "2.6 Auditing", "2.7.1 Creation", "2.7.2 Rotation", "2.7.3 Revocation", "7.1
Encryption Types to Use".)

**Requests.** Only to `https://api.cloudflare.com/client/v4`, with certificate checking, no redirect
followed, a 10-second timeout per read and a 30-second deadline per answer. A 429 (Cloudflare's limit is
1,200 requests per five minutes) stops every call until the time Cloudflare names; a read or a delete that
got no answer or a 5xx is tried twice more, a create never. Settings → Outside services →
*Cloudflare DNS* off sends nothing. The endpoints used, from Cloudflare's API reference (read
2026-11-29): `GET /user/tokens/verify` (an account-owned token: `GET /accounts/{id}/tokens/verify`),
`GET /user/tokens/{id}` (only to note extra permissions, when the token may read itself), `GET /zones`,
`GET /zones/{zone}/dns_records?name.exact=`, `POST /zones/{zone}/dns_records` (TTL automatic) and
`DELETE /zones/{zone}/dns_records/{id}`.

The provider code is a small interface (`panel/services/dns_providers`): list zones, list, create and
delete records. Cloudflare is the first; another DNS provider can be added beside it.

## Files

The **Files** tab is a file manager for the site's folder: browse, edit, upload, rename, delete, and
**Upload archive and extract** (zip or tar.gz). An archive is checked before anything is unpacked:
nothing may land outside the site's folder, links and device files are refused, and the unpacked size
is capped, as is how far it may expand (200 times its size, which no real site's files reach). A zip must be the
ordinary kind: stored or Deflate, without a password, at most 20,000 entries. One archive is
unpacked at a time; a second waits half a minute, then is asked to try again. The host's kernel holds every change to that folder too (Landlock, on in Ubuntu's own kernels; a host
without it is refused). The same folder appears in the panel's [SFTP service](sftp.md#websites) for users who may
change the site's files: one file sent through the page may be at most 50 MB, so bigger files go through
SFTP (the Account page has its address and your keys). Uploading a file whose name is already there says so
and offers **Replace them**. The site's disk limit counts this folder, its backups and its settings, not the
container images the panel keeps for it. The panel warns from 80 % of the limit and stops a site whose own files
pass 120 % of it ([how websites run](websites-runtime.md#disk)).

## PHP

PHP sites and the PHP apps have a **PHP** tab:

- **PHP version**: only versions that PHP still supports with security fixes. When a version reaches the
  end of its support it leaves the catalog: a site still on it keeps it selected, marked "end of support", with a
  note to choose a newer one. Only an administrator of the site can change the version; others see it read-only.
- The common `php.ini` values: `memory_limit`, `upload_max_filesize`, `post_max_size`,
  `max_execution_time`, `max_input_time`, `max_input_vars`, `date.timezone`, `display_errors` and
  `allow_url_fopen`. OWASP's figure is shown beside each one it has a figure for; a value above it shows a note and
  is saved anyway (WordPress, for one, usually needs more memory than OWASP's 50M).
- `allow_url_fopen` is Off by default, as OWASP recommends (it keeps a file inclusion from easily becoming a remote
  one). Turn it on for an app that reads web addresses as files: MyBB's **File Verification** needs it (with it
  Off, MyBB says only "There was a problem communicating with the MyBB server", whatever Full internet access says).
  A note says so while it is on, and on a MyBB site while it is off; `allow_url_include` stays Off whatever you
  choose.
- **Advanced php.ini**: extra `key = value` lines for this site only, checked line by line. A value in
  quotes must close them on its own line. Loading an extension, prepending or appending a file, and the
  settings the panel manages are refused.
- Always added before and after your settings, and cannot be removed: `expose_php = Off`,
  `allow_url_include = Off`, and `openssl.cafile` and `curl.cainfo` naming the image's trusted certificate
  authorities (`/etc/ssl/certs/ca-certificates.crt`). PHP then checks the certificate of every server a site's
  code connects to; an app that asks PHP for that list and finds none (MyBB does) turned the check off and accepted
  any certificate.
- **Effective values**: what PHP inside the container really uses.

Saving restarts the site's PHP gracefully.

## Performance

A site without PHP (a plain site or a Node.js app) still shows OPcache and the object cache, greyed with the line
"Only for PHP sites": they are never removed from the page, and never sent when you save.

- **OPcache** (PHP): keeps compiled PHP in memory. On by default.
- **Object cache** (PHP): a private Redis-compatible store for this site only, with no copy on disk. Off
  by default. Turning it on or off starts or removes the cache beside the running site; the site itself is
  not restarted. Its password is kept in a file the site reads (`/run/panel/object-cache-password`, read-only),
  there only while the cache is on. A WordPress site the panel installs has the address and password set in its
  `wp-config.php` already: install the **Redis Object Cache** plugin in WordPress and press **Enable Object
  Cache**. For other code, **Show connection settings** gives the address and password once, after the password
  check, and is written to the audit log.
- **Page cache**: the web proxy keeps whole pages for visitors who are not signed in, for the time you
  set. Sign-ins, form posts, any answer that sets a cookie, and admin pages (`/wp-admin`, `/adm`,
  `/admin`) always skip it. **Purge cache** empties this site's cached pages only, through the page cache's own
  interface: nothing restarts and other sites keep theirs. It can be pressed once a minute. **Keep pages for**
  and **Purge cache** stay disabled, with the reason, while the page cache is off or the host's web proxy was
  not built with it. Off by default.
- **Static file caching**: browsers keep images, styles and scripts longer, and pages are sent
  compressed. On by default.

## Rules

The **Rules** tab adds redirects, extra response headers and blocked paths through a form. The web
proxy checks the whole new setup before it replaces the running one: a rule that fails is refused, and
every site keeps serving as before. Superadmins can also add raw web proxy lines to a site, checked the
same way.

## Node.js apps

A Node.js app gets an **App** tab: the Node.js version (only versions Node.js still supports), the
install and build command (`npm ci --omit=dev && npm run build --if-present` by default: the packages, then the app's own `build` script when it has one), the start command (`npm start`), the port the
app listens on, and environment variables. Variables are stored encrypted and never shown again; leave a
saved one empty to keep it.

A new app has no files yet, so it is not started: its page says it waits for its files, with **Upload its
files** (the Files tab), and its main button is **Build and start**, which installs its packages and starts it.

The app runs in its own container from an official Node.js image, not on the host's own Node.js (which
the panel installs for its server queries): that copy is shared with the panel and every account, so an
app there would escape its site's limits and network rules. The build step may reach the npm registry;
the running app has no internet access unless an administrator allows it. A crashed app is restarted,
with a growing pause between tries.

A new Node.js site starts with no files, so it is not started yet: it waits for them. Upload the app on the
**Files** tab, then press **Save and rebuild** on the **App** tab. That runs the install and build command
and starts the app. Press it again after you change the app's files. If the build fails, the running app is
left as it was.

## No outbound access, by default

A site's container reaches its own database and nothing else: it cannot call out to the internet or
reach the host's other services. This keeps a compromised site from attacking anything else. The one-click
apps are the exception: each may reach its own project's update servers, so its update checks work:

| App | Hosts | What reaches them |
|---|---|---|
| WordPress | api.wordpress.org, downloads.wordpress.org, downloads.w.org, developer.wordpress.org | updates, Site Health |
| MyBB | mybb.com | the version check, File Verification (needs `allow_url_fopen` on) |
| phpBB | version.phpbb.com | the version check (asked over plain HTTP: the proxy fetches it over HTTPS) |
| Drupal | updates.drupal.org | Update Status, when you turn that module on |

Simple Machines Forum has no list: its admin centre checks that it connected straight to its own server and throws
away any answer that came through a proxy, so its version and news boxes stay empty unless a superadmin gives the
site full outbound. The panel's Update does not update SMF either (it renews the site's container, not the app's
files): watch simplemachines.org for a new release and install it from SMF's own package manager.

It goes through a small proxy that connects only to those servers on port 443, trying each of their checked
addresses in turn, and answers name lookups for those servers only; every other name and host is refused. When it
refuses or cannot connect, its journal (the site account's `lgsm-site-egress` unit) says which host and why, and
nothing more. A plain PHP site has no proxy. Downloads of plugins, themes and extensions from other hosts (a
forum's extension catalogue, for one) are refused: upload them through Files. An
administrator can give one site full internet access on its Settings tab, with a warning; saving the switch
installs the site again, and the app then connects directly instead of through the proxy. Even then it
never reaches the host's other services.

WordPress also calls its own address (Site Health's REST API and loopback tests, the editor's checks). Inside
the container that address leads nowhere, so the panel writes a small must-use plugin,
`wp-content/mu-plugins/lgsm-panel-loopback.php`, at every install of a WordPress site: it sends a request for
the site's own name to the site's own server inside its container, with the web proxy's token read from a file
only the site's account can read (never a command line or a log). The request never leaves the container, so no
outbound access is added. The panel writes the file again at the next install if it is changed or removed.

The same plugin answers Site Health's **Page cache** test from the panel's word, because WordPress's own test
looks for caching headers on requests that never pass the web proxy. The panel writes whether the proxy caches
the site's pages, and for how long, into `/run/panel/page-cache` (read-only in the container, no secret in it):
at every proxy apply, when the site's Performance settings are saved, and on a pass
30 seconds after the panel starts and every 30 minutes for any WordPress site it has not written yet (a write
that fails is tried again on the next pass). Until that file exists, Site Health says the panel has not reported
the page cache yet, rather than calling it off.

## Backups and databases

**Backups** holds the site's files and its databases, kept on the host as the site's own account (the
newest 7 by default). Restoring stops the site, takes a safety backup first, then puts the files and
databases back, and starts the site again only if it was running and nobody pressed Stop meanwhile. A site that cannot
be stopped is not restored, and one that does not start again shows as failed with the reason. The backup you restore is never removed to make
room for the safety one. A database added after that backup was made keeps its data, and the answer names it. Links
inside the site's folder (a Node.js site's `node_modules/.bin`) are backed up and restored; a link that leads out of it
or uses an absolute path is left out of the backup, and **Back up now** names it. A backup is checked when it is made,
the way a restore checks it: one that could not be restored (more than a million files, or one that can't be read back)
says so then. If the host stops answering during a restore, the page says that it doesn't know which files are there and
names the safety backup. The Overview shows when the newest
backup was taken. The **Database** tab creates the site's databases (named `ws<site>_<name>`) and shows
their connection settings on request, which is written to the audit log. Every stored password the panel shows
(a database's, the object cache's, a game server's database on its Databases tab) is a row of dots until you press
Show (the eye; Copy copies it without showing it), and goes back to dots by itself after 30 seconds or when you
leave the tab. **Reset password** gives the database's user a new password. For the database a one-click app was
installed with (WordPress, phpBB, Drupal, MyBB, SMF), the app's settings file gets the new password in the same
step, and the panel checks that the site's database answers it from the site's own network: if anything fails, the
old password is put back in both places and the site keeps working. A Node.js app's variable that holds the
password gets the new one, and the app is restarted. For any other database the dialog warns that the site's code
must be given the new password, which is then shown under the row (as dots until Show). The site's first database restarts a
running site (a stopped one from its next start), so its code reaches the database server at once. Deleting a site (on its Settings
tab) removes its databases and their database user too; if one cannot be removed, nothing else is, and the
site stays offline for another try. A site still being set up cannot be deleted until that finishes or fails.

Putting a site online, deleting it, restoring a backup, setting or removing its own certificate and switching its
full internet access ask for your panel password again when you signed in a while ago (Settings, **Ask for the
password again after**), as the firewall and a game server's delete do.

One thing at a time: while a site is being set up, updated, backed up, restored from a backup or deleted, another of
those on the same site (a second click, another tab, the nightly window), **Start**, **Restart**, **Put it online**,
a new domain, a database's Reset password
and a Save on its tabs are refused with what is running, and a Delete pressed twice removes the site once. **Stop**
always works, and holds: an Update or a restore that runs at that moment does not start the site again.
Changing the site's files (on the Files tab or over SFTP) is refused too while the site is being set up,
updated, changed, restored or deleted, because such a change could be lost; reading them goes on, and a backup stops nothing.

If the host stops answering while a database is created or its password is changed, the panel asks again. What it still
can't tell it says: add the database again with the same name (the panel takes over the one it made), or reset the
password again.

A database's Reset password, Delete, the backup's dump and a restore's load wait for each other too, and showing a
database's password is refused while its password is being changed.

Showing or resetting a database password, resetting an app administrator's password and **Unblock** are limited
per user and per website (Settings, **Sensitive website actions per minute**, 10 by default, 0 turns it off); past
it the panel says how many seconds to wait, and records the refusal once.

## Updates and settings

When there is a newer image for a site (from its publisher, or in the signed catalog), or the panel changed the files it
writes for a site (its web server's settings, for example), the site's Overview offers **Update**, which installs
it again from that image and restarts it (a few seconds offline; building a PHP image can take a few minutes
first). Its files, databases, settings and secrets stay. A site installed before the panel recorded these is
offered Update once. The Overview says how many updates are ready and what they are, and when the site updates by
itself: websites update in the nightly window (04:00-05:00 on the host's clock by default), one at a time, unless a
visitor reached the site in the last minutes; a failed update puts the site back on the image it ran before. See
[updates.md](updates.md). Update runs on the panel in the background: a quick one answers at once, and a long one
(a PHP image build) is followed on the page, which says how long it has run, then how it ended. You
can leave the page meanwhile; the History on the Updates page keeps the result. A failed Update that you pressed is
put back on the image it ran before too, and sends no alert (you see it). Saving a site's Settings restarts it only when one of its limits changed; the note and the
access log alone never do.

When the host does not take a change (it did not answer, or the site did not start with it), the page says why and
keeps the values the site had, so what you see is what runs; press Save again to try again.

A stopped site stays stopped through all of this: an Update (yours or the nightly one), a new limit, a PHP version or
the object cache writes its new files and image, and it runs with them once you press **Start**. Only **Start**,
**Restart** and an app's **Save and rebuild** or **Build** start a stopped site. It stays stopped when its host restarts
too: Stop leaves a small file beside each of the site's systemd units that keeps them from starting, and Start removes
it. A site stopped before the panel did this gets it at the next disk check (within the hour); one that runs although the
page says stopped is stopped again, which the History shows.

## Access logs

Off by default, for visitors' privacy. When an administrator turns them on for a site, visitor
addresses are shortened before they are kept, and they are kept for the days set in Security settings (7 by
default, 1 to 90). The proxy's journal is one file a day and whole files are deleted, so an entry can stay up to a
day longer. The days are for every website on every host; a host whose helper is older than this setting keeps 7.
The site's own error log is always readable on its Overview tab.

The Overview shows what the site runs, as you know it: "WordPress 7.1.5 · PHP 8.4", "phpBB 3.3.19 · PHP 8.4",
"PHP 8.3" or "Node.js 22", each product with its own version (an app is named by what the panel installed, with the
version it installed: updating the app from its own pages does not change it here; the container's image name and id are only the line's tooltip), and what it uses:
memory, disk and CPU,
read from the host when the page is opened. A figure that cannot be read says so and why (the site is not
running, the host did not answer, or Podman's own words), never an empty bar. On a host that does not let
a site's account limit its own containers, it also says the CPU limit is set on the whole account.

## Customers

A customer is a panel user whose group holds only website permissions and has their sites in it. They
see only those sites and none of the administrator's controls (limits, putting a site online, deleting
it, full internet access), and cannot see other users, hosts, game servers or other customers' sites.
Controls a customer may see but not change (the PHP version, the object cache, an app's runtime, port and
commands) are shown read-only with who can change them. The invite link uses the panel's site domain from
Settings; without one it uses the address the administrator is on, and says so, since a customer must be able
to reach it.
**Add a customer** gives them the sites you tick. Turn on **They may add their own websites** to let them add
more, up to the number beside it (it starts at the **Sites per customer** setting on the Websites security
settings); their list then says how many they have used. Without it they have only the sites given. Two-factor sign-in
is required for customers by default. The permissions are in [permissions.md](permissions.md#permissions).
