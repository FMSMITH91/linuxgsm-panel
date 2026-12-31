# Updates

**Updates** (in the sidebar, with a count) lists every update the panel knows is waiting, in one place:

| Group | What is listed | What it costs | When it happens by itself |
|---|---|---|---|
| Panel | A new signed panel release (with its changes) | The panel restarts: a few seconds. Game servers and websites keep running. | Never: press **Update now**. |
| Host system | Each host's OS packages, security ones counted apart | Services may restart; a kernel update needs a reboot | Security packages, where the host has automatic security updates on (the host's page says) |
| Game servers | A newer build of the game itself (a Steam build, a Minecraft release...), as LinuxGSM's `check-update` last read it: the installed and the available build, the Steam branch and the game's SteamDB history | Players are kicked: the server restarts (about as long as its last update took); nothing while the server is stopped | The nightly window, when automatic updates are on for it (the default depends on the game, below) and no players are on; a scheduled task of the server's that runs `update` instead, when its crontab has one |
| LinuxGSM | A server whose LinuxGSM is behind its latest release, with that release's notes | None: players stay on | A scheduled task of the server's that runs `update-lgsm`, when its crontab has one (the row says when, as the server's Scheduled tasks card last read it); otherwise press **Update now**, or add the task on that card. |
| Add-ons | An add-on whose image differs from the newest pinned one (the signed catalog's, or its publisher's) | The add-on restarts (about a minute); players stay on | The nightly window |
| Websites | A site with a newer image or new server settings from the panel (the row says what they change) | A few seconds offline; a few minutes first when its new image is built on the host | The nightly window |

Each row opens with what kind of update it is and what it updates, in bold ("Game update: PaperMC", "LinuxGSM
update: the scripts that run the server", "Add-on update: B3", "Website update: WordPress", "Panel update", "Host
system update: packages"), then the server, site or host it is on. Then two lines: **Installed:** the version it runs
and **Available:** the one it moves to. A version the panel does not know is said in words (for example "not known
(LinuxGSM could not read the installed build)"), never as a question mark. A host's packages list each package with
its old and new version, as apt gives them. Then the row says what the update changes, what it costs, whether it is
a **security update**, and when it installs by itself. **Update now** runs the item's own update (the same as its own page's button, with the same password
confirmation where that asks for one); for the panel and a host's packages it opens that card, which asks you to
confirm. The panel's card asks only while its update is still waiting: after the panel's restart, a refresh, or an
old tab or bookmark, it shows "You're up to date" instead. The pages that had their own Update buttons keep them,
with a link here.

**Update everything safe now** updates, one at a time, every listed item that kicks no player and needs no reboot:
websites, add-ons on servers with no players on, and LinuxGSM. It asks for your password first. Before each item it
checks again that your account may still update it and that no players are on; one that fails is skipped. When nothing listed
is yours to run (a customer's sites, say), the button stays greyed with the reason beside it: nothing to update,
an item that kicks players or needs a reboot, a host's packages or the panel's update (they can restart services or
need a reboot, so their Update now opens their own page), or items their administrators or the nightly window update.
**Update now** leaves its row in place with the result. A website's Update that is still running after a few seconds
(a PHP image build takes minutes) is followed in its row, with how long it has run, until it ends; a
request the panel never answered (a phone that slept) says the update may still be running, and the History shows
how it ended.

Each row says when it updates by itself on its host's clock: tonight at the window's start, now (while the window
is open, until its end), or the next night once tonight's window has run.

The list is read from what the panel already knows (the daily OS check, the panel's update check, the daily game
check, what the server and add-on pages last read), so opening the page asks no host anything. Who sees what follows the existing
permissions: the panel and the panel host's packages a superadmin; another host's packages whoever may manage it; a
game server's game and its LinuxGSM whoever may update it; its add-ons whoever holds *Manage add-ons* on it; a website whoever may
see it. A customer sees only their own sites, and when each updates by itself.

## Game updates

**What the row says.** The game's name is LinuxGSM's own (its game list's name for the server's game). The two
versions are LinuxGSM's own "Local build" and "Remote build", labelled by game:

| Game | Installed / Available say | And below them |
|---|---|---|
| Paper (LinuxGSM `pmc`) | "Minecraft 26.3, Paper build 257" / "Minecraft 26.3, Paper build 263" | Same Minecraft version: "a new Paper build (fixes). Players are not locked out." A new Minecraft version: players whose game is older cannot join until they update it, and plugins may need updating. |
| Velocity, Waterfall (`vpmc`, `wmc`) | "Velocity 3.4.0-SNAPSHOT, build 500" | The same, for the proxy's own version. |
| Minecraft Java (`mc`) | "Minecraft 1.21.5"; a snapshot, pre-release or release candidate says so ("a test version"), read from the version itself (a release on the snapshot branch is a release) | A new version: players whose game is older cannot join until they update it. |
| Minecraft Bedrock (`mcb`) | "Minecraft Bedrock 1.21.70.03" | The same. |
| Steam games | "build 25375524" / "build 25375525 (branch public)" | The game's SteamDB history link. |
| Other games | LinuxGSM's own strings for the two builds | |

**Where the row comes from.** Once a day per game server, staggered (one server every few minutes, the one checked
longest ago first), the panel runs LinuxGSM's `check-update`, which only reads the installed and the available build
and never stops the server. It skips a server the panel is already running something on (an update, a backup, a
wipe, a reboot, an install). **Check games now** on the page checks every server you may read, one at a time; a server
someone else's check is reading is left to that check, and the rest of yours are read. The
server page's own *check-update* and *Update* feed the same row, so the two always agree.

**Update now** runs the server's own Update (LinuxGSM `update`, the same as the server page's button, with its
console output and history). It asks first, naming the server, with what it costs and, with players on, whether
they are warned first. With players on, on a game whose console has a chat
command (Source, GoldSrc, idTech3, Minecraft), the panel says "The server restarts in 1 minute to install a game
update." in the game and starts the update a minute later, unless LinuxGSM's own warning timer warns them already.
LinuxGSM only stops the server when the builds differ, and starts it again only if it was running. One update of a
server runs at a time: while one runs (or its warning counts down), another Update now, the server page's Update or
Validate, and Update when empty are refused with "already updating". An Update now takes the server off Update when
empty, so it is not updated a second time once players leave.

**Update when empty** queues the update on the server: the same sweep that runs *Restart when empty* runs it once
the server has no players (or is stopped). The row then says it is queued, before any scheduled task or window.
**Don't wait** takes it off the queue. An update, a stop or a restart queued by someone whose account has since been
switched off, or who lost the permission or the server, is dropped instead of run, and the history says so.

**Automatic game updates** run in the nightly window, one server at a time, only with no players on (an unknown
count on a running server waits too); otherwise the next night. With **Back up first at night** on, the panel stops a
running server, backs it up (LinuxGSM's backup), updates it and starts it again: LinuxGSM's backup restarts a running
server by itself, and an update straight after would stop it while it is still starting. A failed step starts the
server again, is in the history, and sends the **Automatic update failed** alert. A server the window stopped and
could not start again has a history row saying it was left stopped, and why, and the alert says so too. The panel then
keeps trying to start it (three failed starts, then an alert), also when the update was cut off by a panel restart or a
dropped connection; a scheduled wipe or world reset works the same way. Pressing Stop ends that. While one of these runs, the
panel does not restart itself (its own update, a certificate reload) and says so; try again once it has finished. Each start is
the dashboard's Start (its checks and history rows). A server whose own scheduled task
runs `update` is left to that task: the window reads the server's crontab itself, as the game account, before it
updates it. When that read fails (the host does not answer, or the account is not confirmed a plain game account),
the window leaves the server alone that night and the history says why; the row says so too. Until the crontab is
read (after a panel restart, before the window or the Scheduled tasks card reads it), the row says it is not read
yet. The default, with its reason shown beside the switch:

| Game | Default | Why |
|---|---|---|
| Steam games (Garry's Mod, Counter-Strike, Rust, ...) | On | Players' Steam clients update themselves, and a server behind them refuses them. |
| Minecraft Java and Bedrock, and LinuxGSM's Paper, Velocity and Waterfall | Off | A new release can lock out players whose game is older, and break plugins and mods. The row shows the new version with a one-click update. A new Paper, Velocity or Waterfall build of the SAME version says that instead: every player can still join, but a new build can change how plugins behave. |
| OpenRA, Vintage Story | Off | Players need the same release as the server, and a new one can break mods. |
| The other games LinuxGSM updates from their own releases (TeamSpeak 3, Factorio, FiveM, MTA, ...) | On | As OWASP recommends; switch it off if a release breaks your mods. |

LinuxGSM's output never says whether a game build is a security fix, so a game row is never marked as one.

## The nightly window

Websites, add-ons and games update by themselves between **04:00 and 05:00** on each host's own clock (before the
05:00 and 05:15 tasks the panel adds to a server it installs). A superadmin can change the window on the Updates page.
Automatic updates are **on** for every website and add-on by default; a game's default depends on the game (above).

- **One at a time.** The panel updates one item, waits for it to finish, then takes the next.
- **Busy items wait.** A website that answered visitors in the last few minutes (the web proxy still holds a
  connection to it) waits for the next night, and so does a site whose host did not answer the check. An add-on or a
  game whose server has players on waits too. The history says so, and the row then says it updates by itself the next
  night.
- **A failed update is undone.** A website is installed again from the image it ran before (still on the host), and
  an add-on gets back the settings record and units it had (its relays to a database or a geolocation service
  included) and is started again. When the update failed before it changed anything (its image could not be
  downloaded), the item is left as it is, and the alert says so. You get the **Automatic update failed** alert
  (Notifications), and the history says what happened. The next window tries again.
- **A stopped item stays stopped.** A website somebody stopped, or an add-on that is not running, is updated
  without being started.
- **A host that does not answer is asked again.** When a server's add-ons cannot be read, every pass until the window
  ends reads them again, and the history says so once.
- **Security updates always go in.** When the signed catalog marks an image as a security update, it installs in the
  next window even for an item whose automatic updates are off. The row is marked *Security update*.
- **Off is allowed, with a warning.** Each website, add-on and game row has an *Automatic updates* switch (for whoever
  may update that item). The recommended value, on, is shown beside it. With a website or add-on off, the page keeps a
  warning listing the items that wait for someone to press Update now; a game row says why its default is what it is.

The recommendation is OWASP's: [Top 10 2025 A03 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures)
(which follows A06:2021 Vulnerable and Outdated Components) names not patching "in a risk-based, timely fashion" as
the weakness, and asks for a patch management process and staged rollouts instead of updating everything at once.

## History

The **Nightly window** section is drawn open (close it and it stays closed for you, in this browser). The **History**
fold lists the last 40 updates you may see: what, when, who started it (or *automatic*), and how it
ended (done, failed, waited for the next window, queued for when players leave). Each time is on the clock of the
host the update ran on, as the window's times are. A game update's end reads as one line (the build it installed,
when LinuxGSM printed it); its full output stays in the audit log. It is read from the audit log, so it shows the same
rows the Audit Logs page shows you.

## Marking a security update in the catalog

The signed add-on catalog (see [addons.md](addons.md#new-add-on-versions-without-a-panel-update)) may carry an
optional `security` section naming which of its pins are security updates:

```json
"security": {"addons": ["b3"], "sites": ["php", "wordpress"], "note": "OpenSSL fix in the base image"}
```

`addons` takes add-on ids, `sites` the parts of the `sites` section a website's image comes from (`static`, `php`,
`wordpress`, `runtimes`), and `note` one plain line shown beside those updates. Anything else is refused, by the
panels and by the signing tool alike, and a refused section marks nothing.

## Settings

`config.json` keeps the window and the switches under `auto_updates`: `{"start": "04:00", "end": "05:00", "off":
["website:3", "addon:7:b3"], "games": {"5": true}, "backup": ["5"]}` (`games`: a game server's switch where it was
changed from its default; `backup`: the servers backed up before their nightly game update). Change them on the
Updates page. What the daily game check read is kept in memory: after a panel restart the servers are checked again,
one every few minutes.
