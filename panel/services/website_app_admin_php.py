"""The administrator steps of phpBB, Drupal, MyBB and Simple Machines Forum (services.website_app_admin).

Each step is PHP run by `php -r` in a one-off container of the site's own image (websites_recipes'
run-in-container: the site's files mounted at its document root, its network, no log driver), the way the
install's own steps run. The administrator's name and the new password reach PHP only as files of the step's
read-only values folder (OWASP Secrets Management Cheat Sheet, "5.1 Injection of Secrets (file, in-memory)"),
and every SQL value is a bound parameter. Each app is asked through its own settings file and tables, and the
password is stored the way the app itself stores one, so its own sign-in reads it:

- phpBB 3.3: its default driver's hash (passwords.algorithms puts argon2id first; phpBB's options, 64 MiB,
  t=4, 2 threads: above OWASP's minimum), bcrypt when PHP has no Argon2. No phpbbcli.php command sets a
  password (its user commands add, activate, delete and reclean). Its sessions and "remember me" keys of
  that account are deleted. An administrator is a founder or a member of the ADMINISTRATORS group.
- Drupal 11: its own entity API (User::setPassword and save, as `drush user:password` does), which hashes with
  Drupal's password service and ends the account's sessions in User::postSave; its sessions rows are deleted
  too. An administrator is user 1 or holds a role marked is_admin. drush is not in the site's files.
- MyBB 1.8: its core scheme, md5(md5(salt) . md5(password)) with a new 8-character salt, the only one its
  sign-in reads (inc/functions_user.php create_password); a new loginkey ends every "remember me" cookie,
  and the account's sessions rows go. An administrator is in a group with Admin CP access (cancp = 1).
- Simple Machines Forum 2.1: its hash_password(), bcrypt of the lower-cased name and the password at the
  forum's bcrypt_hash_cost; a new password_salt ends every login cookie. An administrator is in group 1.

Each step prints only its marks: APPADMIN=<hex of a name> lines, APPADMIN_DONE, APPADMIN_NO_SUCH.

The SQL here is PHP source text (Bandit's B608 reads it as Python's): its only names are the app's own table
prefix, read from its settings file, and every value is a bound parameter of a prepared statement.
"""

_VALUE = "$v = function ($n) { return (string) @file_get_contents('/run/panel-values/' . $n); }; "
_LIST_OUT = "foreach ($names as $n) { echo 'APPADMIN=' . bin2hex($n) . \"\\n\"; } "
_NO_SUCH = "echo \"APPADMIN_NO_SUCH\\n\"; exit(3); "
_DONE = "echo \"APPADMIN_DONE\\n\"; "
# A bound query's rows: $q($sql, $types, ...$args) -> list of rows.
_QUERY = ("$q = function ($sql, $types = '', ...$args) use (&$m) { $s = $m->prepare($sql); "
          "if ($types !== '') { $s->bind_param($types, ...$args); } $s->execute(); $r = $s->get_result(); "
          "return $r ? $r->fetch_all(MYSQLI_NUM) : array(); }; ")

# ── phpBB ────────────────────────────────────────────────────────────────────────────────────────
_PHPBB_DB = ("include 'config.php'; $m = new mysqli($dbhost, $dbuser, $dbpasswd, $dbname, $dbport ? (int) $dbport : 3306); "
             "$m->set_charset('utf8mb4'); $p = $table_prefix; ")
_PHPBB_ADMIN = ("(user_type = 3 OR user_id IN (SELECT ug.user_id FROM {$p}user_group ug JOIN {$p}groups g "
                "ON g.group_id = ug.group_id WHERE g.group_name = 'ADMINISTRATORS' AND ug.user_pending = 0))")
PHPBB_LIST = (_PHPBB_DB + _QUERY
              + "$names = array_column($q(\"SELECT username FROM {$p}users WHERE " + _PHPBB_ADMIN  # nosec B608
              + " ORDER BY username LIMIT 30\"), 0); " + _LIST_OUT)
PHPBB_RESET = (_VALUE + _PHPBB_DB + _QUERY
               + "$row = $q(\"SELECT user_id FROM {$p}users WHERE username = ? AND " + _PHPBB_ADMIN  # nosec B608
               + " LIMIT 1\", 's', $v('ADMIN_USER')); if (! $row) { " + _NO_SUCH + "} $id = (int) $row[0][0]; "  # nosec B608
               "$pw = $v('ADMIN_PASSWORD'); $h = ''; "
               "if (defined('PASSWORD_ARGON2ID')) { try { $h = password_hash($pw, PASSWORD_ARGON2ID, "
               "array('memory_cost' => 65536, 'time_cost' => 4, 'threads' => 2)); } catch (\\Throwable $e) { $h = ''; } } "
               "if (! is_string($h) || $h === '') { $h = password_hash($pw, PASSWORD_BCRYPT, array('cost' => 10)); } "
               "$q(\"UPDATE {$p}users SET user_password = ?, user_passchg = ?, user_login_attempts = 0 WHERE user_id = ?\", "
               "'sii', $h, time(), $id); "
               "$q(\"DELETE FROM {$p}sessions WHERE session_user_id = ?\", 'i', $id); "
               "$q(\"DELETE FROM {$p}sessions_keys WHERE user_id = ?\", 'i', $id); " + _DONE)

# ── Drupal ───────────────────────────────────────────────────────────────────────────────────────
_DRUPAL_BOOT = ("$a = require 'autoload.php'; $r = \\Symfony\\Component\\HttpFoundation\\Request::createFromGlobals(); "
                "$k = \\Drupal\\Core\\DrupalKernel::createFromRequest($r, $a, 'prod'); $k->boot(); $k->preHandle($r); "
                "$roles = array_keys(\\Drupal::entityTypeManager()->getStorage('user_role')->loadByProperties("
                "array('is_admin' => TRUE))); $st = \\Drupal::entityTypeManager()->getStorage('user'); ")
DRUPAL_LIST = (_DRUPAL_BOOT
               + "$qq = $st->getQuery()->accessCheck(FALSE); $or = $qq->orConditionGroup()->condition('uid', 1); "
               "if ($roles) { $or->condition('roles', $roles, 'IN'); } "
               "$names = array(); foreach ($st->loadMultiple($qq->condition($or)->sort('name')->range(0, 30)->execute()) "
               "as $u) { $names[] = $u->getAccountName(); } " + _LIST_OUT)
DRUPAL_RESET = (_VALUE + _DRUPAL_BOOT
                + "$l = $st->loadByProperties(array('name' => $v('ADMIN_USER'))); $u = reset($l); "
                "if (! $u || ! ((int) $u->id() === 1 || array_intersect($roles, $u->getRoles()))) { " + _NO_SUCH + "} "
                "$u->setPassword($v('ADMIN_PASSWORD')); $u->save(); "
                "\\Drupal::database()->delete('sessions')->condition('uid', $u->id())->execute(); " + _DONE)

# ── MyBB ─────────────────────────────────────────────────────────────────────────────────────────
_MYBB_DB = ("define('IN_MYBB', 1); require 'inc/config.php'; $c = $config['database']; "
            "$hp = explode(':', (string) $c['hostname'], 2); "
            "$m = new mysqli($hp[0], $c['username'], $c['password'], $c['database'], isset($hp[1]) ? (int) $hp[1] : 3306); "
            "$m->set_charset('utf8mb4'); $p = $c['table_prefix']; ")
_MYBB_ADMIN = ("(u.usergroup IN (SELECT gid FROM {$p}usergroups WHERE cancp = 1) OR EXISTS (SELECT 1 FROM "
               "{$p}usergroups g WHERE g.cancp = 1 AND FIND_IN_SET(g.gid, u.additionalgroups)))")
# MyBB's random_str alphabet: letters and digits.
_MYBB_RANDOM = ("$rs = function ($n) { $a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'; $o = ''; "
                "for ($i = 0; $i < $n; $i++) { $o .= $a[random_int(0, 61)]; } return $o; }; ")
MYBB_LIST = (_MYBB_DB + _QUERY + "$names = array_column($q(\"SELECT u.username FROM {$p}users u WHERE " + _MYBB_ADMIN  # nosec B608
             + " ORDER BY u.username LIMIT 30\"), 0); " + _LIST_OUT)
MYBB_RESET = (_VALUE + _MYBB_DB + _QUERY + _MYBB_RANDOM
              + "$row = $q(\"SELECT u.uid FROM {$p}users u WHERE u.username = ? AND " + _MYBB_ADMIN  # nosec B608
              + " LIMIT 1\", 's', $v('ADMIN_USER')); if (! $row) { " + _NO_SUCH + "} $id = (int) $row[0][0]; "  # nosec B608
              "$salt = $rs(8); $h = md5(md5($salt) . md5($v('ADMIN_PASSWORD'))); "
              "$q(\"UPDATE {$p}users SET password = ?, salt = ?, loginkey = ?, loginattempts = 0 WHERE uid = ?\", "
              "'sssi', $h, $salt, $rs(50), $id); "
              "$q(\"DELETE FROM {$p}sessions WHERE uid = ?\", 'i', $id); " + _DONE)

# ── Simple Machines Forum ────────────────────────────────────────────────────────────────────────
_SMF_DB = ("define('SMF', 1); require 'Settings.php'; "
           "$m = new mysqli($db_server, $db_user, $db_passwd, $db_name, empty($db_port) ? 3306 : (int) $db_port); "
           "$m->set_charset('utf8mb4'); $p = $db_prefix; ")
_SMF_ADMIN = "(id_group = 1 OR FIND_IN_SET(1, additional_groups))"
SMF_LIST = (_SMF_DB + _QUERY + "$names = array_column($q(\"SELECT member_name FROM {$p}members WHERE " + _SMF_ADMIN  # nosec B608
            + " ORDER BY member_name LIMIT 30\"), 0); " + _LIST_OUT)
SMF_RESET = (_VALUE + _SMF_DB + _QUERY
             + "$row = $q(\"SELECT id_member, member_name, password_salt FROM {$p}members WHERE member_name = ? AND "  # nosec B608
             + _SMF_ADMIN + " LIMIT 1\", 's', $v('ADMIN_USER')); if (! $row) { " + _NO_SUCH + "} "  # nosec B608
             "$id = (int) $row[0][0]; $name = (string) $row[0][1]; "
             # The forum's own lower-casing (Subs-Charset's utf8_strtolower), mb_strtolower when it cannot be read.
             "if (! function_exists('utf8_strtolower')) { @include_once $sourcedir . '/Subs-Charset.php'; } "
             "$low = function_exists('utf8_strtolower') ? utf8_strtolower($name) : mb_strtolower($name, 'UTF-8'); "
             "$cost = $q(\"SELECT value FROM {$p}settings WHERE variable = 'bcrypt_hash_cost'\"); "
             "$cost = $cost && ctype_digit((string) $cost[0][0]) ? max(10, min(31, (int) $cost[0][0])) : 10; "
             "$h = password_hash($low . $v('ADMIN_PASSWORD'), PASSWORD_BCRYPT, array('cost' => $cost)); "
             # A new salt as long as the old one (the column's width is the forum's), at least four characters.
             "$salt = substr(bin2hex(random_bytes(32)), 0, max(4, min(64, strlen((string) $row[0][2])))); "
             "$q(\"UPDATE {$p}members SET passwd = ?, password_salt = ?, passwd_flood = '' WHERE id_member = ?\", "
             "'ssi', $h, $salt, $id); "
             "$q(\"DELETE FROM {$p}log_online WHERE id_member = ?\", 'i', $id); " + _DONE)

# {app: (list PHP, reset PHP)}
STEPS = {"phpbb": (PHPBB_LIST, PHPBB_RESET), "drupal": (DRUPAL_LIST, DRUPAL_RESET), "mybb": (MYBB_LIST, MYBB_RESET),
         "smf": (SMF_LIST, SMF_RESET)}
