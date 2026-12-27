#!/usr/bin/env python3
"""Tripline watcher.

Polls the local Kismet REST API, logs sightings to SQLite, and sends ntfy alerts
for unknown devices near the house.

Modes
  learning  log everything, never alert (run this 1-2 weeks)
  home      household present: static unknown devices alert; rotating-address
            devices alert only when their count exceeds the learned household peak
  away      house empty: any strong rotating-address device alerts (after margin)

Commands: run, status, arm, home, away, guest, known, report
"""
import argparse
import base64
import configparser
import json
import os
import re
import sqlite3
import sys
import time
import urllib.parse
import urllib.request

import identity
import insight

CFG_PATH = os.environ.get("TRIPLINE_CONFIG", "/etc/tripline/config.ini")

FIELDS = [
    "kismet.device.base.macaddr",
    "kismet.device.base.phyname",
    "kismet.device.base.manuf",
    "kismet.device.base.name",
    "kismet.device.base.last_time",
    ["kismet.device.base.signal/kismet.common.signal.last_signal", "rssi"],
    # BSSID of the access point a Wi-Fi client is associated with. Verify this field
    # name against your Kismet version; if it is absent, home_bssids simply has no effect.
    ["dot11.device/dot11.device.last_bssid", "bssid"],
    # Network names this client has probed for (directed probe requests). Verify with `doctor`.
    ["dot11.device/dot11.device.probed_ssid_map", "probes"],
] + insight.EXTRA_FIELDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS sightings (
    ts INTEGER, mac TEXT, phy TEXT, rssi INTEGER, rand INTEGER);
CREATE INDEX IF NOT EXISTS ix_sightings_ts ON sightings(ts);
CREATE INDEX IF NOT EXISTS ix_sightings_mac_ts ON sightings(mac, ts);
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY, phy TEXT, manuf TEXT, name TEXT, rand INTEGER,
    first_seen INTEGER, last_seen INTEGER, max_rssi INTEGER,
    seen_count INTEGER DEFAULT 0, known INTEGER DEFAULT 0, label TEXT);
CREATE TABLE IF NOT EXISTS counts (ts INTEGER, n INTEGER);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS alerts (
    ts INTEGER, title TEXT, message TEXT, priority TEXT);
CREATE TABLE IF NOT EXISTS vehicles (
    vid TEXT PRIMARY KEY, model TEXT, sensor_id TEXT, first_seen INTEGER, last_seen INTEGER,
    seen_count INTEGER DEFAULT 0, known INTEGER DEFAULT 0, label TEXT,
    last_rssi REAL, last_freq REAL);
CREATE TABLE IF NOT EXISTS probes (
    mac TEXT, ssid TEXT, first_seen INTEGER, last_seen INTEGER, PRIMARY KEY(mac, ssid));
CREATE INDEX IF NOT EXISTS ix_probes_ssid ON probes(ssid);
CREATE TABLE IF NOT EXISTS home_ssids (ssid TEXT PRIMARY KEY, added INTEGER);
CREATE TABLE IF NOT EXISTS entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, kind TEXT, created INTEGER,
    expires INTEGER, known INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS entity_members (
    kind TEXT, ref TEXT, entity_id INTEGER, added INTEGER, PRIMARY KEY(kind, ref));
CREATE TABLE IF NOT EXISTS dismissed (a TEXT, b TEXT, PRIMARY KEY(a, b));
CREATE TABLE IF NOT EXISTS vehicle_pairs (
    a TEXT, b TEXT, n INTEGER, last_seen INTEGER, PRIMARY KEY(a, b));
CREATE TABLE IF NOT EXISTS vehicle_hits (ts INTEGER, vid TEXT, rssi REAL, raw TEXT);
CREATE INDEX IF NOT EXISTS ix_vehicle_hits_ts ON vehicle_hits(ts);
CREATE INDEX IF NOT EXISTS ix_vehicle_hits_vid ON vehicle_hits(vid, ts);
CREATE TABLE IF NOT EXISTS presence (bucket INTEGER, ref TEXT, PRIMARY KEY(bucket, ref)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS networks (
    bssid TEXT PRIMARY KEY, label TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS sensors (
    entity TEXT PRIMARY KEY, label TEXT, kind TEXT, state TEXT, unit TEXT,
    changed INTEGER, seen INTEGER, bad_since INTEGER, flags TEXT);
CREATE TABLE IF NOT EXISTS sensor_events (ts INTEGER, entity TEXT, state TEXT, prev TEXT);
CREATE INDEX IF NOT EXISTS ix_sensor_events_ts ON sensor_events(ts);
CREATE TABLE IF NOT EXISTS map_sensors (
    entity TEXT PRIMARY KEY, x REAL, y REAL, zone TEXT, alert TEXT, offline_ok INTEGER DEFAULT 0,
    no_match INTEGER DEFAULT 0, name TEXT);
CREATE TABLE IF NOT EXISTS motion_checks (
    ts INTEGER, entity TEXT, due INTEGER, result TEXT, strong INTEGER);
CREATE TABLE IF NOT EXISTS sensor_paths (
    id INTEGER PRIMARY KEY, name TEXT, first TEXT, second TEXT, within INTEGER, alert TEXT);
"""


# ---------- config / db helpers ----------

def load_cfg():
    cp = configparser.ConfigParser()
    if not cp.read(CFG_PATH):
        sys.exit(f"Config not found: {CFG_PATH} (set TRIPLINE_CONFIG or create it)")
    return cp


_schema_ready = set()


def db_connect(cfg):
    path = cfg.get("detect", "db_path")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.execute("PRAGMA busy_timeout=10000")
    if path in _schema_ready:  # schema and migrations run once per process, not per web request
        return db
    db.execute("PRAGMA journal_mode=WAL")  # lets the web app read while the watcher writes
    db.execute("PRAGMA synchronous=NORMAL")
    db.executescript(SCHEMA)
    # Who made a device known: NULL (you, home_bssids or arm), 'unifi', or 'unmarked'
    # (you removed it by hand, so automatic sources leave it alone).
    cols = {r[1] for r in db.execute("PRAGMA table_info(devices)")}
    db.execute("CREATE INDEX IF NOT EXISTS ix_presence_ref ON presence(ref)")
    for col, ddl in (("src", "TEXT"), ("synced_at", "INTEGER"), ("bssid", "TEXT"), ("extra", "TEXT"), ("fp", "TEXT")):
        if col not in cols:
            db.execute(f"ALTER TABLE devices ADD COLUMN {col} {ddl}")
    cols = {r[1] for r in db.execute("PRAGMA table_info(map_sensors)")}
    for col in ("offline_ok", "no_match"):
        if col not in cols:
            db.execute(f"ALTER TABLE map_sensors ADD COLUMN {col} INTEGER DEFAULT 0")
    if "name" not in cols:
        db.execute("ALTER TABLE map_sensors ADD COLUMN name TEXT")
    db.commit()
    _lowercase_macs(db)
    _reclassify_bt(db)
    _schema_ready.add(path)
    return db


def _reclassify_bt(db):
    """Apply the current rotating-address rule to Bluetooth rows stored as fixed.

    Devices you made known, labelled or linked to an entity are left alone.
    """
    rows = db.execute("SELECT mac, phy, manuf FROM devices WHERE rand=0 AND known=0 "
                      "AND COALESCE(label,'')='' AND mac NOT IN "
                      "(SELECT ref FROM entity_members WHERE kind='device')").fetchall()
    macs = [mac for mac, phy, manuf in rows if is_bt(phy) and is_random(phy, mac, manuf)]
    for i in range(0, len(macs), 500):
        chunk = macs[i:i + 500]
        marks = ",".join("?" * len(chunk))
        db.execute(f"UPDATE devices SET rand=1 WHERE mac IN ({marks})", chunk)
        db.execute(f"UPDATE sightings SET rand=1 WHERE mac IN ({marks})", chunk)
    db.commit()


def _lowercase_macs(db):
    """Kismet reports upper-case MACs while the web UI sends lower-case ones, which split one device
    into two rows (so Mark known changed a copy). Store every MAC lower-case and merge old duplicates."""
    if db.execute("SELECT v FROM meta WHERE k='mac_case_v1'").fetchone():
        return
    for (mac,) in db.execute("SELECT mac FROM devices WHERE mac != LOWER(mac)").fetchall():
        low = mac.lower()
        twin = db.execute("SELECT 1 FROM devices WHERE mac=?", (low,)).fetchone()
        if twin:
            db.execute(
                "UPDATE devices SET known=MAX(known,(SELECT known FROM devices WHERE mac=?)), "
                "label=COALESCE(label,(SELECT label FROM devices WHERE mac=?)), "
                "src=COALESCE(src,(SELECT src FROM devices WHERE mac=?)), "
                "first_seen=MIN(first_seen,(SELECT first_seen FROM devices WHERE mac=?)), "
                "last_seen=MAX(last_seen,(SELECT last_seen FROM devices WHERE mac=?)), "
                "max_rssi=MAX(max_rssi,(SELECT max_rssi FROM devices WHERE mac=?)), "
                "seen_count=seen_count+(SELECT seen_count FROM devices WHERE mac=?) WHERE mac=?",
                (mac,) * 7 + (low,))
            db.execute("DELETE FROM devices WHERE mac=?", (mac,))
        else:
            db.execute("UPDATE devices SET mac=? WHERE mac=?", (low, mac))
    db.execute("UPDATE sightings SET mac=LOWER(mac) WHERE mac != LOWER(mac)")
    db.execute("UPDATE OR IGNORE probes SET mac=LOWER(mac) WHERE mac != LOWER(mac)")
    db.execute("DELETE FROM probes WHERE mac != LOWER(mac)")
    db.execute("UPDATE OR IGNORE presence SET ref='device:'||LOWER(SUBSTR(ref,8)) "
               "WHERE ref LIKE 'device:%' AND ref != LOWER(ref)")
    db.execute("DELETE FROM presence WHERE ref LIKE 'device:%' AND ref != LOWER(ref)")
    db.execute("UPDATE OR IGNORE entity_members SET ref=LOWER(ref) WHERE kind='device' AND ref != LOWER(ref)")
    db.execute("DELETE FROM entity_members WHERE kind='device' AND ref != LOWER(ref)")
    db.execute("INSERT OR REPLACE INTO meta(k,v) VALUES('mac_case_v1','1')")
    db.commit()


def meta_get(db, key, default=None):
    row = db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
    return row[0] if row else default


def meta_set(db, key, value):
    db.execute("INSERT INTO meta(k,v) VALUES(?,?) "
               "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, str(value)))
    db.commit()


def radio_status(db, now):
    """Health of the SDR decoder, from what tpms.py records in the meta table.

    state: never (service has not started the decoder), stopped (no heartbeat),
    failed (decoder exited and has not been restarted successfully), quiet (running,
    nothing decoded yet), ok (running and has decoded messages).
    """
    def num(key):
        try:
            return float(meta_get(db, key) or 0)
        except ValueError:
            return 0.0
    started, beat, last, total = num("sdr_started"), num("sdr_beat"), num("sdr_last"), int(num("sdr_total"))
    exit_ts, _, code = (meta_get(db, "sdr_exit") or "").partition(":")
    try:
        exit_ts = float(exit_ts or 0)
    except ValueError:
        exit_ts = 0.0
    if not started:
        state = "never"
    elif now - beat > 120:
        state = "stopped"
    elif exit_ts >= started:
        state = "failed"
    elif last >= started:
        state = "ok"
    else:
        state = "quiet"
    return {"state": state, "started": int(started) or None, "last": int(last) or None, "total": total,
            "exit_code": int(code) if code.lstrip("-").isdigit() else None, "exit_at": int(exit_ts) or None,
            "beat": int(beat) or None}


def home_set(cfg, db):
    """BSSIDs of your own networks: [detect] home_bssids plus those added in the web UI."""
    out = {m.strip().lower() for m in cfg.get("detect", "home_bssids", fallback="").split(",") if m.strip()}
    out.update(r[0] for r in db.execute("SELECT bssid FROM networks"))
    return frozenset(out)


def sibling_key(mac):
    """Access points give each SSID and band its own BSSID. UniFi and similar gear derive them from the
    base address by changing the middle byte and the low bits of the first byte (74:83:c2:27:02:3d and
    7a:83:c2:27:02:3d are the same AP). Two BSSIDs are siblings when bytes 2-3 and the last two bytes
    match and the first bytes agree in their top four bits."""
    p = (mac or "").lower().split(":")
    if len(p) != 6:
        return None
    try:
        first = int(p[0], 16) & 0xF0
    except ValueError:
        return None
    return (first, p[1], p[2], p[4], p[5])


def in_home(mac, home, keys=None):
    """True if `mac` is one of your BSSIDs or a sibling BSSID of one."""
    mac = (mac or "").lower()
    if not mac:
        return False
    if mac in home:
        return True
    if keys is None:
        keys = {sibling_key(h) for h in home}
    return sibling_key(mac) in keys


def fmt_ts(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(float(ts)))


def log(msg):
    print(time.strftime("%H:%M:%S"), msg, flush=True)


# ---------- device classification ----------

def is_bt(phy):
    return "bluetooth" in (phy or "").lower() or (phy or "").lower() in ("btle", "bt")


ROTATING_BT_VENDORS = re.compile(r"\b(apple|microsoft|google|samsung)\b", re.I)


def is_random(phy, mac, manuf):
    """Heuristic: does this address rotate?

    Wi-Fi: locally-administered bit set in the first octet.

    Bluetooth: Kismet does not say whether an address is public or random, and it shows a vendor name for
    many random ones, so a vendor alone proves nothing. In order:
      - Apple, Microsoft, Google and Samsung devices rotate (a fixed one of theirs is only counted);
      - top two bits 11 is a static random address, which stays put until the device restarts;
      - either of the low two bits of the first octet rules out a manufacturer prefix, so it rotates;
      - otherwise a vendor means a fixed address, and no vendor means a rotating one.
    """
    if is_bt(phy):
        if ROTATING_BT_VENDORS.search(manuf or ""):
            return 1
        try:
            first = int(mac.split(":")[0], 16)
        except ValueError:
            return 1
        if first >> 6 == 3:
            return 0
        if first & 0x03:
            return 1
        return 0 if manuf and manuf.lower() != "unknown" else 1
    try:
        return 1 if int(mac.split(":")[0], 16) & 0x02 else 0
    except ValueError:
        return 0


# ---------- Kismet / notifications ----------

def kismet_devices(cfg, since_ts):
    base = cfg.get("kismet", "url").rstrip("/")
    url = f"{base}/devices/last-time/{since_ts}/devices.json"
    body = urllib.parse.urlencode({"json": json.dumps({"fields": FIELDS})}).encode()
    req = urllib.request.Request(url, data=body)
    cred = f"{cfg.get('kismet', 'user')}:{cfg.get('kismet', 'password')}".encode()
    req.add_header("Authorization", "Basic " + base64.b64encode(cred).decode())
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def kismet_get(cfg, path, fields=None, since=None):
    """GET (or POST with a field list) against the Kismet REST API; returns parsed JSON."""
    base = cfg.get("kismet", "url").rstrip("/")
    cred = f"{cfg.get('kismet', 'user')}:{cfg.get('kismet', 'password')}".encode()
    data = None
    if fields is not None or since is not None:
        payload = {"fields": fields} if fields is not None else {}
        data = urllib.parse.urlencode({"json": json.dumps(payload)}).encode()
    req = urllib.request.Request(base + path, data=data)
    req.add_header("Authorization", "Basic " + base64.b64encode(cred).decode())
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.load(resp)


def _channels(cfg, title, message, priority="default", tags=""):
    """The configured delivery channels as [(name, request)]."""
    out = []
    topic = cfg.get("ntfy", "topic", fallback="").strip()
    if topic:
        url = cfg.get("ntfy", "url", fallback="https://ntfy.sh").rstrip("/") + "/" + topic
        out.append(("ntfy", urllib.request.Request(
            url, data=message.encode(), headers={"Title": title, "Priority": priority, "Tags": tags})))
    hook = cfg.get("webhook", "url", fallback="").strip()
    if hook:
        body = json.dumps({"title": title, "message": message,
                           "priority": priority, "ts": int(time.time())}).encode()
        out.append(("webhook", urllib.request.Request(
            hook, data=body, headers={"Content-Type": "application/json"})))
    return out


def notify(cfg, db, title, message, priority="default", tags=""):
    """Record the alert, then deliver it to every configured channel.

    Channels: ntfy (only if [ntfy] topic is set), a JSON webhook (only if
    [webhook] url is set). With neither, the alert is logged and shown in the web UI.
    The outcome of each delivery is kept for the Alerts indicator.
    """
    db.execute("INSERT INTO alerts VALUES(?,?,?,?)",
               (int(time.time()), title, message, priority))
    db.commit()
    log(f"ALERT: {title} - {message}")
    for name, req in _channels(cfg, title, message, priority, tags):
        _deliver(req, name, db)


def send_test(cfg, db):
    """Deliver a test message to every channel without recording an alert. Returns [(channel, ok, error)]."""
    return [(name,) + _deliver(req, name, db)
            for name, req in _channels(cfg, "Tripline test", "This is a test alert from Tripline.", "default", "white_check_mark")]


def _deliver(req, name, db=None):
    ok, err = True, ""
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as exc:  # alerting must never crash the loop
        ok, err = False, str(exc)[:200]
        log(f"{name} delivery failed: {exc}")
    if db is not None:
        try:
            meta_set(db, "notify_" + name, "%d|%s|%s" % (time.time(), "ok" if ok else "fail", err))
        except Exception:
            pass
    return ok, err


# ---------- detection ----------

def random_count(db, cfg, now):
    window = cfg.getint("detect", "random_window_seconds")
    wifi_thr = cfg.getint("detect", "wifi_rssi")
    bt_thr = cfg.getint("detect", "bt_rssi")
    row = db.execute(
        "SELECT COUNT(DISTINCT mac) FROM sightings WHERE ts>=? AND rand=1 AND "
        "((phy LIKE '%luetooth%' AND rssi>=?) OR (phy NOT LIKE '%luetooth%' AND rssi>=?))",
        (now - window, bt_thr, wifi_thr)).fetchone()
    return row[0] or 0


SIGHTING_INTERVAL = 10   # seconds; at most one stored sighting per device per interval
_last_sighting = {}
_extra_cache = {}


def ingest(db, d, now, home=frozenset(), home_ssids=frozenset()):
    """Log one Kismet device record.

    `home` holds your own access-point BSSIDs. A client associated with one is part
    of your network: it is marked known and never treated as a rotating address
    (phones use a stable per-network MAC while associated). The same goes for a device that
    probes for one of your own SSIDs (`home_ssids`, case-folded): it is treated as yours.
    Every probed SSID is recorded for link suggestions.
    """
    mac = (d.get("kismet.device.base.macaddr") or "").lower()
    rssi = d.get("rssi")
    if not mac:
        return None
    # Some devices (often Bluetooth) come with no signal reading. They are still recorded, so they appear in
    # the Devices tab and can be linked, but they get no sighting, no alert and no signal history.
    has_signal = isinstance(rssi, (int, float)) and rssi != 0
    rssi = int(rssi) if has_signal else 0
    ap = (d.get("bssid") or "").lower()
    ap = ap if ap and ap != "00:00:00:00:00:00" and ap != mac else None
    phy = d.get("kismet.device.base.phyname") or ""
    manuf = d.get("kismet.device.base.manuf") or ""
    name = d.get("kismet.device.base.name") or ""
    ssids = identity.extract_ssids(d.get("probes"))
    keys = {sibling_key(h) for h in home}
    at_home = 1 if (in_home(mac, home, keys) or in_home(d.get("bssid"), home, keys)
                    or any(s.casefold() in home_ssids for s in ssids)) else 0
    if ssids:
        identity.record_probes(db, mac, ssids, now)
    new_extra = insight.harvest(d)
    fp = insight.fingerprint(new_extra, phy)
    rand = 0 if at_home else is_random(phy, mac, manuf)
    if rand and fp and identity.fingerprint_is_known(db, fp[0], now):
        at_home, rand = 1, 0      # a fingerprint you linked to a trusted entity: treat as that entity's device
    if has_signal and not 0 <= now - _last_sighting.get(mac, -10**12) < SIGHTING_INTERVAL:
        _last_sighting[mac] = now
        db.execute("INSERT INTO sightings VALUES(?,?,?,?,?)", (now, mac, phy, rssi, rand))
    db.execute("INSERT OR IGNORE INTO presence(bucket,ref) VALUES(?,?)", (now // identity.BUCKET, "device:" + mac))
    db.execute(
        "INSERT INTO devices(mac,phy,manuf,name,rand,first_seen,last_seen,max_rssi,seen_count,known) "
        "VALUES(?,?,?,?,?,?,?,?,1,?) ON CONFLICT(mac) DO UPDATE SET "
        "last_seen=excluded.last_seen, max_rssi=CASE WHEN excluded.max_rssi=0 THEN max_rssi "
        "WHEN max_rssi=0 THEN excluded.max_rssi ELSE MAX(max_rssi, excluded.max_rssi) END, "
        "seen_count=seen_count+1, name=COALESCE(NULLIF(excluded.name,''), name), "
        "rand=MIN(rand, excluded.rand), "
        "known=CASE WHEN src='unmarked' THEN known ELSE MAX(known, excluded.known) END",
        (mac, phy, manuf, name, rand, now, now, rssi, at_home))
    if ap:
        db.execute("UPDATE devices SET bssid=? WHERE mac=?", (ap, mac))
    store_extra(db, mac, new_extra, fp[0] if fp else None)
    if not has_signal:
        return None
    known = db.execute("SELECT known FROM devices WHERE mac=?", (mac,)).fetchone()[0]
    return mac, phy, manuf, rssi, rand, known


def store_extra(db, mac, new, fp=None):
    """Keep the stable extras (capability fingerprints, AP names, clients). Written only when they change."""
    if not new:
        return
    old = _extra_cache.get(mac)
    if old is None:
        row = db.execute("SELECT extra FROM devices WHERE mac=?", (mac,)).fetchone()
        old = insight.load_extra(row[0] if row else None)
    merged = insight.merge_extra(old, new)
    # uptime moves every poll; only rewrite for it when nothing else changed by more than a minute
    cmp_old = {k: v for k, v in old.items() if k != "uptime_s"}
    cmp_new = {k: v for k, v in merged.items() if k != "uptime_s"}
    if cmp_old != cmp_new or "uptime_s" not in old:
        db.execute("UPDATE devices SET extra=?, fp=COALESCE(?, fp) WHERE mac=?",
                   (json.dumps(merged, separators=(",", ":")), fp, mac))
    elif fp:
        db.execute("UPDATE devices SET fp=? WHERE mac=? AND (fp IS NULL OR fp!=?)", (fp, mac, fp))
    _extra_cache[mac] = merged


def purge(db, cfg, now):
    cutoff = now - cfg.getint("detect", "retention_days") * 86400
    db.execute("DELETE FROM sightings WHERE ts<?", (cutoff,))
    db.execute("DELETE FROM vehicle_hits WHERE ts<?", (cutoff,))
    db.execute("DELETE FROM sensor_events WHERE ts<?", (cutoff,))
    db.execute("DELETE FROM motion_checks WHERE ts<?", (cutoff,))
    db.execute("DELETE FROM devices WHERE known=0 AND last_seen<? AND mac NOT IN "
               "(SELECT ref FROM entity_members WHERE kind='device')", (cutoff,))
    # Probed names of strangers are personal data: keep them only as long as the device record.
    db.execute("DELETE FROM probes WHERE last_seen<? AND mac NOT IN "
               "(SELECT ref FROM entity_members WHERE kind='device')", (cutoff,))
    db.execute("DELETE FROM probes WHERE mac NOT IN (SELECT mac FROM devices)")
    db.execute("DELETE FROM presence WHERE bucket<?", (cutoff // identity.BUCKET,))
    db.commit()


def source_kind(src):
    """'bt' or 'wifi' for one Kismet data source record, judged by its interface and name."""
    text = " ".join(str(src.get(k) or "") for k in ("iface", "name", "driver")).lower()
    return "bt" if ("hci" in text or "bluetooth" in text or "btle" in text) else "wifi"


def record_poll(cfg, db, now, failure):
    """Remember how the last Kismet poll went, and every minute which data sources are running."""
    if failure is None:
        db.execute("INSERT INTO meta(k,v) VALUES('kismet_ok',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(now),))
        db.execute("DELETE FROM meta WHERE k='kismet_fail'")
    else:
        meta_set(db, "kismet_fail", "%d|%s" % failure)
        return
    if now - float(meta_get(db, "kismet_sources_ts", 0)) < 60:
        return
    try:
        srcs = kismet_get(cfg, "/datasource/all_sources.json")
        rows = [{"name": x.get("kismet.datasource.name") or "?",
                 "iface": x.get("kismet.datasource.interface") or x.get("kismet.datasource.source_name") or "?",
                 "running": bool(x.get("kismet.datasource.running"))}
                for x in (srcs if isinstance(srcs, list) else [])]
        for r in rows:
            r["kind"] = source_kind(r)
        meta_set(db, "kismet_sources", json.dumps(rows))
        meta_set(db, "kismet_sources_ts", now)
    except Exception as exc:
        log(f"could not read Kismet data sources: {exc}")


def component_health(cfg, db, now):
    """One entry per important component: {id, label, state ok|warn|bad|off, detail, fix}."""
    def ago(t):
        d = max(0, int(now - t))
        return "%ds ago" % d if d < 90 else "%d min ago" % (d // 60) if d < 5400 else "%dh ago" % (d // 3600)
    out = []
    add = lambda i, label, state, detail, fix="": out.append(
        {"id": i, "label": label, "state": state, "detail": detail, "fix": fix})

    # Kismet
    poll = cfg.getint("detect", "poll_seconds", fallback=5)
    ok_ts = float(meta_get(db, "kismet_ok", 0) or 0)
    fail = meta_get(db, "kismet_fail")
    kismet_down = False
    if fail:
        since, _, msg = fail.partition("|")
        kismet_down = True
        add("kismet", "Kismet", "bad", f"Cannot reach Kismet since {ago(float(since or 0))}: {msg}",
            "systemctl status kismet; check [kismet] url, user and password in config.ini")
    elif not ok_ts:
        kismet_down = True
        add("kismet", "Kismet", "warn", "The watcher has not polled Kismet yet.", "systemctl status tripline-watcher")
    elif now - ok_ts > max(30, poll * 6):
        kismet_down = True
        add("kismet", "Kismet", "bad", f"The watcher stopped polling (last good poll {ago(ok_ts)}).",
            "systemctl status tripline-watcher; journalctl -u tripline-watcher -n 40")
    else:
        add("kismet", "Kismet", "ok", f"Polling normally (last poll {ago(ok_ts)}).")

    # Wi-Fi and Bluetooth
    try:
        sources = json.loads(meta_get(db, "kismet_sources", "[]") or "[]")
    except ValueError:
        sources = []
    for kind, label in (("wifi", "Wi-Fi"), ("bt", "Bluetooth")):
        srcs = [x for x in sources if x.get("kind") == kind]
        rows = [r for r in db.execute("SELECT mac, phy FROM devices WHERE last_seen>=?", (now - 300,))
                if is_bt(r[1]) == (kind == "bt")]
        heard = len(rows)
        if kismet_down:
            add(kind, label, "warn", "Unknown while Kismet is unreachable.")
        elif not sources:
            add(kind, label, "warn", "Kismet has not reported its data sources yet.")
        elif not srcs:
            if kind == "bt":
                add(kind, label, "off", "No Bluetooth source configured in Kismet.",
                    "see the Bluetooth part of the README, then re-run install.sh with --bt-iface")
            else:
                add(kind, label, "bad", "No Wi-Fi source configured in Kismet.", "python3 watcher.py doctor")
        elif any(not x.get("running") for x in srcs):
            names = ", ".join(x["iface"] for x in srcs if not x.get("running"))
            add(kind, label, "bad", f"Source not running: {names}.", "python3 watcher.py doctor; check the adapter and kismet_site.conf")
        elif not heard:
            add(kind, label, "warn", "Running, but no devices heard in the last 5 minutes.")
        else:
            detail = f"{heard} {'device' if heard == 1 else 'devices'} heard in the last 5 minutes."
            state, fix = "ok", ""
            if kind == "bt":
                heard_macs = {r[0] for r in rows}
                with_sig = {m for (m,) in db.execute("SELECT DISTINCT mac FROM sightings WHERE ts>=?", (now - 600,))
                            if m in heard_macs}
                if not with_sig:
                    state = "warn"
                    detail += (" None has a signal reading, so they are listed but cannot be plotted or alert. "
                               "The built-in Pi radio often reports none; a dedicated adapter may fix it.")
                    fix = "python3 watcher.py doctor"
            add(kind, label, state, detail, fix)

    # SDR (tyre sensors)
    if cfg.getboolean("vehicles", "enabled", fallback=False):
        r = radio_status(db, now)
        text = {"ok": ("ok", f"Decoder running; last message {ago(r['last'] or 0)}, {r['total']} since it started.", ""),
                "quiet": ("warn", "Decoder running but nothing decoded yet. Normal for the first minutes.", ""),
                "failed": ("bad", f"Decoder is failing (exit code {r['exit_code']}).", "journalctl -u tripline-tpms -n 40 --no-pager"),
                "stopped": ("bad", "The tyre-sensor service is not running.", "systemctl status tripline-tpms"),
                "never": ("bad", "The tyre-sensor service has not started the decoder.", "systemctl status tripline-tpms")}[r["state"]]
        add("sdr", "SDR", *text)

    # Home Assistant sensors (YoLink and others), polled by ha.py
    if cfg.get("homeassistant", "url", fallback="").strip():
        poll_ha = cfg.getint("homeassistant", "poll_seconds", fallback=15)
        ok_ts = float(meta_get(db, "ha_ok", 0) or 0)
        fail = meta_get(db, "ha_fail")
        rows = db.execute(
            "SELECT s.label, s.state, COALESCE(m.offline_ok,0) FROM sensors s "
            "LEFT JOIN map_sensors m ON m.entity=s.entity").fetchall()
        unknown = [r[0] or "?" for r in rows if r[1] == "unknown" and not r[2]]
        if fail:
            since, _, msg = fail.partition("|")
            add("ha", "Sensors", "bad", f"Cannot reach Home Assistant since {ago(float(since or 0))}: {msg}. "
                "Sensor states are unknown until it answers.",
                "check [homeassistant] url and token in config.ini; systemctl status tripline-ha")
        elif not ok_ts:
            add("ha", "Sensors", "warn", "Home Assistant has not been polled yet.", "systemctl status tripline-ha")
        elif now - ok_ts > max(60, poll_ha * 6):
            add("ha", "Sensors", "bad", f"The Home Assistant poller stopped (last good poll {ago(ok_ts)}).",
                "systemctl status tripline-ha; journalctl -u tripline-ha -n 40")
        elif not rows:
            add("ha", "Sensors", "warn", "Connected, but no entity matches [homeassistant] entities.",
                "python3 ha.py discover")
        elif unknown:
            add("ha", "Sensors", "warn", f"{len(unknown)} of {len(rows)} sensors unknown: "
                + ", ".join(sorted(unknown)[:5]) + (" ..." if len(unknown) > 5 else "") + ".",
                "check the device's battery and its hub in Home Assistant")
        else:
            add("ha", "Sensors", "ok", f"{len(rows)} sensors reporting (last poll {ago(ok_ts)}).")

    # Alert delivery
    chans = []
    if cfg.get("ntfy", "topic", fallback="").strip():
        chans.append("ntfy")
    if cfg.get("webhook", "url", fallback="").strip():
        chans.append("webhook")
    if not chans:
        add("alerts", "Alerts", "off", "No ntfy topic or webhook is set, so alerts appear only on this dashboard.",
            "set [ntfy] topic in config.ini")
    else:
        bad, never, lines = [], [], []
        for c in chans:
            ts, _, rest = (meta_get(db, "notify_" + c) or "").partition("|")
            res, _, err = rest.partition("|")
            if not ts:
                never.append(c)
            elif res != "ok":
                bad.append(f"{c} failed {ago(float(ts))}: {err}")
            else:
                lines.append(f"{c} delivered {ago(float(ts))}")
        if bad:
            add("alerts", "Alerts", "bad", "; ".join(bad), "send a test alert; check the topic or URL in config.ini")
        elif never:
            add("alerts", "Alerts", "warn", ", ".join(never) + " configured, nothing delivered yet. Send a test alert to check it.")
        else:
            add("alerts", "Alerts", "ok", "; ".join(lines) + ".")
    return out


def run(cfg, db, once=False):
    poll = cfg.getint("detect", "poll_seconds")
    dwell = cfg.getint("detect", "dwell_seconds")
    gap = cfg.getint("detect", "gap_seconds")
    cooldown = cfg.getint("detect", "alert_cooldown_minutes") * 60
    confirm = cfg.getint("detect", "burst_confirm_seconds")
    global SIGHTING_INTERVAL
    SIGHTING_INTERVAL = cfg.getint("detect", "sighting_interval_seconds", fallback=SIGHTING_INTERVAL)

    if meta_get(db, "mode") is None:
        meta_set(db, "mode", "learning")
        meta_set(db, "learning_start", int(time.time()))

    presence = {}      # mac -> [first_ts, last_ts] above the RSSI floor
    alerted = {}       # key -> last alert ts
    burst_since = None
    last_count = last_purge = 0
    kismet_fail_since = None
    last_poll = int(time.time()) - 60

    while True:
        now = int(time.time())
        mode = meta_get(db, "mode", "learning")
        quiet = now < float(meta_get(db, "quiet_until", 0))

        try:
            devices = kismet_devices(cfg, last_poll - 2)
            if kismet_fail_since is not None:
                log("Kismet reachable again")
            kismet_fail_since = None
            record_poll(cfg, db, now, None)
        except Exception as exc:
            log(f"Kismet poll failed: {exc}")
            kismet_fail_since = kismet_fail_since or now
            record_poll(cfg, db, now, (kismet_fail_since, str(exc)[:200]))
            if now - kismet_fail_since > 600 and now - alerted.get("down", 0) > 3600:
                notify(cfg, db, "Tripline sensor down", "Kismet unreachable for 10+ minutes",
                       "high", "warning")
                alerted["down"] = now
            if once:
                return
            time.sleep(poll)
            continue
        last_poll = now

        home = home_set(cfg, db)  # re-read each poll so UI changes apply without a restart
        home_ssids = identity.home_ssid_set(cfg, db) if cfg.getboolean(
            "detect", "ssid_marks_known", fallback=True) else frozenset()
        for name in identity.expire_entities(db, now):
            log(f"entity expired: {name}")
        for d in devices:
            row = ingest(db, d, now, home, home_ssids)
            if row is None or mode == "learning" or quiet:
                continue
            mac, phy, manuf, rssi, rand, known = row
            if rand or known:
                continue
            thr = cfg.getint("detect", "bt_rssi" if is_bt(phy) else "wifi_rssi")
            if rssi < thr:
                continue
            p = presence.get(mac)
            if p is None or now - p[1] > gap:
                presence[mac] = p = [now, now]
            else:
                p[1] = now
            if p[1] - p[0] >= dwell and now - alerted.get(mac, 0) > cooldown:
                alerted[mac] = now
                notify(cfg, db, "Unknown device near house",
                       f"{phy} {mac} {manuf or 'unknown vendor'} at {rssi} dBm "
                       f"for {p[1] - p[0]}s", "high", "satellite")
        db.commit()

        # rotating-address devices: count-based logic
        n = random_count(db, cfg, now)
        if mode == "learning":
            if now - last_count >= 60:
                db.execute("INSERT INTO counts VALUES(?,?)", (now, n))
                db.commit()
                last_count = now
        elif not quiet:
            if mode == "away":
                limit = cfg.getint("detect", "random_margin_away")
            else:
                limit = int(meta_get(db, "baseline_max", 0)) + \
                    cfg.getint("detect", "random_margin_home")
            if n > limit:
                burst_since = burst_since or now
                if now - burst_since >= confirm and now - alerted.get("burst", 0) > cooldown:
                    alerted["burst"] = now
                    notify(cfg, db, "Unusual device count near house",
                           f"{n} rotating-address devices nearby (limit {limit}, mode {mode})",
                           "high", "satellite")
            else:
                burst_since = None

        if now - last_purge > 3600:
            purge(db, cfg, now)
            last_purge = now
        if once:
            return
        time.sleep(poll)


# ---------- commands ----------

def cmd_doctor(cfg, db, args):
    """Check the live Kismet instance against what Tripline expects. Run this on the Pi first."""
    ok = lambda m: print("  ok    " + m)
    bad = lambda m: print("  FAIL  " + m)
    note = lambda m: print("  note  " + m)
    if cfg.getboolean("vehicles", "enabled", fallback=False):
        print("SDR (tyre-pressure sensors)")
        r, now = radio_status(db, int(time.time())), int(time.time())
        ago = lambda t: ("%d min ago" % ((now - t) // 60)) if t else "never"
        if r["state"] == "ok":
            ok(f"decoder running; last message {ago(r['last'])}, {r['total']} since it started")
        elif r["state"] == "quiet":
            note(f"decoder running since {ago(r['started'])} but has decoded nothing yet "
                 "(normal for the first minutes; a quiet area can stay silent for a long time)")
        elif r["state"] == "failed":
            bad(f"decoder is failing (exit code {r['exit_code']}, {ago(r['exit_at'])}); "
                "run: journalctl -u tripline-tpms -n 40 --no-pager")
        elif r["state"] == "stopped":
            bad("tripline-tpms is not running (no heartbeat); run: systemctl status tripline-tpms")
        else:
            bad("tripline-tpms has not started the decoder; run: systemctl status tripline-tpms")
    print("Kismet connection")
    try:
        kismet_get(cfg, "/system/status.json")
        ok(f"reachable at {cfg.get('kismet', 'url')}")
    except Exception as exc:
        bad(f"cannot reach Kismet: {exc}")
        print("        Check that kismet is running, [kismet] url/user/password, and ~/.kismet/kismet_httpd.conf.")
        return
    print("Data sources")
    try:
        srcs = kismet_get(cfg, "/datasource/all_sources.json")
        if not srcs:
            bad("no data sources configured; check /etc/kismet/kismet_site.conf")
        for src in srcs if isinstance(srcs, list) else []:
            name = src.get("kismet.datasource.name") or "?"
            iface = src.get("kismet.datasource.interface") or src.get("kismet.datasource.source_name") or "?"
            running = src.get("kismet.datasource.running")
            (ok if running else bad)(f"{name} ({iface}) {'running' if running else 'NOT running'}")
    except Exception as exc:
        note(f"could not list data sources: {exc}")
    print("Devices seen in the last hour")
    since = int(time.time()) - 3600
    try:
        devs = kismet_get(cfg, f"/devices/last-time/{since}/devices.json", fields=FIELDS)
    except Exception as exc:
        bad(f"device query failed: {exc}")
        return
    by_phy, with_rssi, with_bssid, with_probes, all_ssids = {}, 0, 0, 0, set()
    for d in devs:
        by_phy[d.get("kismet.device.base.phyname") or "?"] = by_phy.get(d.get("kismet.device.base.phyname") or "?", 0) + 1
        with_rssi += isinstance(d.get("rssi"), int) and d.get("rssi") != 0
        with_bssid += bool(d.get("bssid"))
        ss = identity.extract_ssids(d.get("probes"))
        with_probes += bool(ss)
        all_ssids.update(ss)
    print(f"  {len(devs)} devices: " + (", ".join(f"{k} {v}" for k, v in sorted(by_phy.items())) or "none"))
    if not devs:
        note("nothing heard yet; wait a minute, or check the adapters above")
    (ok if with_rssi else bad)(f"signal strength (rssi) present on {with_rssi} devices"
                               + ("" if with_rssi else " -> alert thresholds cannot work"))
    for phy_name, total in sorted(by_phy.items()):
        n = sum(1 for d in devs if (d.get("kismet.device.base.phyname") or "?") == phy_name
                and isinstance(d.get("rssi"), (int, float)) and d.get("rssi") != 0)
        (ok if n == total else note)(f"  {phy_name}: signal strength on {n} of {total}"
                                     + ("" if n == total else " (devices without a reading are listed but cannot alert)"))
    (ok if with_bssid else note)(f"associated BSSID present on {with_bssid} devices"
                                 + ("" if with_bssid else " (home_bssids has no effect until this appears; fine if no clients yet)"))
    (ok if with_probes else note)(f"probed SSIDs present on {with_probes} devices ({len(all_ssids)} distinct names)"
                                  + ("" if with_probes else " (expected on a quiet network: most modern phones send no named probes)"))
    if not any("luetooth" in k for k in by_phy):
        note("no Bluetooth devices yet; check the Bluetooth data source and `bluetoothctl list`")
    bt = next((d for d in devs if "luetooth" in (d.get("kismet.device.base.phyname") or "")), None)
    if bt:
        try:
            rec = kismet_get(cfg, "/devices/by-mac/%s/devices.json" % bt["kismet.device.base.macaddr"])
            rec = rec[0] if isinstance(rec, list) and rec else {}
            found = insight.interesting(rec).get("Bluetooth", [])
            (ok if found else note)("Bluetooth identifying fields in Kismet's record: "
                                    + (", ".join(k for k, _ in found[:8]) or "none found (open a device in the web UI and read the raw record)"))
        except Exception as exc:
            note(f"could not read a Bluetooth record: {exc}")
    if args.dump:
        sample = kismet_get(cfg, f"/devices/last-time/{since}/devices.json", since=since)
        # a mix: Bluetooth first (least understood), then Wi-Fi, so one file shows both kinds
        bts = [x for x in sample if "luetooth" in (x.get("kismet.device.base.phyname") or "")]
        wifi = [x for x in sample if x not in bts]
        picked = bts[:3] + wifi[:3]
        with open(args.dump, "w") as fh:
            json.dump(picked, fh, indent=1)
        print(f"Wrote {len(picked)} raw device records ({min(3, len(bts))} Bluetooth) to {args.dump}.")
        print("  They contain MAC addresses and names of nearby devices. Review before sharing.")


DISCOVERED = ("sightings", "devices", "probes", "counts", "alerts", "vehicles", "vehicle_pairs", "vehicle_hits",
              "presence", "motion_checks", "dismissed", "entity_members", "entities")


def reset_db(db, everything=False):
    """Forget everything the sensor has discovered and start learning again.

    Keeps your own network list (My networks, My network names) unless `everything`.
    Returns the number of rows removed.
    """
    n = 0
    tables = list(DISCOVERED) + (["networks", "home_ssids"] if everything else [])
    for t in tables:
        n += db.execute(f"DELETE FROM {t}").rowcount
    db.execute("DELETE FROM meta")
    db.commit()
    meta_set(db, "mode", "learning")
    meta_set(db, "learning_start", int(time.time()))
    _last_sighting.clear()
    _extra_cache.clear()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return n


def cmd_reset(cfg, db, args):
    if not args.yes:
        what = "everything, including My networks and My network names" if args.everything else \
            "all discovered devices, sightings, entities and alerts (My networks and SSIDs are kept)"
        print(f"This deletes {what}, and restarts the learning period.")
        if input("Type RESET to continue: ").strip() != "RESET":
            print("Cancelled.")
            return
    n = reset_db(db, args.everything)
    db.execute("VACUUM")  # give the disk space back
    print(f"Removed {n} rows. Mode is now learning.")


def cmd_status(cfg, db, args):
    now = int(time.time())
    total = db.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    static = db.execute("SELECT COUNT(*) FROM devices WHERE rand=0").fetchone()[0]
    known = db.execute("SELECT COUNT(*) FROM devices WHERE known=1").fetchone()[0]
    last = db.execute("SELECT MAX(ts) FROM sightings").fetchone()[0]
    quiet = float(meta_get(db, "quiet_until", 0))
    print(f"mode:            {meta_get(db, 'mode', 'learning')}")
    ls = meta_get(db, "learning_start")
    if ls:
        print(f"learning start:  {fmt_ts(ls)}")
    print(f"devices:         {total} total, {static} static-address, {known} known")
    print(f"random count now:{random_count(db, cfg, now)}   learned peak: "
          f"{meta_get(db, 'baseline_max', 'n/a')}")
    print(f"last sighting:   {fmt_ts(last) if last else 'none'}")
    print(f"guest/quiet:     {'until ' + fmt_ts(quiet) if quiet > now else 'off'}")


def do_arm(db):
    """End learning: mark static devices known, store the household peak, go to home mode."""
    counts = sorted(r[0] for r in db.execute("SELECT n FROM counts"))
    peak = counts[int(0.99 * (len(counts) - 1))] if counts else 0
    db.execute("UPDATE devices SET known=1 WHERE rand=0 AND COALESCE(src,'')!='unmarked'")
    db.commit()
    meta_set(db, "baseline_max", peak)
    meta_set(db, "mode", "home")
    return peak, len(counts)


def cmd_arm(cfg, db, args):
    peak, minutes = do_arm(db)
    if minutes < 60 * 24:
        print(f"WARNING: only {minutes} minutes of baseline "
              f"(recommended: 14 days). Armed anyway.")
    print(f"Armed in home mode. Learned rotating-address peak (p99): {peak}. "
          f"Static devices seen so far are now known.")


def cmd_mode(mode):
    def fn(cfg, db, args):
        meta_set(db, "mode", mode)
        print(f"mode: {mode}")
    return fn


def cmd_guest(cfg, db, args):
    if args.hours.lower() == "off":
        meta_set(db, "quiet_until", 0)
        print("guest/quiet window cleared")
        return
    until = time.time() + float(args.hours) * 3600
    meta_set(db, "quiet_until", until)
    print(f"alerts suppressed until {fmt_ts(until)} (sightings still logged)")


def cmd_known(cfg, db, args):
    mac = args.mac.lower() if args.mac else None
    if args.action == "list":
        for r in db.execute("SELECT mac,phy,manuf,label,last_seen FROM devices "
                            "WHERE known=1 AND rand=0 ORDER BY last_seen DESC"):
            print(f"{r[0]}  {r[1]:<12} {r[2] or '-':<20} {r[3] or '-':<20} {fmt_ts(r[4])}")
        return
    if not mac:
        sys.exit("MAC required")
    if args.action == "add":
        now = int(time.time())
        db.execute("INSERT INTO devices(mac,phy,rand,first_seen,last_seen,max_rssi,known,label) "
                   "VALUES(?,?,0,?,?,0,1,?) ON CONFLICT(mac) DO UPDATE SET known=1, "
                   "label=COALESCE(?, label), src=NULL",
                   (mac, "", now, now, args.label, args.label))
    else:
        db.execute("UPDATE devices SET known=0, src='unmarked' WHERE mac=?", (mac,))
    db.commit()
    print(f"{args.action}: {mac}")


def cmd_report(cfg, db, args):
    cutoff = int(time.time()) - args.hours * 3600
    rows = db.execute(
        "SELECT mac,phy,manuf,name,max_rssi,seen_count,first_seen,last_seen FROM devices "
        "WHERE known=0 AND rand=0 AND last_seen>=? ORDER BY max_rssi DESC LIMIT 50",
        (cutoff,)).fetchall()
    print(f"Unknown static-address devices, last {args.hours}h (strongest first):")
    for r in rows:
        print(f"{r[0]}  {r[1]:<12} {r[2] or '-':<18} {r[3] or '-':<16} "
              f"max {r[4]} dBm  seen {r[5]}x  {fmt_ts(r[6])} -> {fmt_ts(r[7])}")
    if not rows:
        print("  none")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="main loop")
    p.add_argument("--once", action="store_true", help="one poll cycle (testing)")
    sub.add_parser("status")
    p = sub.add_parser("doctor", help="check Kismet and the fields Tripline relies on")
    p.add_argument("--dump", metavar="FILE", help="also save 5 raw device records, for debugging")
    p = sub.add_parser("reset", help="delete all discovered data and restart learning")
    p.add_argument("--everything", action="store_true", help="also remove My networks and My network names")
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    sub.add_parser("arm", help="end learning, mark baseline, switch to home mode")
    sub.add_parser("home")
    sub.add_parser("away")
    p = sub.add_parser("guest", help="suppress alerts: guest HOURS | guest off")
    p.add_argument("hours")
    p = sub.add_parser("known", help="known add MAC [label] | del MAC | list")
    p.add_argument("action", choices=["add", "del", "list"])
    p.add_argument("mac", nargs="?")
    p.add_argument("label", nargs="?")
    p = sub.add_parser("report", help="unknown static devices, for tagging")
    p.add_argument("--hours", type=int, default=24)
    args = ap.parse_args()

    cfg = load_cfg()
    db = db_connect(cfg)
    if args.cmd == "run":
        run(cfg, db, once=args.once)
        return
    {"status": cmd_status, "arm": cmd_arm, "home": cmd_mode("home"),
     "away": cmd_mode("away"), "guest": cmd_guest, "known": cmd_known,
     "report": cmd_report, "doctor": cmd_doctor, "reset": cmd_reset}[args.cmd](cfg, db, args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
