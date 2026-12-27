#!/usr/bin/env python3
"""Home Assistant input: reads sensors (YoLink and anything else HA exposes) into Tripline.

    ha.py run         poll Home Assistant and record the entities listed in [homeassistant]
    ha.py discover    list the entities Home Assistant offers, to choose what to put in config.ini

Home Assistant is a source, not a dependency: if it stops answering, its sensors show as
unknown and the Sensors indicator turns red. Tripline's own detection keeps working.

Alerts
  always    leak, smoke, gas and carbon-monoxide sensors alert in every mode, guest window included
  away      door, window, garage, motion and occupancy sensors alert in away mode only,
            unless the Map tab says otherwise for that sensor
  sequences "A then B" rules from the Map tab, in away mode or in home and away
  freeze    temperature sensors named in freeze_entities alert at or below freeze_f
  offline   a sensor unknown for offline_minutes alerts once, so silence is not mistaken for calm
Entities that are not listed under [homeassistant] entities are never read or stored.
"""
import argparse
import fnmatch
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime

import sensormap
import watcher
from watcher import log, meta_get, meta_set, notify

UNKNOWN = ("", "unavailable", "unknown", "none")
ALWAYS = ("moisture", "smoke", "gas", "carbon_monoxide", "safety")
AWAY = ("door", "window", "garage_door", "opening", "motion", "occupancy", "vibration")
URGENT = ("smoke", "gas", "carbon_monoxide")
WORDS = {"moisture": "Water leak", "smoke": "Smoke", "gas": "Gas", "carbon_monoxide": "Carbon monoxide",
         "safety": "Safety alarm", "door": "Door open", "window": "Window open", "garage_door": "Garage door open",
         "opening": "Opening open", "motion": "Motion", "occupancy": "Occupancy", "vibration": "Vibration"}
MAX_BODY = 8_000_000
AWAY_COOLDOWN = 300  # seconds between repeat away alerts for one sensor
MATCH_GRACE = 20    # seconds for the watcher to record the last sightings
MATCH_STALE = 600


def csv(text):
    return [x.strip().lower() for x in (text or "").split(",") if x.strip()]


def settings(cfg):
    g = lambda k, d="": cfg.get("homeassistant", k, fallback=d).strip()
    freeze = g("freeze_f")
    try:
        freeze = float(freeze) if freeze else None
    except ValueError:
        freeze = None
    return {"url": g("url").rstrip("/"), "token": g("token"), "entities": csv(g("entities")),
            "poll": max(5, cfg.getint("homeassistant", "poll_seconds", fallback=15)),
            "offline": max(1, cfg.getint("homeassistant", "offline_minutes", fallback=60)) * 60,
            "always": tuple(csv(g("always_classes")) or ALWAYS),
            "away": tuple(csv(g("away_classes")) or AWAY),
            "freeze_f": freeze, "freeze_entities": csv(g("freeze_entities")),
            "match": max(0, cfg.getint("homeassistant", "correlate_seconds", fallback=120)),
            "absent": max(1, cfg.getint("homeassistant", "absent_minutes", fallback=60)) * 60}


def api_get(st, path):
    """GET a Home Assistant REST path and return the decoded JSON. Raises with a short reason."""
    if not st["url"].startswith(("http://", "https://")):
        raise ValueError("[homeassistant] url must start with http:// or https://")
    if not st["token"]:
        raise ValueError("[homeassistant] token is empty")
    req = urllib.request.Request(st["url"] + path, headers={"Authorization": "Bearer " + st["token"]})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        hint = " (check the token)" if exc.code == 401 else ""
        raise RuntimeError(f"HTTP {exc.code}{hint}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(str(exc.reason)[:120]) from None
    if len(body) > MAX_BODY:
        raise RuntimeError("response too large")
    data = json.loads(body)
    if not isinstance(data, list):
        raise RuntimeError("unexpected response")
    return data


def selected(states, patterns):
    """The entries of a /api/states list whose entity_id matches one of the allowlist patterns."""
    out = []
    for s in states:
        eid = str(s.get("entity_id", "")).lower()
        if eid and any(fnmatch.fnmatchcase(eid, p) for p in patterns):
            out.append(s)
    return out


def norm_state(value):
    v = str(value if value is not None else "").strip().lower()
    return "unknown" if v in UNKNOWN else v[:64]


def label_of(s):
    attrs = s.get("attributes") or {}
    text = "".join(c for c in str(attrs.get("friendly_name") or s.get("entity_id")) if c.isprintable())
    return text.strip()[:60]


def number(state, attrs):
    """A numeric state in the unit it was reported in, as (value, unit) or None."""
    try:
        return float(state), str((attrs or {}).get("unit_of_measurement") or "")
    except ValueError:
        return None


def to_f(value, unit):
    return value * 9 / 5 + 32 if unit.upper().replace("°", "") == "C" else value


def changed_at(s, now):
    """When Home Assistant says the state changed, so two changes in one poll keep their order."""
    try:
        ts = datetime.fromisoformat(str(s.get("last_changed")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return now
    return int(ts) if now - 3600 <= ts <= now + 30 else now   # small clock skew is fine


def as_pulse(db, eid, s):
    """Turn an image entity into an on/off sensor.

    Its state is the time of the latest picture, so it reads "on" for the one poll
    where that time changes. The last time is kept in meta, so going unavailable and
    coming back with the same picture is not a trip. The first one seen is only noted.
    Home Assistant's own times are dropped: the trip is dated when it reaches us.
    """
    stamp = str(s.get("state"))
    if stamp in ("unknown", "unavailable", "None", ""):
        return dict(s, last_changed=None)
    last = meta_get(db, "img:" + eid)
    db.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", ("img:" + eid, stamp))
    attrs = dict(s.get("attributes") or {}, device_class="motion")
    return dict(s, state="on" if last not in (None, stamp) else "off", attributes=attrs, last_changed=None)


def check_matches(cfg, db, st, now, mode, quiet, alerted, alert):
    """Finish the trips whose window has passed; alert if a fixed-address device or vehicle showed up."""
    def floor(phy):
        return cfg.getint("detect", "bt_rssi" if watcher.is_bt(phy) else "wifi_rssi")

    for row_id, at, eid, due in db.execute(
            "SELECT rowid, ts, entity, due FROM motion_checks WHERE result IS NULL AND due<=?", (now,)).fetchall():
        text, strong = "", False
        if now - due <= MATCH_STALE:   # too old to be worth an alert after an outage
            text, strong = sensormap.match(db, at, st["match"], st["absent"], floor)
        db.execute("UPDATE motion_checks SET result=?, strong=? WHERE rowid=?", (text, int(strong), row_id))
        sensor = db.execute("SELECT label, kind FROM sensors WHERE entity=?", (eid,)).fetchone()
        if not strong or not sensor:
            continue
        setting = sensormap.sensor_alert(db, eid)
        if setting == "default":
            setting = "away" if sensor[1] in st["away"] else "never"
        if sensormap.should_alert(setting, mode, quiet) and now - alerted.get("match:" + eid, 0) > AWAY_COOLDOWN:
            alerted["match:" + eid] = now
            alert(WORDS.get(sensor[1], "Activity") + " with a new device", "%s, plus %s" % (sensor[0], text),
                  "high", "satellite")


def process(cfg, db, st, states, now, alerted):
    """Store one successful poll and send alerts. Returns the list of alert titles sent."""
    mode = meta_get(db, "mode", "learning")
    quiet = now < float(meta_get(db, "quiet_until", 0) or 0)
    sent = []

    def alert(title, label, priority, tags):
        notify(cfg, db, title, label, priority, tags)
        sent.append(title)

    seen, turned_on = set(), {}
    for s in selected(states, st["entities"]):
        eid = str(s["entity_id"]).lower()
        seen.add(eid)
        if eid.startswith("image."):
            s = as_pulse(db, eid, s)
        attrs = s.get("attributes") or {}
        kind = str(attrs.get("device_class") or eid.split(".")[0])[:40]
        state, label = norm_state(s.get("state")), sensormap.sensor_name(db, eid) or label_of(s)
        num = number(state, attrs) if eid.startswith("sensor.") else None
        unit = str(attrs.get("unit_of_measurement") or "")[:12]
        row = db.execute("SELECT state, flags, bad_since FROM sensors WHERE entity=?", (eid,)).fetchone()
        prev, flags, bad = (row[0], set(filter(None, (row[1] or "").split(","))), row[2]) if row else (None, set(), None)

        if state == "unknown":
            bad = bad or now
            if now - bad >= st["offline"] and "offline" not in flags and not sensormap.offline_ok(db, eid):
                flags.add("offline")
                alert("Sensor offline", f"{label} has not reported for {(now - bad) // 60} min", "default", "warning")
        else:
            bad = None
            flags.discard("offline")

        changed = prev is None or state != prev
        if changed and prev is not None and num is None:
            at = changed_at(s, now)
            db.execute("INSERT INTO sensor_events(ts,entity,state,prev) VALUES(?,?,?,?)", (at, eid, state, prev))
            if state == "on" and prev in ("off", "unknown"):   # a sleeping sensor can wake straight to "on"
                turned_on[eid] = at

        if state == "on" and (changed or prev is None):
            if kind in st["always"]:   # safety sensors cannot be silenced from the map
                alert(WORDS.get(kind, "Alarm"), label, "urgent" if kind in URGENT else "high", "rotating_light")
            else:
                setting = sensormap.sensor_alert(db, eid)
                if setting == "default":
                    setting = "away" if kind in st["away"] else "never"
                due = sensormap.should_alert(setting, mode, quiet)
                # Look for new radios around this trip once the window after it has passed.
                if (due and eid in turned_on and st["match"] and mode != "learning" and not quiet
                        and sensormap.matching_on(db, eid) and not db.execute(
                        "SELECT 1 FROM motion_checks WHERE entity=? AND result IS NULL", (eid,)).fetchone()):
                    at = turned_on[eid]
                    db.execute("INSERT INTO motion_checks(ts,entity,due) VALUES(?,?,?)",
                               (at, eid, at + st["match"] + MATCH_GRACE))
                if due and now - alerted.get(eid, 0) > AWAY_COOLDOWN:
                    alerted[eid] = now
                    suffix = " while away" if mode == "away" else ""
                    alert(WORDS.get(kind, "Activity") + suffix, label, "high", "door")

        if num is not None and st["freeze_f"] is not None and kind == "temperature" \
                and any(fnmatch.fnmatchcase(eid, p) for p in st["freeze_entities"]):
            f = to_f(*num)
            if f <= st["freeze_f"] and "freeze" not in flags:
                flags.add("freeze")
                alert("Freezing temperature", f"{label}: {f:.0f}°F", "high", "snowflake")
            elif f >= st["freeze_f"] + 3:
                flags.discard("freeze")

        db.execute(
            "INSERT INTO sensors(entity,label,kind,state,unit,changed,seen,bad_since,flags) VALUES(?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(entity) DO UPDATE SET label=excluded.label, kind=excluded.kind, state=excluded.state, "
            "unit=excluded.unit, changed=CASE WHEN sensors.state=excluded.state THEN sensors.changed ELSE excluded.changed END, "
            "seen=excluded.seen, bad_since=excluded.bad_since, flags=excluded.flags",
            (eid, label, kind, state, unit, now, now, bad, ",".join(sorted(flags))))

    # Sequences are checked after the loop, once every change from this poll is recorded.
    for pid, name, first, second, setting in sensormap.completed_paths(db, turned_on):
        key = "path:%d" % pid
        if sensormap.should_alert(setting, mode, quiet) and now - alerted.get(key, 0) > sensormap.PATH_COOLDOWN:
            alerted[key] = now
            names = dict(db.execute("SELECT entity, label FROM sensors WHERE entity IN (?,?)", (first, second)))
            alert(name, "%s, then %s" % (names.get(first, first), names.get(second, second)), "high", "footprints")

    check_matches(cfg, db, st, now, mode, quiet, alerted, alert)

    # An entity that vanished from Home Assistant (or from the allowlist) is unknown, not "as it was".
    for eid, label, state, bad, flags in db.execute(
            "SELECT entity, label, state, bad_since, flags FROM sensors").fetchall():
        if eid in seen:
            continue
        if not any(fnmatch.fnmatchcase(eid, p) for p in st["entities"]):
            db.execute("DELETE FROM sensors WHERE entity=?", (eid,))
        elif state != "unknown":
            db.execute("UPDATE sensors SET state='unknown', bad_since=?, changed=? WHERE entity=?", (now, now, eid))
    db.commit()
    return sent


def run(cfg, db, once=False):
    st = settings(cfg)
    if not st["url"] or not st["token"]:
        sys.exit("Set [homeassistant] url and token in config.ini first (see README, Home Assistant sensors).")
    alerted, fail_since = {}, None
    while True:
        now = int(time.time())
        try:
            states = api_get(st, "/api/states")
        except Exception as exc:
            msg = str(exc)[:200]
            if fail_since is None:
                log(f"Home Assistant poll failed: {msg}")
            fail_since = fail_since or now
            meta_set(db, "ha_fail", "%d|%s" % (fail_since, msg))
            if now - fail_since > 600 and now - alerted.get("down", 0) > 3600:
                alerted["down"] = now
                notify(cfg, db, "Home Assistant unreachable", "Sensor states are unknown", "high", "warning")
        else:
            if fail_since is not None:
                log("Home Assistant reachable again")
            fail_since = None
            db.execute("DELETE FROM meta WHERE k='ha_fail'")
            process(cfg, db, st, states, now, alerted)
            meta_set(db, "ha_ok", now)
        if once:
            return
        time.sleep(st["poll"])


def cmd_discover(cfg, args):
    st = settings(cfg)
    want = (args.match or "").lower()
    rows = []
    for s in api_get(st, "/api/states"):
        eid = str(s.get("entity_id", ""))
        if eid.split(".")[0] not in ("binary_sensor", "sensor", "lock", "cover", "switch", "image"):
            continue
        attrs = s.get("attributes") or {}
        text = f"{eid} {attrs.get('friendly_name', '')}".lower()
        if want in text:
            rows.append((eid, str(s.get("state")), str(attrs.get("device_class") or "-"), label_of(s)))
    for r in sorted(rows):
        print("%-48s %-12s %-16s %s" % r)
    print(f"\n{len(rows)} entities. Put the ones you want, or patterns such as binary_sensor.yolink_*, "
          "in [homeassistant] entities.")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="poll Home Assistant")
    p.add_argument("--once", action="store_true", help="one poll (testing)")
    p = sub.add_parser("discover", help="list entities Home Assistant offers")
    p.add_argument("match", nargs="?", help="only entities whose id or name contains this text")
    args = ap.parse_args()
    cfg = watcher.load_cfg()
    if args.cmd == "run":
        run(cfg, watcher.db_connect(cfg), once=args.once)
    else:
        try:
            cmd_discover(cfg, args)
        except Exception as exc:
            sys.exit(f"Could not read Home Assistant: {exc}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
