"""Sensor map rules: where each sensor sits, when it alerts, and "A then B" sequences.

Positions are fractions (0 to 1) of the uploaded map image. Nothing here talks to Home
Assistant; ha.py records the changes and asks these functions what they mean.
"""

# default: the class rules in ha.py. armed: home and away. away: away only. never: silent.
# always: every mode, guest window and learning included (a mail delivery, for example).
SENSOR_ALERTS = ("default", "armed", "away", "never", "always")
PATH_ALERTS = ("away", "armed")
MAX_WITHIN = 3600
PATH_COOLDOWN = 300


def should_alert(setting, mode, quiet):
    """Whether a rule fires now. Guest windows and learning silence everything except "always"."""
    if setting == "always":
        return True
    if quiet:
        return False
    if setting == "armed":
        return mode in ("home", "away")
    return setting == "away" and mode == "away"


def sensor_alert(db, entity):
    row = db.execute("SELECT alert FROM map_sensors WHERE entity=?", (entity,)).fetchone()
    return row[0] if row and row[0] in SENSOR_ALERTS else "default"


def sensor_name(db, entity):
    """The name given to this sensor in the UI, or None to use Home Assistant's."""
    row = db.execute("SELECT name FROM map_sensors WHERE entity=?", (entity,)).fetchone()
    return row[0] if row else None


def offline_ok(db, entity):
    row = db.execute("SELECT offline_ok FROM map_sensors WHERE entity=?", (entity,)).fetchone()
    return bool(row and row[0])


def matching_on(db, entity):
    row = db.execute("SELECT no_match FROM map_sensors WHERE entity=?", (entity,)).fetchone()
    return not (row and row[0])


def match(db, at, window, absent, floor):
    """Unknown radios that showed up around a sensor trip at time `at`.

    A device counts if it was heard within `window` seconds either side, above
    floor(phy), and not at all in the `absent` seconds before that. Returns
    (text, strong): strong means a fixed address or an unknown tyre sensor.
    Rotating addresses are only counted, because new ones appear all the time.
    """
    start, end = at - window, at + window
    found, rotating = [], 0
    for mac, phy, manuf, rand, rssi in db.execute(
            "SELECT s.mac, d.phy, d.manuf, d.rand, MAX(s.rssi) FROM sightings s JOIN devices d ON d.mac=s.mac "
            "WHERE s.ts BETWEEN ? AND ? AND d.known=0 GROUP BY s.mac ORDER BY MAX(s.rssi) DESC",
            (start, end)).fetchall():
        if rssi < floor(phy) or db.execute("SELECT 1 FROM sightings WHERE mac=? AND ts>=? AND ts<?",
                                           (mac, start - absent, start)).fetchone():
            continue
        if rand:
            rotating += 1
            continue
        radio = "Bluetooth" if "bluetooth" in (phy or "").lower() else "Wi-Fi"
        found.append("new %s device %s (%s) at %d dBm" % (radio, mac, manuf or "unknown vendor", rssi))
    for vid, model, sensor_id in db.execute(
            "SELECT v.vid, v.model, v.sensor_id FROM vehicles v WHERE v.known=0 AND EXISTS "
            "(SELECT 1 FROM vehicle_hits h WHERE h.vid=v.vid AND h.ts BETWEEN ? AND ?)", (start, end)).fetchall():
        if not db.execute("SELECT 1 FROM vehicle_hits WHERE vid=? AND ts>=? AND ts<?",
                          (vid, start - absent, start)).fetchone():
            found.insert(0, "unknown tyre sensor %s %s" % (model, sensor_id))
    strong = bool(found)
    if len(found) > 3:
        found = found[:3] + ["%d more" % (len(found) - 3)]
    if rotating:
        found.append("%d new rotating address%s" % (rotating, "" if rotating == 1 else "es"))
    return "; ".join(found), strong


def completed_paths(db, turned_on):
    """Paths finished by sensors that just turned on.

    turned_on is {entity: timestamp}. A path matches when its first sensor turned on
    strictly before its second, no more than `within` seconds earlier. Equal timestamps
    give no direction, so they do not count.
    """
    found = []
    for pid, name, first, second, within, alert in db.execute(
            "SELECT id, name, first, second, within, alert FROM sensor_paths ORDER BY id").fetchall():
        end = turned_on.get(second)
        if end is None:
            continue
        hit = db.execute("SELECT 1 FROM sensor_events WHERE entity=? AND state='on' AND ts>=? AND ts<?",
                         (first, end - within, end)).fetchone()
        if hit:
            found.append((pid, name, first, second, alert))
    return found
