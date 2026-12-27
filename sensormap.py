"""Sensor map rules: where each sensor sits, when it alerts, and "A then B" sequences.

Positions are fractions (0 to 1) of the uploaded map image. Nothing here talks to Home
Assistant; ha.py records the changes and asks these functions what they mean.
"""

# default: the class rules in ha.py. armed: home and away. away: away only. never: silent.
SENSOR_ALERTS = ("default", "armed", "away", "never")
PATH_ALERTS = ("away", "armed")
MAX_WITHIN = 3600
PATH_COOLDOWN = 300


def should_alert(setting, mode, quiet):
    """Whether an "armed", "away" or "never" rule fires now. Guest windows and learning are silent."""
    if quiet:
        return False
    if setting == "armed":
        return mode in ("home", "away")
    return setting == "away" and mode == "away"


def sensor_alert(db, entity):
    row = db.execute("SELECT alert FROM map_sensors WHERE entity=?", (entity,)).fetchone()
    return row[0] if row and row[0] in SENSOR_ALERTS else "default"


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
