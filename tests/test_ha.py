import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import ha
import watcher
import web
from tests.helpers import make_cfg, tmpdir

NOW = 100000


def ent(eid, state, cls=None, name=None, unit=None):
    a = {"friendly_name": name or eid}
    if cls:
        a["device_class"] = cls
    if unit:
        a["unit_of_measurement"] = unit
    return {"entity_id": eid, "state": state, "attributes": a}


def ha_server(states, status=200):
    seen = []

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            body = json.dumps(states).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tmpdir()
        self.cfg = make_cfg(self.t.name, homeassistant={
            "url": "http://127.0.0.1:1", "token": "tok", "entities": "binary_sensor.yo_*, sensor.temp_*",
            "freeze_entities": "sensor.temp_garage", "freeze_f": "34", "offline_minutes": "60"})
        self.db = watcher.db_connect(self.cfg)
        self.st = ha.settings(self.cfg)
        self.alerted = {}
        self.sent = []
        self._notify = ha.notify
        ha.notify = lambda cfg, db, title, msg, prio="default", tags="": self.sent.append((title, msg, prio))
        watcher.meta_set(self.db, "mode", "home")

    def tearDown(self):
        ha.notify = self._notify
        self.db.close()
        self.t.cleanup()

    def poll(self, states, now=NOW):
        return ha.process(self.cfg, self.db, self.st, states, now, self.alerted)

    def row(self, eid):
        return self.db.execute("SELECT state,flags FROM sensors WHERE entity=?", (eid,)).fetchone()


class Select(Base):
    def test_only_allowlisted_entities_are_stored(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door"), ent("binary_sensor.other", "on", "door"),
                   ent("light.kitchen", "on")])
        self.assertEqual([r[0] for r in self.db.execute("SELECT entity FROM sensors")], ["binary_sensor.yo_door"])

    def test_no_allowlist_reads_nothing(self):
        self.st["entities"] = []
        self.poll([ent("binary_sensor.yo_door", "on", "door")])
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM sensors").fetchone()[0], 0)


class Alerts(Base):
    def test_leak_alerts_in_any_mode_even_in_guest_window(self):
        watcher.meta_set(self.db, "mode", "learning")
        watcher.meta_set(self.db, "quiet_until", NOW + 3600)
        self.poll([ent("binary_sensor.yo_leak", "off", "moisture", "Basement leak")])
        self.assertEqual(self.sent, [])
        self.poll([ent("binary_sensor.yo_leak", "on", "moisture", "Basement leak")], NOW + 10)
        self.assertEqual(self.sent, [("Water leak", "Basement leak", "high")])

    def test_leak_already_on_at_first_sight_alerts(self):
        self.poll([ent("binary_sensor.yo_leak", "on", "moisture", "Sump")])
        self.assertEqual(self.sent[0][0], "Water leak")

    def test_smoke_is_urgent(self):
        self.poll([ent("binary_sensor.yo_smoke", "off", "smoke")])
        self.poll([ent("binary_sensor.yo_smoke", "on", "smoke")], NOW + 5)
        self.assertEqual(self.sent[0][2], "urgent")

    def test_door_alerts_only_when_away(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door", "Back door")])
        self.poll([ent("binary_sensor.yo_door", "on", "door", "Back door")], NOW + 10)
        self.assertEqual(self.sent, [])
        watcher.meta_set(self.db, "mode", "away")
        self.poll([ent("binary_sensor.yo_door", "off", "door", "Back door")], NOW + 20)
        self.poll([ent("binary_sensor.yo_door", "on", "door", "Back door")], NOW + 30)
        self.assertEqual(self.sent, [("Door open while away", "Back door", "high")])

    def test_away_alert_respects_guest_window_and_cooldown(self):
        watcher.meta_set(self.db, "mode", "away")
        self.poll([ent("binary_sensor.yo_m", "off", "motion")])
        watcher.meta_set(self.db, "quiet_until", NOW + 100)
        self.poll([ent("binary_sensor.yo_m", "on", "motion")], NOW + 10)
        self.assertEqual(self.sent, [])
        watcher.meta_set(self.db, "quiet_until", 0)
        self.poll([ent("binary_sensor.yo_m", "off", "motion")], NOW + 20)
        self.poll([ent("binary_sensor.yo_m", "on", "motion")], NOW + 30)
        self.poll([ent("binary_sensor.yo_m", "off", "motion")], NOW + 40)
        self.poll([ent("binary_sensor.yo_m", "on", "motion")], NOW + 50)  # inside the cooldown
        self.assertEqual(len(self.sent), 1)

    def test_a_held_open_door_alerts_once(self):
        watcher.meta_set(self.db, "mode", "away")
        self.poll([ent("binary_sensor.yo_door", "off", "door")])
        for i in range(1, 6):
            self.poll([ent("binary_sensor.yo_door", "on", "door")], NOW + i * 400)
        self.assertEqual(len(self.sent), 1)

    def test_freeze_alerts_once_converts_celsius_and_rearms(self):
        self.poll([ent("sensor.temp_garage", "5.0", "temperature", "Garage", "°C")])
        self.assertEqual(self.sent, [])
        self.poll([ent("sensor.temp_garage", "0.5", "temperature", "Garage", "°C")], NOW + 60)
        self.poll([ent("sensor.temp_garage", "0.0", "temperature", "Garage", "°C")], NOW + 120)
        self.assertEqual([s[0] for s in self.sent], ["Freezing temperature"])
        self.poll([ent("sensor.temp_garage", "8.0", "temperature", "Garage", "°C")], NOW + 180)
        self.poll([ent("sensor.temp_garage", "-1.0", "temperature", "Garage", "°C")], NOW + 240)
        self.assertEqual(len(self.sent), 2)

    def test_temperature_outside_freeze_entities_never_alerts(self):
        self.poll([ent("sensor.temp_porch", "-10", "temperature", "Porch", "°F")])
        self.assertEqual(self.sent, [])


class Offline(Base):
    def test_unavailable_becomes_unknown_then_alerts_once_after_the_limit(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door", "Gate")])
        self.poll([ent("binary_sensor.yo_door", "unavailable", "door", "Gate")], NOW + 10)
        self.assertEqual(self.row("binary_sensor.yo_door")[0], "unknown")
        self.poll([ent("binary_sensor.yo_door", "unavailable", "door", "Gate")], NOW + 10 + 1800)
        self.assertEqual(self.sent, [])
        self.poll([ent("binary_sensor.yo_door", "unavailable", "door", "Gate")], NOW + 10 + 3700)
        self.poll([ent("binary_sensor.yo_door", "unavailable", "door", "Gate")], NOW + 10 + 7300)
        self.assertEqual([s[0] for s in self.sent], ["Sensor offline"])
        self.poll([ent("binary_sensor.yo_door", "off", "door", "Gate")], NOW + 8000)
        self.assertEqual(self.row("binary_sensor.yo_door"), ("off", ""))

    def test_entity_missing_from_home_assistant_is_unknown(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door")])
        self.poll([], NOW + 10)
        self.assertEqual(self.row("binary_sensor.yo_door")[0], "unknown")

    def test_entity_removed_from_allowlist_is_forgotten(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door")])
        self.st["entities"] = ["binary_sensor.yo_other"]
        self.poll([], NOW + 10)
        self.assertIsNone(self.row("binary_sensor.yo_door"))

    def test_changes_are_logged_but_numeric_readings_are_not(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door"), ent("sensor.temp_a", "20", "temperature", unit="°C")])
        self.poll([ent("binary_sensor.yo_door", "on", "door"), ent("sensor.temp_a", "21", "temperature", unit="°C")], NOW + 5)
        ev = self.db.execute("SELECT entity,state,prev FROM sensor_events").fetchall()
        self.assertEqual(ev, [("binary_sensor.yo_door", "on", "off")])


class Fetch(Base):
    def test_fetch_sends_bearer_token_and_returns_states(self):
        srv, seen = ha_server([ent("binary_sensor.yo_door", "off")])
        self.st["url"] = "http://127.0.0.1:%d" % srv.server_port
        self.assertEqual(len(ha.api_get(self.st, "/api/states")), 1)
        self.assertEqual(seen, [("/api/states", "Bearer tok")])
        srv.shutdown(); srv.server_close()

    def test_bad_token_error_hints_and_hides_token(self):
        srv, _ = ha_server({}, status=401)
        self.st["url"] = "http://127.0.0.1:%d" % srv.server_port
        with self.assertRaises(RuntimeError) as cm:
            ha.api_get(self.st, "/api/states")
        self.assertIn("401", str(cm.exception))
        self.assertNotIn("tok", str(cm.exception).replace("token", ""))
        srv.shutdown(); srv.server_close()

    def test_rejects_odd_url_scheme_and_empty_token(self):
        self.st["url"] = "file:///etc/passwd"
        with self.assertRaises(ValueError):
            ha.api_get(self.st, "/api/states")
        self.st.update(url="http://127.0.0.1:1", token="")
        with self.assertRaises(ValueError):
            ha.api_get(self.st, "/api/states")


class RunAndHealth(Base):
    def test_run_once_records_heartbeat_and_health_goes_ok(self):
        srv, _ = ha_server([ent("binary_sensor.yo_door", "off", "door", "Gate")])
        self.cfg.set("homeassistant", "url", "http://127.0.0.1:%d" % srv.server_port)
        with open(watcher.CFG_PATH, "w") as fh:
            self.cfg.write(fh)
        ha.run(watcher.load_cfg(), self.db, once=True)
        srv.shutdown(); srv.server_close()
        h = {c["id"]: c for c in watcher.component_health(watcher.load_cfg(), self.db, int(__import__("time").time()))}
        self.assertEqual(h["ha"]["state"], "ok")

    def test_unreachable_home_assistant_is_bad_and_states_read_unknown(self):
        self.poll([ent("binary_sensor.yo_door", "off", "door", "Gate")])
        ha.run(self.cfg, self.db, once=True)  # port 1 refuses the connection
        self.assertIn("ha_fail", [r[0] for r in self.db.execute("SELECT k FROM meta")])
        h = {c["id"]: c for c in watcher.component_health(self.cfg, self.db, int(__import__("time").time()))}
        self.assertEqual(h["ha"]["state"], "bad")
        web.app.config["TESTING"] = True
        web._cfg = self.cfg
        j = web.app.test_client().get("/api/sensors").get_json()
        self.assertFalse(j["reachable"])
        self.assertEqual([s["state"] for s in j["sensors"]], ["unknown"])

    def test_unknown_sensor_makes_health_warn_and_no_url_hides_row(self):
        self.poll([ent("binary_sensor.yo_door", "unavailable", "door", "Gate")])
        watcher.meta_set(self.db, "ha_ok", NOW)
        h = {c["id"]: c for c in watcher.component_health(self.cfg, self.db, NOW + 5)}
        self.assertEqual(h["ha"]["state"], "warn")
        self.cfg.set("homeassistant", "url", "")
        self.assertNotIn("ha", {c["id"] for c in watcher.component_health(self.cfg, self.db, NOW + 5)})

    def test_stale_heartbeat_is_bad(self):
        watcher.meta_set(self.db, "ha_ok", NOW - 1000)
        h = {c["id"]: c for c in watcher.component_health(self.cfg, self.db, NOW)}
        self.assertEqual(h["ha"]["state"], "bad")


if __name__ == "__main__":
    unittest.main()
