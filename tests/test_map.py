import unittest
from datetime import datetime, timezone

import ha
import watcher
import web
from tests.helpers import make_cfg, tmpdir

NOW = 100000
A, B = "binary_sensor.outer", "binary_sensor.inner"
PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 20
HDR = {"X-Requested-With": "tripline"}


def ent(eid, state, cls="motion", at=None):
    e = {"entity_id": eid, "state": state, "attributes": {"friendly_name": eid.split(".")[1], "device_class": cls}}
    if at is not None:
        e["last_changed"] = datetime.fromtimestamp(at, timezone.utc).isoformat()
    return e


class Base(unittest.TestCase):
    def setUp(self):
        self.t = tmpdir()
        self.cfg = make_cfg(self.t.name, homeassistant={"url": "http://127.0.0.1:1", "token": "tok",
                                                        "entities": "binary_sensor.*"})
        self.db = watcher.db_connect(self.cfg)
        self.st, self.alerted, self.sent = ha.settings(self.cfg), {}, []
        self._notify = ha.notify
        ha.notify = lambda cfg, db, title, msg, prio="default", tags="": self.sent.append((title, msg))
        web.app.config["TESTING"] = True
        web._cfg = self.cfg
        web._cache.clear()
        self.c = web.app.test_client()
        watcher.meta_set(self.db, "mode", "home")
        self.poll([ent(A, "off"), ent(B, "off")])

    def tearDown(self):
        ha.notify = self._notify
        self.db.close()
        self.t.cleanup()

    def poll(self, states, now=NOW):
        ha.process(self.cfg, self.db, self.st, states, now, self.alerted)

    def post(self, path, **data):
        return self.c.post(path, json=data, headers=HDR)


class SensorRules(Base):
    def trip(self, mode, setting, cls="motion"):
        watcher.meta_set(self.db, "mode", mode)
        self.assertEqual(self.post("/api/map/sensor", entity=A, alert=setting).status_code, 200)
        self.poll([ent(A, "on", cls), ent(B, "off")], NOW + 10)
        return self.sent

    def test_armed_alerts_at_home(self):
        self.assertEqual(self.trip("home", "armed"), [("Motion", "outer")])

    def test_default_is_silent_at_home(self):
        self.assertEqual(self.trip("home", "default"), [])

    def test_never_silences_away(self):
        self.assertEqual(self.trip("away", "never"), [])

    def test_learning_is_silent(self):
        self.assertEqual(self.trip("learning", "armed"), [])

    def test_never_cannot_silence_smoke(self):
        self.assertEqual(self.trip("away", "never", "smoke"), [("Smoke", "outer")])

    def test_zone_applies_to_every_sensor_in_it(self):
        for e in (A, B):
            self.post("/api/map/sensor", entity=e, zone="drive")
        self.assertEqual(self.post("/api/map/zone", zone="drive", alert="armed").get_json()["count"], 2)


class Paths(Base):
    def setUp(self):
        super().setUp()
        r = self.post("/api/map/path", name="Arriving", first=A, second=B, within=60, alert="armed")
        self.assertEqual(r.status_code, 200)

    def test_in_order_alerts(self):
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 10)
        self.poll([ent(A, "on"), ent(B, "on")], NOW + 40)
        self.assertEqual(self.sent, [("Arriving", "outer, then inner")])

    def test_reverse_order_is_silent(self):
        self.poll([ent(A, "off"), ent(B, "on")], NOW + 10)
        self.poll([ent(A, "on"), ent(B, "on")], NOW + 40)
        self.assertEqual(self.sent, [])

    def test_too_slow_is_silent(self):
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 10)
        self.poll([ent(A, "off"), ent(B, "on")], NOW + 200)
        self.assertEqual(self.sent, [])

    def test_both_in_one_poll_use_change_times_whatever_the_list_order(self):
        self.poll([ent(B, "on", at=NOW + 12), ent(A, "on", at=NOW + 5)], NOW + 15)
        self.assertEqual(len(self.sent), 1)

    def test_same_instant_has_no_direction(self):
        self.poll([ent(A, "on"), ent(B, "on")], NOW + 10)
        self.assertEqual(self.sent, [])

    def test_bad_input_and_delete(self):
        self.assertEqual(self.post("/api/map/path", name="x", first=A, second=A).status_code, 400)
        self.assertEqual(self.post("/api/map/path", name="x", first=A, second=B, within=0).status_code, 400)
        pid = self.c.get("/api/map").get_json()["paths"][0]["id"]
        self.post("/api/map/path/delete", id=pid)
        self.assertEqual(self.c.get("/api/map").get_json()["paths"], [])


class MapApi(Base):
    def test_position_is_kept_when_alert_changes_and_can_be_cleared(self):
        self.post("/api/map/sensor", entity=A, x=0.25, y=0.5)
        self.post("/api/map/sensor", entity=A, alert="away")
        s = [s for s in self.c.get("/api/map").get_json()["sensors"] if s["entity"] == A][0]
        self.assertEqual((s["x"], s["y"], s["alert"]), (0.25, 0.5, "away"))
        self.assertEqual(self.post("/api/map/sensor", entity=A, x=None, y=None).status_code, 200)
        self.assertEqual(self.post("/api/map/sensor", entity=A, x=2, y=0).status_code, 400)
        self.assertEqual(self.post("/api/map/sensor", entity="binary_sensor.nope", x=0, y=0).status_code, 404)

    def test_image_accepts_png_only_by_content(self):
        self.assertEqual(self.c.get("/api/map/image").status_code, 404)
        bad = self.c.post("/api/map/image", data=b"<svg onload=alert(1)>", headers=HDR, content_type="image/png")
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self.c.post("/api/map/image", data=PNG, headers=HDR).status_code, 200)
        r = self.c.get("/api/map/image")
        self.assertEqual((r.mimetype, r.data), ("image/png", PNG))

    def test_post_without_header_is_refused(self):
        self.assertEqual(self.c.post("/api/map/image", data=PNG).status_code, 403)


if __name__ == "__main__":
    unittest.main()
