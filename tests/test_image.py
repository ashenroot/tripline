import unittest

import watcher
from tests.test_map import A, B, NOW, Base, ent

CAM = "image.gate_latest_photo"
T1, T2 = "2026-12-27T08:00:00+00:00", "2026-12-27T09:00:00+00:00"


def cam(state):
    return {"entity_id": CAM, "state": state, "attributes": {"friendly_name": "Gate"}, "last_changed": state}


class Images(Base):
    def setUp(self):
        super().setUp()
        self.st["entities"] = ["binary_sensor.*", "image.*"]
        watcher.meta_set(self.db, "mode", "away")
        self.run_at(10, T1)

    def run_at(self, offset, state):
        self.poll([ent(A, "off"), ent(B, "off"), cam(state)], NOW + offset)

    def test_first_picture_is_only_noted(self):
        self.assertEqual(self.sent, [])

    def test_new_picture_is_one_trip_dated_on_arrival(self):
        self.run_at(1000, T2)
        self.run_at(1015, T2)
        self.assertEqual(self.sent, [("Motion while away", "Gate")])
        rows = self.db.execute("SELECT ts FROM sensor_events WHERE entity=? AND state='on'", (CAM,)).fetchall()
        self.assertEqual([r[0] for r in rows], [NOW + 1000])

    def test_same_picture_after_unavailable_is_not_a_trip(self):
        self.run_at(1000, "unavailable")
        self.run_at(1015, T1)
        self.assertEqual(self.sent, [])

    def test_camera_is_listed_on_the_map(self):
        self.assertIn(CAM, [s["entity"] for s in self.c.get("/api/map").get_json()["sensors"]])

    def test_name_from_the_ui_is_used_and_survives_polling(self):
        self.c.post("/api/map/sensor", json={"entity": CAM, "name": "Front gate"}, headers={"X-Requested-With": "tripline"})
        self.c.post("/api/map/sensor", json={"entity": CAM, "zone": "Drive"}, headers={"X-Requested-With": "tripline"})
        self.run_at(1000, T2)
        self.assertEqual(self.sent, [("Motion while away", "Front gate")])
        self.c.post("/api/map/sensor", json={"entity": CAM, "name": ""}, headers={"X-Requested-With": "tripline"})
        self.run_at(1015, T2)
        row = self.db.execute("SELECT label FROM sensors WHERE entity=?", (CAM,)).fetchone()
        self.assertEqual(row[0], "Gate")


if __name__ == "__main__":
    unittest.main()
