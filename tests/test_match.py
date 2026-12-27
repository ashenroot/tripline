import unittest

import watcher
from tests.test_map import A, B, NOW, Base, ent

MAC = "00:11:22:33:44:55"


class Match(Base):
    def setUp(self):
        super().setUp()
        watcher.meta_set(self.db, "mode", "away")

    def heard(self, ts, mac=MAC, rand=0, known=0, rssi=-60):
        self.db.execute("INSERT OR IGNORE INTO devices(mac,phy,manuf,rand,known) VALUES(?,?,?,?,?)",
                        (mac, "IEEE802.11", "Acme", rand, known))
        self.db.execute("INSERT INTO sightings VALUES(?,?,?,?,?)", (ts, mac, "IEEE802.11", rssi, rand))
        self.db.commit()

    def trip(self):
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 10)
        self.sent.clear()
        self.poll([ent(A, "off"), ent(B, "off")], NOW + 160)

    def result(self):
        return self.db.execute("SELECT result,strong FROM motion_checks").fetchone()

    def test_new_fixed_device_sends_a_second_alert(self):
        self.heard(NOW + 40)
        self.trip()
        self.assertEqual(self.sent, [("Motion with a new device",
                                      "outer, plus new Wi-Fi device %s (Acme) at -60 dBm" % MAC)])

    def test_nothing_before_the_window_has_passed(self):
        self.heard(NOW + 20)
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 10)
        self.poll([ent(A, "off"), ent(B, "off")], NOW + 100)
        self.assertEqual(len(self.sent), 1)

    def test_recently_heard_known_and_weak_signals_do_not_count(self):
        self.heard(NOW - 600)
        self.heard(NOW + 40)
        self.heard(NOW + 40, mac="00:11:22:33:44:66", known=1)
        self.heard(NOW + 40, mac="00:11:22:33:44:77", rssi=-95)
        self.trip()
        self.assertEqual((self.sent, self.result()), ([], ("", 0)))

    def test_rotating_address_is_listed_but_does_not_alert(self):
        self.heard(NOW + 40, mac="4c:00:00:00:00:01", rand=1)
        self.trip()
        self.assertEqual((self.sent, self.result()), ([], ("1 new rotating address", 0)))
        self.assertEqual(len(self.c.get("/api/map").get_json()["matches"]), 0)   # NOW is long past

    def test_learning_mode_queues_no_check(self):
        watcher.meta_set(self.db, "mode", "learning")
        self.trip()
        self.assertIsNone(self.result())


class SensorOptions(Base):
    def test_matching_can_be_switched_off_per_sensor(self):
        watcher.meta_set(self.db, "mode", "away")
        self.post("/api/map/sensor", entity=A, no_match=True)
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 10)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM motion_checks").fetchone()[0], 0)

    def test_waking_from_offline_straight_to_on_is_a_trip(self):
        watcher.meta_set(self.db, "mode", "away")
        self.poll([ent(A, "unavailable"), ent(B, "off")], NOW + 10)
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 20)
        self.assertEqual(self.db.execute("SELECT entity FROM motion_checks").fetchall(), [(A,)])

    def test_every_mode_alerts_while_learning(self):
        watcher.meta_set(self.db, "mode", "learning")
        self.post("/api/map/sensor", entity=A, alert="always")
        self.poll([ent(A, "on"), ent(B, "off")], NOW + 10)
        self.assertEqual(self.sent, [("Motion", "outer")])

    def test_offline_is_normal_silences_alert_and_health(self):
        self.post("/api/map/sensor", entity=A, offline_ok=True)
        for t in (10, 4000):
            self.poll([ent(A, "unavailable"), ent(B, "off")], NOW + t)
        self.assertEqual(self.sent, [])
        watcher.meta_set(self.db, "ha_ok", NOW + 4000)
        h = {c["id"]: c for c in watcher.component_health(self.cfg, self.db, NOW + 4001)}
        self.assertEqual(h["ha"]["state"], "ok")


if __name__ == "__main__":
    unittest.main()
