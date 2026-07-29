import os, io, json, time, tempfile, shutil, unittest
from honeyfile import decoys, watcher, analyst, alerts


class TestDecoys(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_plant_creates_files_and_manifest(self):
        state = decoys.default_state_path(self.d)
        manifest = decoys.plant(self.d, state_path=state)
        self.assertEqual(len(manifest), len(decoys.list_templates()))
        for entry in manifest:
            self.assertTrue(os.path.exists(entry["path"]))
            self.assertIn("sha256", entry)
        self.assertTrue(os.path.exists(state))
        self.assertEqual(len(decoys.load_manifest(state)), len(manifest))

    def test_plant_specific_types(self):
        m = decoys.plant(self.d, names=[".env", "id_rsa"])
        self.assertEqual({os.path.basename(x["path"]) for x in m}, {".env", "id_rsa"})

    def test_unknown_template_raises(self):
        with self.assertRaises(ValueError):
            decoys.plant(self.d, names=["not_a_real_template"])

    def test_decoys_are_nonempty_and_look_realistic(self):
        decoys.plant(self.d, names=[".env"])
        with open(os.path.join(self.d, ".env")) as f:
            content = f.read()
        self.assertIn("AWS_SECRET_ACCESS_KEY", content)  # realistic bait
        self.assertGreater(len(content), 50)


class TestWatcher(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.manifest = decoys.plant(self.d, names=[".env", "id_rsa", "customers.csv"])
    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_no_change_no_event(self):
        self.assertEqual(watcher.scan(self.manifest), [])

    def test_modification_detected(self):
        p = self.manifest[0]["path"]
        with open(p, "a") as f:
            f.write("EXTRA_STOLEN_LINE=1\n")
        events = watcher.scan(self.manifest)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["type"], "modified")

    def test_deletion_detected(self):
        os.remove(self.manifest[1]["path"])
        events = watcher.scan(self.manifest)
        self.assertEqual(events[0]["type"], "deleted")

    def test_replacement_detected(self):
        p = self.manifest[2]["path"]
        os.remove(p)
        with open(p, "w") as f:
            f.write("id,name\n1,x\n")   # recreated -> new inode
        events = watcher.scan(self.manifest)
        self.assertEqual(events[0]["type"], "replaced")


class TestAnalyst(unittest.TestCase):
    def test_rule_report_has_severity_and_actions(self):
        r = analyst.analyze({"type": "modified", "path": "/srv/.env", "detail": "x"})
        self.assertEqual(r["severity"], "HIGH")
        self.assertTrue(r["recommended_actions"])
        self.assertEqual(r["source"], "rule-based")

    def test_touched_is_medium(self):
        r = analyst.analyze({"type": "touched", "path": "/srv/.env"})
        self.assertEqual(r["severity"], "MEDIUM")

    def test_format_text_is_readable(self):
        r = analyst.analyze({"type": "deleted", "path": "/srv/id_rsa"})
        txt = analyst.format_text(r)
        self.assertIn("HIGH", txt)
        self.assertIn("What to do now", txt)

    def test_llm_failure_falls_back_gracefully(self):
        # unreachable endpoint -> must not raise, must return rule-based report
        r = analyst.analyze({"type": "modified", "path": "/srv/.env"},
                            llm={"base_url": "http://127.0.0.1:1/v1", "model": "x", "timeout": 1})
        self.assertEqual(r["severity"], "HIGH")
        self.assertNotIn("ai_analysis", r)


class TestAlerts(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_jsonl_sink_writes_line(self):
        log = os.path.join(self.d, "alerts.jsonl")
        r = analyst.analyze({"type": "deleted", "path": "/srv/id_rsa"})
        results = alerts.dispatch(r, [("jsonl", log)])
        self.assertEqual(results, [("jsonl", "ok")])
        with open(log) as f:
            rec = json.loads(f.read().strip())
        self.assertEqual(rec["severity"], "HIGH")

    def test_bad_webhook_reports_error_not_crash(self):
        r = analyst.analyze({"type": "deleted", "path": "/x"})
        results = alerts.dispatch(r, [("webhook", "http://127.0.0.1:1/nope")])
        self.assertEqual(results[0][0], "webhook")
        self.assertTrue(results[0][1].startswith("error"))


if __name__ == "__main__":
    unittest.main()
