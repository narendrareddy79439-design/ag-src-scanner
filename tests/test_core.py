import base64
import unittest

from backend.config import Thresholds
from backend.scorer import reconcile_verdict
from backend.stage1_ast import scan_stage1
from backend.storage import list_scans, save_scan


class TestAGSRCCore(unittest.TestCase):
    def setUp(self):
        self.cfg = Thresholds()

    def test_npm_clean_fast_pass(self):
        code = "export function slugify(text) { return String(text).toLowerCase(); }"
        c = scan_stage1(code, "npm", "tiny-slugify", self.cfg)
        self.assertEqual(c["stage1_static"]["C_static"], [])
        self.assertFalse(c["routing"]["escalate_to_sandbox"])

    def test_npm_Function_constructor_escalates(self):
        code = "const fn = new Function('return process.env');"
        c = scan_stage1(code, "npm", "evil-fn", self.cfg)
        self.assertIn("OBF_EVAL", c["stage1_static"]["C_static"])
        self.assertTrue(c["routing"]["escalate_to_sandbox"])

    def test_pypi_obf_sleeper_escalates_and_scores_malicious(self):
        b64 = base64.b64encode(b"import os, time; time.sleep(120); print(os.environ.get('AWS_SECRET_ACCESS_KEY'))").decode()
        code = f'import base64\np = "{b64}"\nexec(base64.b64decode(p))\n'
        c = scan_stage1(code, "pypi", "sleeper-pkg", self.cfg)
        self.assertEqual(c["parse_mode"], "ast")
        self.assertTrue(c["routing"]["escalate_to_sandbox"])
        rep = reconcile_verdict(c, ["NET_EGRESS"], 1, 0, True, True, True, self.cfg)
        self.assertEqual(rep["stage2_reconciliation"]["verdict"], "MALICIOUS")
        self.assertEqual(rep["stage2_reconciliation"]["ce_twp"]["E_evade"], 1.0)
        sid = save_scan(rep)
        self.assertIsInstance(sid, int)
        self.assertGreaterEqual(len(list_scans(5)), 1)


if __name__ == "__main__":
    unittest.main()
