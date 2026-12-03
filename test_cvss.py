import unittest
from cvss_base import score
class TestCVSS(unittest.TestCase):
    def test_critical(self): self.assertEqual(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),9.8)
    def test_scope_changed(self): self.assertEqual(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'),10.0)
    def test_no_impact(self): self.assertEqual(score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'),0.0)
    def test_incomplete(self): self.assertRaises(ValueError,score,'CVSS:3.1/AV:N')
    def test_v4_unscored(self): self.assertIsNone(score('CVSS:4.0/AV:N'))
