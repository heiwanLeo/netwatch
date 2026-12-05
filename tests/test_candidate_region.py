import tempfile
import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import candidate_region


class FakeClash:
    def proxies(self):
        return {'node-a': {'type': 'Vless', 'id': 'runtime-id'}}


class CandidateRegionTest(unittest.TestCase):
    def test_hong_kong_names_never_connect(self):
        with patch.object(candidate_region, 'Clash', side_effect=AssertionError('unexpected access')):
            self.assertEqual(candidate_region.observe_candidate('🇭🇰 香港01')['status'], 'excluded')

    def test_unknown_or_duplicate_profile_node_is_rejected(self):
        with patch.object(candidate_region, 'Clash', return_value=FakeClash()):
            self.assertEqual(candidate_region.observe_candidate('missing')['reason'], 'node_not_in_running_core')
            with patch.object(candidate_region, 'load_profile', return_value=(None, [{'name': 'node-a'}, {'name': 'node-a'}])):
                self.assertEqual(candidate_region.observe_candidate('node-a')['reason'], 'profile_node_missing_or_ambiguous')

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "optional PyYAML unavailable")
    def test_profile_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'profiles').mkdir()
            (root / 'profiles.yaml').write_text('current: one\nitems:\n  - uid: one\n    file: ../outside.yaml\n')
            (root / 'outside.yaml').write_text('proxies: []\n')
            with self.assertRaises(RuntimeError):
                candidate_region.load_profile(root)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "optional PyYAML unavailable")
    def test_unavailable_core_fails_closed(self):
        class Exited:
            def poll(self):
                return 1
        with patch.object(candidate_region, 'Clash', return_value=FakeClash()), \
             patch.object(candidate_region, 'load_profile', return_value=(__import__('yaml'), [{'name': 'node-a', 'type': 'vless'}])), \
             patch.object(candidate_region.subprocess, 'Popen', return_value=Exited()):
            result = candidate_region.observe_candidate('node-a')
            self.assertEqual(result['status'], 'unavailable')


if __name__ == '__main__':
    unittest.main()
