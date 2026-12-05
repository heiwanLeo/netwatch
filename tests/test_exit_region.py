import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import exit_region


class FakeClash:
    def request(self, method, path):
        return {'mixed-port': 7897}


class ExitRegionTest(unittest.TestCase):
    def test_sources_must_agree_on_node_and_region(self):
        observations = [{'node': 'one', 'region': 'JP', 'source': 'cloudflare'},
                        {'node': 'one', 'region': 'JP', 'source': 'ipwhois'}]
        with patch.object(exit_region, 'observe_one', side_effect=observations):
            self.assertEqual(exit_region.observe(FakeClash())['status'], 'observed')
        observations[1] = {'node': 'two', 'region': 'JP', 'source': 'ipwhois'}
        with patch.object(exit_region, 'observe_one', side_effect=observations):
            self.assertEqual(exit_region.observe(FakeClash())['status'], 'conflict')
        observations[1] = {'node': 'one', 'region': 'HK', 'source': 'ipwhois'}
        with patch.object(exit_region, 'observe_one', side_effect=observations):
            self.assertEqual(exit_region.observe(FakeClash())['status'], 'conflict')

    def test_invalid_and_failed_source(self):
        self.assertIsNone(exit_region.parse_region('cloudflare', 'loc=unknown'))
        self.assertIsNone(exit_region.parse_region('ipwhois', '{"success":false}'))
        with patch.object(exit_region, 'observe_one', side_effect=OSError('offline')):
            self.assertEqual(exit_region.observe(FakeClash())['status'], 'unavailable')

    def test_candidate_must_be_the_actual_exit_and_hong_kong_is_excluded(self):
        records = [{'node': 'other', 'region': 'JP', 'source': 'cloudflare'},
                   {'node': 'other', 'region': 'JP', 'source': 'ipwhois'}]
        with patch.object(exit_region, 'observe_one', side_effect=records) as probe:
            result = exit_region.observe(FakeClash(), proxy_port=9000, expected_node='candidate')
            self.assertEqual(result['status'], 'node_mismatch')
            self.assertEqual(probe.call_args_list[0].args[1], 9000)
        records = [{'node': 'candidate', 'region': 'HK', 'source': source}
                   for source in ('cloudflare', 'ipwhois')]
        with patch.object(exit_region, 'observe_one', side_effect=records):
            self.assertEqual(exit_region.observe(FakeClash(), expected_node='candidate')['status'], 'excluded')


if __name__ == '__main__':
    unittest.main()
