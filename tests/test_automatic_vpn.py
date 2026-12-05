import time
import unittest
from unittest.mock import patch
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from automatic_vpn import choose
from node_geo import GeoProbe, GeoProbeError


class FakeClash:
    def __init__(self):
        self.nodes = {'slow': {'id': 'id-slow'}, 'fast': {'id': 'id-fast'},
                      'foreign': {'id': 'id-foreign'}}

    def proxies(self):
        return self.nodes

    def delay(self, name, url):
        return {'delay': 2000 if name == 'slow' else 100, 'checked_at': time.time()}


class FakeGeo:
    def __init__(self, clash):
        self.cleanup_failed = False
    def __enter__(self):
        return self
    def __exit__(self, *args):
        return None
    def inspect(self, name, runtime_id):
        return {'region': 'US' if name == 'foreign' else 'JP', 'runtime_id': runtime_id,
                'checked_at': time.time(), '_fingerprint': name.encode()}


class AutomaticVPNTest(unittest.TestCase):
    def options(self):
        return dict(historical_score=40, bad_count=2, elapsed=1000, cooldown=300,
                    threshold=65, probe_url='https://example.test', geo_factory=FakeGeo)

    def test_only_same_region_candidate_produces_proof(self):
        proof = choose(FakeClash(), 'slow', [{'name': 'foreign'}, {'name': 'fast'}], **self.options())
        self.assertEqual(proof['candidate'], 'fast')
        self.assertEqual(proof['region'], 'JP')
        self.assertEqual(proof['candidate_id'], 'id-fast')
        self.assertIsNone(choose(FakeClash(), 'slow', [{'name': 'foreign'}], **self.options()))
        self.assertIsNone(choose(FakeClash(), 'slow', [{'name': '🇭🇰 香港01'}], **self.options()))

    def test_no_proposal_when_quality_or_cleanup_fails(self):
        opts = self.options(); opts['bad_count'] = 1
        self.assertIsNone(choose(FakeClash(), 'slow', [{'name': 'fast'}], **opts))
        class FailedCleanup(FakeGeo):
            def __exit__(self, *args):
                self.cleanup_failed = True
        opts = self.options(); opts['geo_factory'] = FailedCleanup
        with self.assertRaises(GeoProbeError):
            choose(FakeClash(), 'slow', [{'name': 'fast'}], **opts)

    def test_exit_change_between_measurements_prevents_proposal(self):
        class ChangedExit(FakeGeo):
            def __init__(self, clash):
                super().__init__(clash)
                self.calls = 0
            def inspect(self, name, runtime_id):
                self.calls += 1
                result = super().inspect(name, runtime_id)
                if name == 'fast' and self.calls > 2:
                    result['_fingerprint'] = b'changed'
                return result
        opts = self.options(); opts['geo_factory'] = ChangedExit
        self.assertIsNone(choose(FakeClash(), 'slow', [{'name': 'fast'}], **opts))

    def test_actual_geo_requires_two_consistent_sources_and_stable_ip(self):
        clash = FakeClash(); probe = GeoProbe(clash)
        def response(url, **kwargs):
            if 'country.is' in url:
                return {'ip': '8.8.8.8', 'country': 'JP'}
            return {'ip': '8.8.8.8', 'success': True, 'country_code': 'JP'}
        with patch.object(probe, '_capture_ip', return_value='8.8.8.8'), patch.object(probe, '_request', side_effect=response):
            self.assertEqual(probe.inspect('fast', 'id-fast')['region'], 'JP')
            clash.nodes['fast']['id'] = 'changed'
            with self.assertRaises(GeoProbeError): probe.inspect('fast', 'id-fast')
        clash.nodes['fast']['id'] = 'id-fast'
        with patch.object(probe, '_capture_ip', side_effect=['8.8.8.8', '1.1.1.1']):
            with self.assertRaises(GeoProbeError): probe.inspect('fast', 'id-fast')
        def hong_kong(url, **kwargs):
            if 'country.is' in url: return {'ip': '8.8.8.8', 'country': 'HK'}
            return {'ip': '8.8.8.8', 'success': True, 'country_code': 'HK'}
        with patch.object(probe, '_capture_ip', return_value='8.8.8.8'), patch.object(probe, '_request', side_effect=hong_kong):
            with self.assertRaises(GeoProbeError): probe.inspect('fast', 'id-fast')
        def unknown(url, **kwargs):
            if 'country.is' in url: return {'ip': '8.8.8.8', 'country': 'ZZ'}
            return {'ip': '8.8.8.8', 'success': True, 'country_code': 'ZZ'}
        with patch.object(probe, '_capture_ip', return_value='8.8.8.8'), patch.object(probe, '_request', side_effect=unknown):
            with self.assertRaises(GeoProbeError): probe.inspect('fast', 'id-fast')


if __name__ == '__main__':
    unittest.main()
