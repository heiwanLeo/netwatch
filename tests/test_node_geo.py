import unittest
from pathlib import Path
from unittest.mock import patch
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from node_geo import GeoProbe, GeoProbeError


class FakeClash:
    def delay(self, node, url):
        return {'delay': 50}


class GeoCaptureTest(unittest.TestCase):
    def test_exact_nonce_and_unique_global_ip_required(self):
        probe = GeoProbe(FakeClash()); probe.token = 'test-token'
        events = [{'url': 'https://webhook.site/test-token/nonce', 'ip': '8.8.8.8'},
                  {'url': 'https://webhook.site/test-token/other', 'ip': '1.1.1.1'}]
        with patch('node_geo.secrets.token_hex', return_value='nonce'), \
             patch.object(probe, '_request', return_value={'data': events}):
            self.assertEqual(probe._capture_ip('node'), '8.8.8.8')
        events.append({'url': 'https://webhook.site/test-token/nonce', 'ip': '1.1.1.1'})
        with patch('node_geo.secrets.token_hex', return_value='nonce'), \
             patch.object(probe, '_request', return_value={'data': events}), self.assertRaises(GeoProbeError):
            probe._capture_ip('node')

    def test_cleanup_failure_blocks_use(self):
        probe = GeoProbe(FakeClash()); probe.token = 'test-token'
        with patch.object(probe, '_request', side_effect=OSError), patch('node_geo.time.sleep'), self.assertRaises(GeoProbeError):
            probe.__exit__(None, None, None)
        self.assertIsNone(probe.token)


if __name__ == '__main__':
    unittest.main()
