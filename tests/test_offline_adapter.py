import hashlib
import hmac
import unittest
from offline_adapter import preview, preview_notification
from region_evidence import canonical
from test_vpn_policy import node, NOW

KEY = b'test-only-key-not-used-in-production'
OTHER = b'provider-test-key-not-for-production'
SOURCES = {'independent': {'level': 'independent', 'key': KEY},
           'provider': {'level': 'provider', 'key': OTHER}}


def evidence(item, region='JP', source='independent', start=NOW - 10, end=NOW + 50):
    record = {'node_id': item['id'], 'binding': item['binding'], 'region': region,
              'source_id': source, 'observed_at': start, 'expires_at': end}
    record['signature'] = hmac.new(SOURCES[source]['key'], canonical(record), hashlib.sha256).hexdigest()
    return record


class OfflineAdapterTest(unittest.TestCase):
    def setUp(self):
        self.a = {**node('node-a', 'JP', [500] * 3), 'binding': 'a' * 64}
        self.b = {**node('node-b', 'JP', [100] * 3), 'binding': 'b' * 64}
        self.snapshot = {'current': self.a, 'candidates': [self.b]}
        self.records = {'node-a': [evidence(self.a)], 'node-b': [evidence(self.b)]}

    def check(self, records=None, sources=SOURCES):
        return preview(self.snapshot, self.records if records is None else records,
                       NOW, 0, trusted_sources=sources)

    def test_attestations_and_boolean_claim(self):
        self.assertEqual(self.check(), {'status': 'proposal', 'candidate': 'node-b',
                                         'enabled': False, 'executed': False})
        self.assertEqual(self.check(sources=None)['status'], 'region_unknown')
        self.assertEqual(self.check({'node-a': {'verified': True, 'region': 'JP'}})['status'], 'region_unknown')

    def test_rejects_binding_expiry_future_tampering(self):
        records = [evidence({**self.a, 'binding': 'c' * 64}),
                   evidence(self.a, start=NOW - 60, end=NOW),
                   evidence(self.a, start=NOW + 1, end=NOW + 50),
                   {**evidence(self.a), 'region': 'US'}]
        for record in records:
            with self.subTest(record=record):
                self.assertEqual(self.check({'node-a': [record]})['status'], 'region_unknown')

    def test_sources_and_conflicts(self):
        provider = evidence(self.a, source='provider')
        self.assertEqual(self.check({'node-a': [provider]})['status'], 'region_unknown')
        conflict = evidence(self.a, region='HK', source='provider')
        self.assertEqual(self.check({'node-a': [evidence(self.a), conflict]})['status'], 'region_conflict')
        self.assertEqual(self.check({'node-a': [evidence(self.a), evidence(self.a, region='US')]})['status'], 'region_conflict')
        self.assertEqual(self.check({'node-a': [evidence(self.a)], 'node-b': [evidence(self.b, region='HK')]})['status'], 'stay')

    def test_candidate_binding_and_expiry_prevent_proposal(self):
        for record in (evidence({**self.b, 'binding': 'c' * 64}), evidence(self.b, start=NOW-60, end=NOW)):
            self.assertEqual(self.check({'node-a': [evidence(self.a)], 'node-b': [record]})['status'], 'stay')

    def test_event_is_only_simulated_after_matching_readback(self):
        intent = {'intent': 'switch', 'from': 'a', 'to': 'b', 'executed': True}
        self.assertIsNone(preview_notification(intent, {'verified': True, 'selected': 'c'}))
        self.assertFalse(preview_notification(intent, {'verified': True, 'selected': 'b'})['sent'])


if __name__ == '__main__':
    unittest.main()
