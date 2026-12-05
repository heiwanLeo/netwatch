"""Validate offline region attestations against caller-supplied trusted issuers.

The host must provision issuer keys separately from the data being evaluated.
This module does not collect or independently verify actual network evidence.
"""
import hashlib
import hmac
import json
import math
import re

FIELDS = ('node_id', 'binding', 'region', 'source_id', 'observed_at', 'expires_at')
MAX_AGE = 86400


def canonical(record):
    return json.dumps({key: record[key] for key in FIELDS}, sort_keys=True,
                      separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def region_for(node, records, sources, now):
    """Return (region, status) from current signed evidence, or reject it.

    Independent attestations are required. Fresh provider attestations can
    flag disagreement but cannot establish the exit region by themselves.
    """
    if not isinstance(node, dict) or not isinstance(records, list) or not isinstance(sources, dict):
        return None, 'region_unknown'
    node_id, binding = node.get('id'), node.get('binding')
    if (not isinstance(node_id, str) or not node_id or not isinstance(binding, str)
            or not re.fullmatch(r'[0-9a-f]{64}', binding)
            or isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now)):
        return None, 'region_unknown'
    accepted = []
    for record in records:
        if not isinstance(record, dict):
            continue
        try:
            if record['node_id'] != node_id or record['binding'] != binding:
                continue
            issuer = sources.get(record['source_id'])
            if not isinstance(issuer, dict) or issuer.get('level') not in ('independent', 'provider'):
                continue
            key = issuer.get('key')
            if not isinstance(key, bytes) or len(key) < 32:
                continue
            signature = record['signature']
            if not isinstance(signature, str) or not re.fullmatch(r'[0-9a-f]{64}', signature):
                continue
            if not hmac.compare_digest(hmac.new(key, canonical(record), hashlib.sha256).hexdigest(), signature):
                continue
            start, end = record['observed_at'], record['expires_at']
            if any(isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t)
                   for t in (start, end)):
                continue
            if not (0 < start <= now < end and now - start <= MAX_AGE and end - start <= MAX_AGE):
                continue
            region = record['region']
            if not isinstance(region, str) or not re.fullmatch(r'[A-Z]{2}', region):
                continue
            accepted.append((region, issuer['level']))
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
    regions = {region for region, _ in accepted}
    if len(regions) > 1:
        return None, 'region_conflict'
    if not accepted or not any(level == 'independent' for _, level in accepted):
        return None, 'region_unknown'
    return accepted[0][0], 'ok'
