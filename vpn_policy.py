"""Pure VPN selection policy: no networking, switching, notifications or persistence."""
from statistics import median
import json
import re
import sys

HK = re.compile(r"香港|hong[\s_-]*kong|(?<![A-Za-z0-9])(?:hkg|hk)(?![A-Za-z])|🇭🇰", re.I)

def decide(current, candidates, now, last_switch, *, rounds=3, gap_ms=100,
           improvement=0.25, cooldown=900, max_age=120):
    """Return a proposed node or None. Regions must be explicit country codes.

    samples contain chronological {at, ms} measurements from the same probe.
    All thresholds are configurable; no defaults authorize a live switch.
    """
    if rounds < 2 or gap_ms <= 0 or not 0 < improvement < 1:
        raise ValueError('invalid thresholds')
    if not isinstance(current, dict) or now - last_switch < cooldown:
        return None
    region = current.get('region')
    if not isinstance(region, str) or not re.fullmatch(r'[A-Z]{2}', region) or region == 'HK' or HK.search(current.get('name','')):
        return None
    def samples(node):
        seq = node.get('samples', [])
        if len(seq) < rounds:
            return None
        seq = seq[-rounds:]
        try:
            times = [float(s['at']) for s in seq]
            vals = [float(s['ms']) for s in seq]
        except (KeyError, TypeError, ValueError):
            return None
        if any(not (0 < t <= now and now-t <= max_age) for t in times):
            return None
        if any(times[i] <= times[i-1] for i in range(1, len(times))):
            return None
        if any(not 0 < v < 60000 for v in vals):
            return None
        return vals
    probe = current.get('probe')
    if not isinstance(probe, str) or not probe:
        return None
    old = samples(current)
    if old is None:
        return None
    eligible = []
    for node in candidates:
        if not isinstance(node, dict) or node.get('id') in (None, current.get('id')):
            continue
        if node.get('region') != region or node.get('probe') != probe or HK.search(node.get('name','')):
            continue
        vals = samples(node)
        if vals is None:
            continue
        if any(abs(float(a['at'])-float(b['at'])) > 20 for a,b in zip(current['samples'][-rounds:], node['samples'][-rounds:])):
            continue
        if all(a-b >= gap_ms and (a-b)/a >= improvement for a,b in zip(old, vals)):
            eligible.append((median(vals), node['id']))
    return min(eligible, key=lambda x: x[0])[1] if eligible else None

if __name__ == '__main__':
    try:
        payload = json.load(sys.stdin)
        selected = decide(payload['current'], payload['candidates'], payload['now'],
                          payload['last_switch'], **payload.get('settings', {}))
        print(json.dumps({'decision': 'propose' if selected is not None else 'stay',
                          'candidate': selected, 'executed': False}, ensure_ascii=False))
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        print(json.dumps({'decision': 'stay', 'candidate': None, 'executed': False,
                          'error': 'invalid input'}, ensure_ascii=False))
        sys.exit(1)
