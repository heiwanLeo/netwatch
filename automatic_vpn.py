"""Choose a verified same-region node; never modify the active selector here."""
import time
from node_geo import COUNTRY_CODES, GeoProbe, GeoProbeError
from quality import metrics, quality_score, should_switch
from vpn_policy import HK


def choose(clash, current, candidates, *, historical_score, bad_count, elapsed,
           cooldown, threshold, probe_url, geo_factory=None):
    """Measure actual core nodes and return a short-lived switch proof or None."""
    if not current or HK.search(current) or not should_switch(historical_score, 100, bad_count, elapsed, cooldown, threshold):
        return None
    live = clash.proxies()
    current_id = live.get(current, {}).get('id')
    if not isinstance(current_id, str) or not current_id:
        return None
    geo = (geo_factory or GeoProbe)(clash)
    proof = None
    with geo:
        origin = geo.inspect(current, current_id)
        if origin.get('region') not in COUNTRY_CODES or origin['region'] == 'HK':
            raise GeoProbeError('当前节点出口地区不可用或为香港')
        for node in candidates[:4]:
            name = node.get('name')
            if not isinstance(name, str) or name == current or HK.search(name):
                continue
            candidate_id = live.get(name, {}).get('id')
            if not isinstance(candidate_id, str) or not candidate_id:
                continue
            try:
                candidate = geo.inspect(name, candidate_id)
            except GeoProbeError:
                continue
            if candidate.get('region') not in COUNTRY_CODES or candidate['region'] == 'HK' or candidate['region'] != origin['region']:
                continue
            current_delays, candidate_delays = [], []
            started = time.time()
            for _ in range(3):
                a = clash.delay(current, probe_url)
                b = clash.delay(name, probe_url)
                if abs(a['checked_at'] - b['checked_at']) > 20:
                    break
                current_delays.append(a.get('delay'))
                candidate_delays.append(b.get('delay'))
            if len(current_delays) != 3 or any(x is None for x in candidate_delays) or time.time() - started > 120:
                continue
            recent_score = quality_score(metrics([v for v in current_delays if v is not None], 3,
                                                  sum(v is None for v in current_delays)), 'vpn', minimum=3)['score']
            candidate_score = quality_score(metrics(candidate_delays, 3, 0), 'vpn', minimum=3)['score']
            if (not should_switch(historical_score, candidate_score, bad_count, elapsed, cooldown, threshold)
                    or recent_score is None or candidate_score < recent_score + 10):
                continue
            # Freshly verify both endpoints immediately before producing proof.
            origin_final = geo.inspect(current, current_id)
            candidate_final = geo.inspect(name, candidate_id)
            if (origin_final.get('region') not in COUNTRY_CODES or origin_final['region'] == 'HK'
                    or origin_final['region'] != origin['region']
                    or candidate_final.get('region') != candidate['region']
                    or candidate_final.get('region') != origin_final['region']
                    or not origin.get('_fingerprint') or not candidate.get('_fingerprint')
                    or origin['_fingerprint'] != origin_final.get('_fingerprint')
                    or candidate['_fingerprint'] != candidate_final.get('_fingerprint')):
                continue
            proof = {'current': current, 'current_id': current_id, 'candidate': name,
                     'candidate_id': candidate_id, 'region': candidate_final['region'],
                     'candidate_score': candidate_score,
                     'checked_at': min(origin_final['checked_at'], candidate_final['checked_at'])}
            break
    if geo.cleanup_failed:
        raise GeoProbeError('临时检测记录未能删除，已停止自动切换')
    return proof
