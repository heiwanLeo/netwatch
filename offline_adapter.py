"""Disabled-by-design adapter for synthetic Netwatch snapshots.

No service connection, mutation, notification, or scheduler is performed here.
"""
from vpn_policy import decide
from integration_plan import notification_after_verified_switch
from region_evidence import region_for


def preview(snapshot, region_evidence, now, last_switch, *, trusted_sources=None):
    """Only authenticated, current and bound independent evidence permits a proposal."""
    if not isinstance(snapshot, dict) or not isinstance(region_evidence, dict):
        return {'status': 'invalid', 'enabled': False, 'executed': False}
    current = snapshot.get('current')
    candidates = snapshot.get('candidates')
    if not isinstance(current, dict) or not isinstance(candidates, list):
        return {'status': 'invalid', 'enabled': False, 'executed': False}

    def label(item):
        if not isinstance(item, dict) or not isinstance(item.get('id'), str):
            return None, 'region_unknown'
        records = region_evidence.get(item['id'])
        region, status = region_for(item, records, trusted_sources, now)
        return ({**item, 'region': region} if region else None), status

    origin, status = label(current)
    if origin is None:
        return {'status': status, 'enabled': False, 'executed': False}
    options = []
    for candidate in candidates:
        node, status = label(candidate)
        if node is not None:
            options.append(node)
    try:
        target = decide(origin, options, now, last_switch)
    except (TypeError, ValueError, KeyError):
        return {'status': 'invalid', 'enabled': False, 'executed': False}
    return {'status': 'proposal' if target is not None else 'stay',
            'candidate': target, 'enabled': False, 'executed': False}


def preview_notification(intent, observed):
    """Produce a simulated event only; never call a notification adapter."""
    return notification_after_verified_switch(intent, observed)
