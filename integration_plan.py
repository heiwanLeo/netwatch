"""Offline intent planning. No client, OS notification, startup or settings access."""
from vpn_policy import decide

def plan_start(*, meo_ready, service_running, startup_approved, safe_config_verified):
    if not meo_ready or service_running:
        return {'intent': 'none', 'executed': False}
    if not startup_approved or not safe_config_verified:
        return {'intent': 'blocked', 'executed': False,
                'reason': 'requires explicit startup approval and verified safe configuration'}
    return {'intent': 'start_network_service', 'executed': False}

def plan_switch(current, candidates, now, last_switch, *, auto_approved, **settings):
    if not auto_approved:
        return {'intent': 'none', 'executed': False, 'reason': 'auto switching not approved'}
    target = decide(current, candidates, now, last_switch, **settings)
    if target is None:
        return {'intent': 'none', 'executed': False}
    return {'intent': 'switch', 'from': current['id'], 'to': target, 'executed': False}

def notification_after_verified_switch(intent, observed):
    """Only compose a notification after a matching, explicitly verified change."""
    if (not isinstance(intent, dict) or not isinstance(observed, dict)
            or not isinstance(intent.get('from'), str) or not intent.get('from')
            or not isinstance(intent.get('to'), str) or not intent.get('to')
            or intent.get('intent') != 'switch' or intent.get('executed') is not True
            or observed.get('verified') is not True
            or observed.get('selected') != intent.get('to')
            or intent.get('from') == intent.get('to')):
        return None
    return {'title': 'VPN 节点已切换', 'body': '已切换至同地区节点。', 'sent': False}
