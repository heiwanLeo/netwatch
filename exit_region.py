#!/usr/bin/env python3
"""Observe the region of the proxy path actually used for two HTTPS requests.

This is a read-only check of active routes, not a candidate-node verifier.
"""
import argparse
import http.client
import json
import re
import sys
from server import Clash

SOURCES = (('cloudflare', 'www.cloudflare.com', '/cdn-cgi/trace'),
           ('ipwhois', 'ipwho.is', '/'))


def parse_region(source, body):
    if source == 'cloudflare':
        region = next((line[4:] for line in body.splitlines() if line.startswith('loc=')), None)
    else:
        obj = json.loads(body)
        region = obj.get('country_code') if obj.get('success') is True else None
    return region if isinstance(region, str) and re.fullmatch('[A-Z]{2}', region) else None


def observe_one(clash, port, source, host, path):
    conn = http.client.HTTPSConnection('127.0.0.1', port, timeout=8)
    try:
        conn.set_tunnel(host, 443)
        conn.connect()
        source_port = str(conn.sock.getsockname()[1])
        conn.request('GET', path, headers={'Connection': 'keep-alive', 'User-Agent': 'Netwatch/1.0'})
        response = conn.getresponse()
        connections = clash.request('GET', '/connections').get('connections') or []
        matched = [x for x in connections
                   if str(x.get('metadata', {}).get('sourcePort')) == source_port
                   and x.get('metadata', {}).get('host', '').lower() == host]
        raw = response.read(16385)
        if response.status != 200 or len(raw) > 16384 or len(matched) != 1:
            raise ValueError('route or response could not be verified')
        chain = matched[0].get('chains')
        region = parse_region(source, raw.decode('utf-8'))
        if not isinstance(chain, list) or not chain or not isinstance(chain[0], str) or not region:
            raise ValueError('missing route or region')
        return {'source': source, 'region': region, 'node': chain[0]}
    finally:
        conn.close()


def observe(clash=None, *, proxy_port=None, expected_node=None):
    clash = clash or Clash()
    config = clash.request('GET', '/configs')
    port = proxy_port if proxy_port is not None else config.get('mixed-port') or config.get('port')
    if type(port) is not int or not 1 <= port <= 65535:
        return {'status': 'unavailable', 'reason': 'local_proxy_unavailable'}
    observations = []
    for source, host, path in SOURCES:
        try:
            observations.append(observe_one(clash, port, source, host, path))
        except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError, http.client.HTTPException):
            return {'status': 'unavailable', 'reason': 'source_or_route_unavailable'}
    if len({x['node'] for x in observations}) != 1 or len({x['region'] for x in observations}) != 1:
        return {'status': 'conflict', 'observations': observations}
    if expected_node is not None and observations[0]['node'] != expected_node:
        return {'status': 'node_mismatch', 'observations': observations}
    if observations[0]['region'] == 'HK':
        return {'status': 'excluded', 'reason': 'hong_kong', 'observations': observations}
    return {'status': 'observed', 'node': observations[0]['node'],
            'region': observations[0]['region'], 'sources': [x['source'] for x in observations]}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='核验代理请求的实际出口地区')
    parser.add_argument('--proxy-port', type=int, help='当前 Mihomo 实例的本机 HTTP 或混合代理端口')
    parser.add_argument('--expected-node', help='必须与连接记录中的实际节点名称一致')
    args = parser.parse_args()
    try:
        result = observe(proxy_port=args.proxy_port, expected_node=args.expected_node)
    except Exception:
        result = {'status': 'unavailable', 'reason': 'clash_unavailable'}
    print(json.dumps(result, ensure_ascii=False))
    sys.exit(0 if result['status'] == 'observed' else 1)
