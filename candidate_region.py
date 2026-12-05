#!/usr/bin/env python3
"""Observe a saved profile node using a temporary, isolated Mihomo instance.

The observation does not verify that the running system core uses identical
node configuration, and must not be used alone to authorize a switch.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from exit_region import observe
from server import Clash, NON_NODES
from vpn_policy import HK

APP_ROOT = Path.home() / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
CORE = Path('/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo')


def load_profile(root):
    try:
        import yaml
    except ImportError as exc:
        raise RuntimeError('需要安装 PyYAML 才能读取 Clash 配置') from exc
    generated = root / 'clash-verge.yaml'
    if generated.exists():
        if generated.resolve().parent != root.resolve():
            raise RuntimeError('运行配置路径不可用')
        raw = generated.read_bytes()
    else:
        profile_data = yaml.safe_load((root / 'profiles.yaml').read_bytes())
        entries = profile_data.get('items', [])
        selected = next((item for item in entries if item.get('uid') == profile_data.get('current')), None)
        if not selected or not isinstance(selected.get('file'), str):
            raise RuntimeError('无法识别当前订阅配置')
        directory = (root / 'profiles').resolve()
        path = (directory / selected['file']).resolve()
        if path.parent != directory or not path.is_file():
            raise RuntimeError('订阅配置路径不可用')
        raw = path.read_bytes()
    profile = yaml.safe_load(raw)
    if not isinstance(profile, dict) or profile.get('proxy-providers'):
        raise RuntimeError('此配置包含节点提供者，暂不支持隔离检测')
    proxies = profile.get('proxies')
    if not isinstance(proxies, list) or not proxies:
        raise RuntimeError('订阅配置中没有可检测的节点')
    return yaml, proxies, hashlib.sha256(raw).digest()


def observe_candidate(name, *, root=APP_ROOT, binary=CORE):
    if not isinstance(name, str) or not name or HK.search(name):
        return {'status': 'excluded', 'reason': 'invalid_or_hong_kong_name'}
    live = Clash().proxies()
    if name not in live or live[name].get('type') in NON_NODES:
        return {'status': 'unavailable', 'reason': 'node_not_in_running_core'}
    live_id = live[name].get('id')
    if not isinstance(live_id, str) or not live_id:
        return {'status': 'unavailable', 'reason': 'runtime_node_id_unavailable'}
    yaml, proxies, config_digest = load_profile(root)
    matches = [p for p in proxies if isinstance(p, dict) and p.get('name') == name]
    if len(matches) != 1 or any(isinstance(p, dict) and p.get('name') == 'NETWATCH-PROBE' for p in proxies):
        return {'status': 'unavailable', 'reason': 'profile_node_missing_or_ambiguous'}
    process = None
    with tempfile.TemporaryDirectory(prefix='netwatch-region-') as tmp:
        os.chmod(tmp, 0o700)
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            port = reserve.getsockname()[1]
        control_path = str(Path(tmp) / 'control.sock')
        config = {'mixed-port': port, 'bind-address': '127.0.0.1', 'allow-lan': False,
                  'mode': 'rule', 'log-level': 'silent', 'external-controller-unix': control_path,
                  'tun': {'enable': False}, 'proxies': proxies,
                  'proxy-groups': [{'name': 'NETWATCH-PROBE', 'type': 'select', 'proxies': [name]}],
                  'rules': ['MATCH,NETWATCH-PROBE']}
        read_fd, write_fd = os.pipe()
        try:
            process = subprocess.Popen([str(binary), '-d', tmp, '-f', f'/dev/fd/{read_fd}'],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, pass_fds=(read_fd,))
            os.close(read_fd)
            read_fd = None
            try:
                with os.fdopen(write_fd, 'wb') as pipe:
                    write_fd = None
                    pipe.write(yaml.safe_dump(config, allow_unicode=True).encode())
            except BrokenPipeError:
                return {'status': 'unavailable', 'reason': 'isolated_core_unavailable'}
            deadline = time.monotonic() + 10
            while not Path(control_path).exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    return {'status': 'unavailable', 'reason': 'isolated_core_unavailable'}
                time.sleep(0.1)
            controller = Clash()
            controller.path = control_path
            isolated = controller.proxies()
            if name not in isolated or isolated[name].get('type') != live[name].get('type'):
                return {'status': 'unavailable', 'reason': 'node_type_mismatch'}
            result = observe(controller, proxy_port=port, expected_node=name)
            live_after = Clash().proxies()
            _, latest_proxies, latest_digest = load_profile(root)
            latest = [p for p in latest_proxies if isinstance(p, dict) and p.get('name') == name]
            if (live_after.get(name, {}).get('id') != live_id or latest_digest != config_digest or len(latest) != 1
                    or latest[0] != matches[0]):
                return {'status': 'unavailable', 'reason': 'node_changed_during_probe'}
            # A same-name/type match does not authenticate the protected runtime config.
            result['runtime_binding_verified'] = False
            return result
        finally:
            if read_fd is not None:
                os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description='在本机隔离内核中观察候选节点出口地区')
    parser.add_argument('node', help='Clash 候选节点的完整名称')
    args = parser.parse_args()
    try:
        result = observe_candidate(args.node)
    except Exception:
        # Profile contents and process output may contain secrets.
        result = {'status': 'unavailable', 'reason': 'profile_or_probe_unavailable'}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get('status') == 'observed' else 1


if __name__ == '__main__':
    sys.exit(main())
