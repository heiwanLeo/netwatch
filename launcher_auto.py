#!/usr/bin/env python3
"""Start or stop the local VPN auto-selection service."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'data' / 'automatic-selection'
PIDFILE = DATA / 'server.pid'
URL = 'http://127.0.0.1:8767'


def matching_process(pid):
    result = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'command='],
                            capture_output=True, text=True, timeout=3)
    command = result.stdout
    return (result.returncode == 0 and str(ROOT / 'server.py') in command
            and '--port 8767' in command and str(DATA) in command and '--disable-wifi' in command)


def ready():
    try:
        pid = int(PIDFILE.read_text())
        if not matching_process(pid):
            return False
        owners = subprocess.run(['/usr/sbin/lsof', '-nP', '-t', '-iTCP:8767', '-sTCP:LISTEN'],
                                capture_output=True, text=True, timeout=3)
        if str(pid) not in owners.stdout.split():
            return False
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(URL + '/api/state', timeout=2) as response:
            state = json.load(response)
        return isinstance(state.get('automatic'), dict) and state.get('wifi') is None
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def main():
    if '--stop' in sys.argv:
        try:
            pid = int(PIDFILE.read_text())
        except (OSError, ValueError):
            print('未找到自动择优服务进程。')
            return
        if not matching_process(pid):
            print('自动择优服务未运行，未操作其他进程。')
            return
        os.kill(pid, signal.SIGTERM)
        for _ in range(30):
            if not matching_process(pid):
                PIDFILE.unlink(missing_ok=True)
                print('自动择优服务已停止。')
                return
            time.sleep(.1)
        raise SystemExit('服务尚未退出，请稍后检查。')
    if ready():
        print('自动择优服务已运行：' + URL)
    else:
        with socket.socket() as check:
            check.settimeout(1)
            if check.connect_ex(('127.0.0.1', 8767)) == 0:
                raise SystemExit('8767 端口已被其他服务占用，未修改该服务。')
        DATA.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(DATA / 'server.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, 'ab') as log:
            process = subprocess.Popen([sys.executable, str(ROOT / 'server.py'), '--port', '8767',
                                        '--data-dir', str(DATA), '--disable-wifi'], cwd=ROOT,
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       start_new_session=True)
        PIDFILE.write_text(str(process.pid))
        PIDFILE.chmod(0o600)
        for _ in range(50):
            if ready(): break
            if process.poll() is not None: break
            time.sleep(.2)
        if not ready():
            if process.poll() is None:
                process.terminate()
            raise SystemExit('启动失败，请检查 8767 端口和本机服务日志。')
        print('自动择优服务已运行：' + URL)
    if '--no-open' not in sys.argv:
        subprocess.run(['/usr/bin/open', URL], check=False)


if __name__ == '__main__':
    main()
