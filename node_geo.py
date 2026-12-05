"""Observe the actual exit of a named Mihomo node using a temporary HTTPS receiver.

Only the matching country codes and runtime ID are retained. Receiver URLs,
request tokens, and IP addresses are never returned to callers or written here.
"""
import ipaddress
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from vpn_policy import HK


# ISO 3166-1 alpha-2 codes from the IANA time-zone database.
COUNTRY_CODES = frozenset("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split())


class GeoProbeError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise GeoProbeError('检测服务重定向，已停止地区检测')


class GeoProbe:
    def __init__(self, clash):
        self.clash = clash
        self.token = None
        self.opener = None
        self.cleanup_failed = False
        self._fingerprint_key = secrets.token_bytes(32)

    def _request(self, url, *, method='GET', data=None):
        request = urllib.request.Request(url, data=data, method=method,
                                         headers={'Content-Type': 'application/json', 'User-Agent': 'Netwatch/1.0'})
        with self.opener.open(request, timeout=12) as response:
            body = response.read(262145)
            if len(body) > 262144:
                raise GeoProbeError('检测服务响应过大')
            return json.loads(body) if body else {}

    def __enter__(self):
        config = self.clash.request('GET', '/configs')
        port = config.get('mixed-port') or config.get('port')
        if type(port) is not int or not 1 <= port <= 65535:
            raise GeoProbeError('本机代理端口不可用')
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({'https': f'http://127.0.0.1:{port}'}), NoRedirect())
        response = self._request('https://webhook.site/token', method='POST', data=b'{}')
        try:
            self.token = str(uuid.UUID(response['uuid']))
        except (KeyError, ValueError, TypeError, AttributeError) as exc:
            raise GeoProbeError('检测服务未返回有效地址') from exc
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.token:
            for attempt in range(3):
                try:
                    self._request('https://webhook.site/token/' + self.token, method='DELETE')
                    break
                except Exception:
                    self.cleanup_failed = True
                    if attempt < 2:
                        time.sleep(0.5)
            else:
                self.token = None
                raise GeoProbeError('临时检测记录未能删除，已停止自动切换') from None
            self.cleanup_failed = False
        self.token = None

    def _capture_ip(self, node):
        nonce = secrets.token_hex(16)
        path = '/' + self.token + '/' + nonce
        result = self.clash.delay(node, 'https://webhook.site' + path)
        if result.get('delay') is None:
            raise GeoProbeError('候选节点出口检测失败')
        for attempt in range(3):
            response = self._request('https://webhook.site/token/' + self.token + '/requests?sorting=newest&per_page=100')
            events = response.get('data')
            if not isinstance(events, list):
                raise GeoProbeError('出口检测结果格式无效')
            matches = [item for item in events if isinstance(item, dict)
                       and isinstance(item.get('url'), str)
                       and urllib.parse.urlsplit(item['url']).path == path]
            if matches:
                try:
                    addresses = {ipaddress.ip_address(item['ip']) for item in matches}
                except (ValueError, TypeError, KeyError) as exc:
                    raise GeoProbeError('出口地址无效') from exc
                if len(addresses) != 1:
                    raise GeoProbeError('候选节点出口不稳定')
                address = next(iter(addresses))
                if not address.is_global:
                    raise GeoProbeError('出口地址不可用于地区检测')
                return str(address)
            if attempt < 2:
                time.sleep(0.5)
        raise GeoProbeError('未收到候选节点的出口检测记录')

    def inspect(self, node, runtime_id):
        if not isinstance(node, str) or not node or HK.search(node):
            raise GeoProbeError('节点名称表示香港或无效')
        before = self.clash.proxies().get(node, {})
        if not isinstance(runtime_id, str) or not runtime_id or before.get('id') != runtime_id:
            raise GeoProbeError('节点配置已经变化')
        first = self._capture_ip(node)
        second = self._capture_ip(node)
        if first != second:
            raise GeoProbeError('节点出口地址变化，暂不切换')
        geo1 = self._request('https://api.country.is/' + first)
        geo2 = self._request('https://ipwho.is/' + first)
        country1, country2 = geo1.get('country'), geo2.get('country_code')
        try:
            returned1 = ipaddress.ip_address(geo1.get('ip'))
            returned2 = ipaddress.ip_address(geo2.get('ip'))
        except (ValueError, TypeError) as exc:
            raise GeoProbeError('地区服务未返回对应出口') from exc
        if (returned1 != ipaddress.ip_address(first) or returned2 != returned1
                or geo2.get('success') is not True or not isinstance(country1, str)
                or country1 not in COUNTRY_CODES
                or country1 != country2):
            raise GeoProbeError('地区服务结果不一致')
        if country1 == 'HK':
            raise GeoProbeError('节点出口地区为香港')
        if self.clash.proxies().get(node, {}).get('id') != runtime_id:
            raise GeoProbeError('检测期间节点配置已经变化')
        fingerprint = hmac.new(self._fingerprint_key, first.encode(), hashlib.sha256).digest()
        return {'region': country1, 'runtime_id': runtime_id, 'checked_at': time.time(),
                '_fingerprint': fingerprint}
