import asyncio
import base64
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
from contextlib import asynccontextmanager
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, unquote, urlencode

try:
    import yaml
except Exception:
    yaml = None

try:
    import aiohttp
    AIOHTTP_AVAILABLE = True
except Exception:
    aiohttp = None
    AIOHTTP_AVAILABLE = False


INPUT = "output/raw_nodes.txt"
HOME_OUTPUT = "output/home_nodes.txt"
DC_OUTPUT = "output/datacenter_nodes.txt"
SETTINGS_FILE = "config/settings.yaml"
CACHE_VERSION = 3

DEFAULT_SETTINGS = {
    "purity_split": 30,
    "risk_threshold": 30,
    "filter_risky": True,
    "filter_vpn": True,
    "filter_blacklist": True,
    "reverse_delete_sources": True,
    # 仅单个数据源成功时降级输出（标注"单源"，不冒充双源校验结论）
    "allow_single_source_fallback": True,
    # 清洗后保留 sources.txt 中的订阅 URL，让节点池每轮都能补充新节点
    "keep_source_urls": True,
    "sources_file": "config/sources.txt",
    "node_file": "config/Node file",
    "sources": ["ippure", "ipapi"],
    "blacklist_ips": [
        "120.227.1.43",
        "47.240.80.220",
    ],
    "protocols": [
        "vmess://", "vless://", "ss://", "ssr://", "trojan://",
        "anytls://", "hysteria://", "hysteria2://", "hy2://", "hy://",
        "tuic://"
    ],
        "concurrency": 16,
    "request_timeout": 8,
    # ippure 无头浏览器单页超时（秒）：站点正常时签名 API 3-6 秒内返回，
    # 超时即视为该次查询失败并降级，防止拖垮整体耗时预算
    "ippure_page_timeout": 15,
    "dns_timeout": 5,
    "rate": {
        "ippure": 25,
        "ipapi": 40,
    },
    "probe_reachability": True,
    "probe_timeout": 5,
    "probe_tls": True,
    "user_agent": "Mozilla/5.0 (X11; Linux x86_64) node-cleaner/2.0",
}

# 纯净度 Emoji 对照表（与 clash-ip-checker core/sources/base.py 保持一致）
PURITY_TABLE = [
    (10, "⚪"),
    (30, "🟢"),
    (50, "🟡"),
    (70, "🟠"),
    (90, "🔴"),
]

# 共享人数 Emoji 对照表（与 clash-ip-checker core/sources/ping0.py 保持一致）
SHARED_TABLE = [
    (10, "🟢"),
    (100, "🟡"),
    (1000, "🟠"),
    (10000, "🔴"),
]

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# 主机名：字母数字连字符分段，且总长度不超过 253
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$")


def purity_emoji(score) -> str:
    try:
        val = float(score)
    except (TypeError, ValueError):
        return "❓"
    for upper, emoji in PURITY_TABLE:
        if val <= upper:
            return emoji
    return "⚫"


def shared_emoji(count) -> str:
    try:
        val = int(str(count).split("+")[0])
    except (TypeError, ValueError):
        return ""
    if val <= 0:
        return ""
    for upper, emoji in SHARED_TABLE:
        if val <= upper:
            return emoji
    return "⚫"


def as_bool(value, default=None):
    """把 API/YAML 中常见的布尔表示统一为真正的 bool。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("true", "1", "yes", "y", "on"):
            return True
        if normalized in ("false", "0", "no", "n", "off"):
            return False
    return default


def replace_remark(raw: str, remark: str) -> str:
    body, _ = _split_remark(raw)
    return f"{body}#{remark}"


def clash_proxy_to_uri(proxy: Dict) -> str:
    """将当前节点文件使用的 Clash 协议转换为标准分享链接。"""
    if not isinstance(proxy, dict):
        return ""
    protocol = str(proxy.get("type", "")).lower()
    server = str(proxy.get("server", "")).strip()
    port = str(proxy.get("port", "")).strip()
    if not server or not port:
        return ""
    host = f"[{server}]" if ":" in server and not server.startswith("[") else server
    name = quote(str(proxy.get("name", "未命名")), safe="")

    def common_params() -> Dict:
        params = {}
        sni = proxy.get("sni") or proxy.get("servername")
        if sni:
            params["sni"] = str(sni)
        if proxy.get("client-fingerprint"):
            params["fp"] = str(proxy["client-fingerprint"])
        if as_bool(proxy.get("skip-cert-verify"), False):
            params["allowInsecure"] = "1"
        if proxy.get("alpn"):
            alpn = proxy["alpn"]
            params["alpn"] = ",".join(alpn) if isinstance(alpn, list) else str(alpn)
        return params

    def add_transport(params: Dict) -> None:
        network = proxy.get("network")
        if network:
            params["type"] = str(network)
        ws = proxy.get("ws-opts") or {}
        if ws:
            if ws.get("path"):
                params["path"] = str(ws["path"])
            headers = ws.get("headers") or {}
            ws_host = headers.get("Host") or headers.get("host")
            if ws_host:
                params["host"] = str(ws_host)

    if protocol == "ss":
        cipher = str(proxy.get("cipher", ""))
        password = str(proxy.get("password", ""))
        userinfo = base64.urlsafe_b64encode(
            f"{cipher}:{password}".encode()
        ).decode().rstrip("=")
        params = {}
        plugin = proxy.get("plugin")
        if plugin:
            opts = proxy.get("plugin-opts") or {}
            parts = [str(plugin)]
            if plugin == "v2ray-plugin":
                parts.append(f"mode={opts.get('mode', 'websocket')}")
                for key in ("host", "path"):
                    if opts.get(key):
                        parts.append(f"{key}={opts[key]}")
                if as_bool(opts.get("tls"), False):
                    parts.append("tls")
            elif plugin in ("obfs", "simple-obfs"):
                for key in ("obfs", "obfs-host", "mode", "host"):
                    if opts.get(key):
                        parts.append(f"{key}={opts[key]}")
            if opts.get("mux") is not None:
                parts.append(f"mux={opts['mux']}")
            params["plugin"] = ";".join(parts)
        query = "?" + urlencode(params) if params else ""
        return f"ss://{userinfo}@{host}:{port}{query}#{name}"

    if protocol in ("vless", "trojan"):
        params = common_params()
        add_transport(params)
        if protocol == "vless":
            params["encryption"] = str(proxy.get("encryption", "none"))
            reality = proxy.get("reality-opts") or {}
            if reality:
                params["security"] = "reality"
                if reality.get("public-key"):
                    params["pbk"] = str(reality["public-key"])
                if reality.get("short-id"):
                    params["sid"] = str(reality["short-id"])
            elif as_bool(proxy.get("tls"), False):
                params["security"] = "tls"
            if proxy.get("flow"):
                params["flow"] = str(proxy["flow"])
            credential = str(proxy.get("uuid", ""))
        else:
            params["security"] = "tls"
            credential = str(proxy.get("password", ""))
        query = "?" + urlencode(params) if params else ""
        return f"{protocol}://{quote(credential, safe='')}@{host}:{port}{query}#{name}"

    if protocol in ("hysteria2", "hy2", "anytls"):
        params = common_params()
        if "allowInsecure" in params:
            params["insecure"] = params.pop("allowInsecure")
        if protocol in ("hysteria2", "hy2"):
            for source_key, target_key in (
                ("obfs", "obfs"), ("obfs-password", "obfs-password"),
                ("up", "upmbps"), ("down", "downmbps"),
            ):
                if proxy.get(source_key) is not None:
                    params[target_key] = str(proxy[source_key])
            scheme = "hysteria2"
        else:
            scheme = "anytls"
        credential = str(proxy.get("password") or proxy.get("auth") or "")
        query = "?" + urlencode(params) if params else ""
        return f"{scheme}://{quote(credential, safe='')}@{host}:{port}{query}#{name}"

    return ""


def load_settings() -> Dict:
    cfg = json.loads(json.dumps(DEFAULT_SETTINGS))
    if not os.path.exists(SETTINGS_FILE):
        return cfg
    if yaml is None:
        print(f"⚠️ pyyaml 未安装，忽略 {SETTINGS_FILE}，使用内置默认配置")
        return cfg
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            user = yaml.safe_load(f) or {}
        for key, val in user.items():
            if val is None:
                continue
            if key == "rate" and isinstance(val, dict):
                merged = dict(cfg["rate"])
                merged.update(val)
                cfg["rate"] = merged
            else:
                cfg[key] = val
    except Exception as e:
        print(f"⚠️ 读取 {SETTINGS_FILE} 失败，使用内置默认配置: {e}")
    return cfg


def b64_text(text: str) -> str:
    # 订阅里常有被截断或混入 query 的 base64，这里做容错处理
    clean = re.sub(r"[^A-Za-z0-9+/]", "", text.strip()).rstrip("=")
    if len(clean) % 4 == 1:
        # 末尾单个字符无法构成有效分组，丢弃它
        clean = clean[: len(clean) - 1]
    if not clean:
        return ""
    return base64.b64decode(clean + "=" * (-len(clean) % 4), validate=False).decode(
        "utf-8", errors="ignore"
    )


class Node:
    __slots__ = ("raw", "protocol", "remark", "host", "port")

    def __init__(self, raw: str, protocol: str, remark: str, host: str, port: str):
        self.raw = raw
        self.protocol = protocol
        self.remark = remark or "未命名"
        self.host = host or ""
        self.port = port or ""

    def key(self) -> str:
        uuid = re.search(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
            self.raw.lower()
        )
        if uuid:
            return "uuid:" + uuid.group(0)
        if self.host:
            return "server:" + self.host.lower() + ":" + self.port
        return self.raw


class RateLimiter:
    def __init__(self, rpm: int, burst: int):
        self.rate = max(1, rpm) / 60.0
        self.capacity = max(1, burst)
        self.tokens = self.capacity
        self._last = None
        self._lock = asyncio.Lock()

    @asynccontextmanager
    async def acquire(self):
        loop = asyncio.get_event_loop()
        while True:
            async with self._lock:
                now = loop.time()
                if self._last is not None:
                    self.tokens = min(
                        self.capacity, self.tokens + (now - self._last) * self.rate
                    )
                self._last = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    break
            await asyncio.sleep(0.2)
        yield


def _split_remark(body: str) -> Tuple[str, str]:
    if "#" in body:
        body, remark = body.rsplit("#", 1)
        try:
            remark = unquote(remark)
        except Exception:
            pass
        return body, remark
    return body, ""


def _valid_host(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if IPV4_RE.fullmatch(host):
        try:
            return ipaddress.ip_address(host).is_global
        except ValueError:
            return False
    return bool(HOSTNAME_RE.fullmatch(host))


def _split_host_port(body: str) -> Tuple[str, str]:
    auth = body.split("?", 1)[0].split("#", 1)[0]
    # hysteria/hy2/tuic 等协议的分享串常常没有 userinfo，@ 必须可选
    if "@" in auth:
        auth = auth.rsplit("@", 1)[1]
    match = re.search(r"(?:\[([^\]]+)\]|([^\]:/?#\s]+))(?::(\d{2,6}))?", auth)
    if not match:
        return "", ""
    host = (match.group(1) or match.group(2) or "").strip()
    return host, match.group(3) or ""


def _parse_vmess(body: str, remark: str) -> Tuple[str, str, str]:
    try:
        data = json.loads(b64_text(body))
        host = str(data.get("add") or data.get("host") or "")
        port = str(data.get("port") or "")
        if not remark:
            remark = str(data.get("ps") or "")
        return host, port, remark
    except Exception:
        return _split_host_port(body) + (remark,)


def _parse_ssr(body: str) -> Tuple[str, str]:
    # base64 字母表不含冒号，因此用是否含冒号即可区分两种 SSR 格式
    payload = body.split("#", 1)[0]
    raw_parts = payload.split(":")
    if len(raw_parts) >= 2:
        return raw_parts[0].strip("[]"), raw_parts[1]
    try:
        decoded = b64_text(payload)
    except Exception:
        return "", ""
    decoded_parts = decoded.split(":")
    if len(decoded_parts) >= 2:
        return decoded_parts[0].strip("[]"), decoded_parts[1]
    return "", ""


def _parse_ss(body: str) -> Tuple[str, str]:
    body = body.split("?", 1)[0]
    if "@" in body and not body.startswith("ss://"):
        rest = body.split("@", 1)[1]
        host, _, port = rest.partition(":")
        return host.strip("[]"), port
    try:
        decoded = b64_text(body)
        if "@" in decoded:
            rest = decoded.split("@", 1)[1]
            host, _, port = rest.partition(":")
            return host.strip("[]"), port
        pieces = decoded.split(":")
        if len(pieces) >= 2:
            return pieces[-2], pieces[-1]
    except Exception:
        pass
    return "", ""


def parse_node(line: str, protocols: List[str]) -> Optional[Node]:
    line = line.strip()
    if not line:
        return None
    lowered = line.lower()
    protocol = None
    for p in protocols:
        if lowered.startswith(p.lower()):
            protocol = p
            break
    if protocol is None:
        return None

    body = line[len(protocol):]
    body, remark = _split_remark(body)

    if protocol == "vmess://":
        host, port, remark = _parse_vmess(body, remark)
    elif protocol == "ssr://":
        host, port = _parse_ssr(body)
    elif protocol == "ss://":
        host, port = _parse_ss(body)
    else:
        host, port = _split_host_port(body)

    if not host or not _valid_host(host):
        return None
    return Node(line, protocol, remark, host, port)


class IPSource:
    name = "base"

    def __init__(self, settings: Dict):
        self.settings = settings
        self.timeout = aiohttp.ClientTimeout(total=settings["request_timeout"])
        self.headers = {"User-Agent": settings["user_agent"], "Accept": "application/json"}
        self.limiter = RateLimiter(
            settings["rate"].get(self.name, 30),
            max(1, min(settings["concurrency"], 5)),
        )

    async def check(self, session, ip: str) -> Optional[Dict]:
        raise NotImplementedError


class IPPureSource(IPSource):
    """通过 IPPure 官网读取指定 IP；其数据接口需要页面动态签名。"""

    name = "ippure"
    page_url = "https://ippure.com/"

    def __init__(self, settings: Dict):
        super().__init__(settings)
        self._playwright = None
        self._browser = None
        self._browser_lock = asyncio.Lock()
        self._page_semaphore = asyncio.Semaphore(
            max(1, min(4, int(settings["concurrency"])))
        )
        # 失败原因统计：区分 Cloudflare 拦截、Chromium 启动失败、超时等
        self.failure_stats: Dict[str, int] = {}
        # 单 IP 全流程硬上限：new_page/close/json 等无内建超时的调用也被兜住
        self.total_budget = max(25, int(settings.get("ippure_total_timeout", 45)))
        self._consecutive_timeouts = 0

    def _record_failure(self, reason: str) -> None:
        key = reason[:80]
        self.failure_stats[key] = self.failure_stats.get(key, 0) + 1

    @staticmethod
    def parse_payload(ip: str, basic: Dict, risk: Dict) -> Optional[Dict]:
        if not all(isinstance(payload, dict) and payload.get("ok") is True
                   for payload in (basic, risk)):
            return None
        basic_data = basic.get("data") or {}
        risk_data = risk.get("data") or {}
        if str(basic_data.get("ip", "")) != ip:
            return None

        asn = basic_data.get("asn") or {}
        traits = basic_data.get("traits") or {}
        is_residential = as_bool(asn.get("is_residential"), None)
        if is_residential is None:
            ip_type = str(asn.get("type", "")).lower()
            if ip_type in ("hosting", "datacenter", "idc"):
                is_residential = False
            elif ip_type in ("residential", "isp"):
                is_residential = True
        is_broadcast = as_bool(traits.get("is_broadcast"), None)
        score = risk_data.get("risk_score")
        if is_residential is None or is_broadcast is None or score is None:
            return None
        try:
            score = int(float(score))
        except (TypeError, ValueError):
            return None
        if not 0 <= score <= 100:
            return None

        geo = basic_data.get("geo") or {}
        country_code = ""
        for provider in ("IP2Location", "MaxMind", "DB-IP"):
            location = geo.get(provider) or {}
            if location.get("country_code"):
                country_code = str(location["country_code"]).upper()
                break

        return {
            "ip": ip,
            "risk_score": score,
            "is_residential": is_residential,
            "is_datacenter": not is_residential,
            "is_broadcast": is_broadcast,
            # 该接口不提供 VPN 结论，VPN 由 ip-api 交叉检查。
            "is_vpn": None,
            "shared_users": None,
            "country": "",
            "country_code": country_code,
            "source": "ippure",
        }

    async def _restart_browser(self):
        """浏览器疑似卡死时强制重建：全部关闭调用限时，防止再挂起。"""
        async with self._browser_lock:
            browser, self._browser = self._browser, None
            if self._playwright is not None:
                if browser is not None:
                    try:
                        await asyncio.wait_for(browser.close(), timeout=8)
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(self._playwright.stop(), timeout=8)
                except Exception:
                    pass
                self._playwright = None

    async def _get_browser(self):
        async with self._browser_lock:
            if self._browser is not None and self._browser.is_connected():
                return self._browser
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise RuntimeError(
                    "缺少 playwright，请执行 pip install -r requirements.txt "
                    "并运行 python -m playwright install --with-deps chromium"
                ) from exc

            self._playwright = await asyncio.wait_for(
                async_playwright().start(), timeout=30
            )
            proxy = (
                self.settings.get("browser_proxy")
                or os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
                or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
            )
            try:
                self._browser = await asyncio.wait_for(
                    self._playwright.chromium.launch(
                        headless=True,
                        # 降低自动化特征，减少被 Cloudflare 之类的防护拦截的概率
                        args=["--disable-blink-features=AutomationControlled"],
                        proxy={"server": proxy} if proxy else None,
                    ),
                    timeout=60,
                )
            except Exception:
                await self._playwright.stop()
                self._playwright = None
                raise
            return self._browser

    async def check(self, session, ip: str) -> Optional[Dict]:
        # 复用一个浏览器进程；每个 IP 使用独立页面，最多并发 4 页。
        # 整个页面流程套硬性总超时：new_page/close 等调用一旦挂起（Actions
        # 环境的 Cloudflare 质询、渲染器卡死等）也能在预算内释放信号量，
        # 否则 4 个页面槽位被逐个占死后整条清洗管线死锁。
        try:
            payload = await asyncio.wait_for(
                self._check_page(ip), timeout=self.total_budget
            )
            self._consecutive_timeouts = 0
            return payload
        except asyncio.TimeoutError:
            self._consecutive_timeouts += 1
            self._record_failure(f"总超时(>{self.total_budget}s)")
            if self._consecutive_timeouts >= 8:
                self._record_failure("连续超时，重启浏览器")
                await self._restart_browser()
                self._consecutive_timeouts = 0
            return None
        except Exception as exc:
            self._consecutive_timeouts = 0
            self._record_failure(f"{type(exc).__name__}: {str(exc)}")
            return None

    async def _check_page(self, ip: str) -> Optional[Dict]:
        async with self._page_semaphore:
            async with self.limiter.acquire():
                pass
            page = None
            try:
                browser = await self._get_browser()
                page = await browser.new_page(
                    # 无头 Chromium 默认 UA 含 HeadlessChrome，是明显的 bot 特征
                    user_agent=(
                        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                    ),
                    locale="zh-CN",
                )
                await page.add_init_script(
                    "Object.defineProperty(navigator, 'webdriver', "
                    "{get: () => undefined});"
                )
                # 页面级超时必须远小于整体预算：站点被拦截/变慢时快速失败，
                # 让该 IP 降级为单源结果，避免上百个 IP 各耗 30s 拖垮整个 job
                timeout = (
                    max(8, int(self.settings.get("ippure_page_timeout", 15))) * 1000
                )
                basic_path = f"/api/info/ip-basic/{ip}"
                risk_path = f"/api/info/ip-risk/{ip}"

                def is_signed_response(response, path: str) -> bool:
                    return response.url.endswith(path) and bool(
                        response.request.headers.get("x-t")
                    )

                async with page.expect_response(
                    lambda response: is_signed_response(response, basic_path),
                    timeout=timeout,
                ) as basic_wait:
                    async with page.expect_response(
                        lambda response: is_signed_response(response, risk_path),
                        timeout=timeout,
                    ) as risk_wait:
                        response = await page.goto(
                            f"{self.page_url}?ip={ip}",
                            wait_until="domcontentloaded",
                            timeout=timeout,
                        )
                        if response is None or response.status != 200:
                            # 403/503 多为 Cloudflare 拦截或站点限流
                            self._record_failure(
                                f"页面 HTTP {response.status if response else 'none'}"
                            )
                            return None
                basic_response = await basic_wait.value
                risk_response = await risk_wait.value
                if basic_response.status != 200 or risk_response.status != 200:
                    self._record_failure(
                        f"API HTTP {basic_response.status}/{risk_response.status}"
                    )
                    return None
                basic = await basic_response.json()
                risk = await risk_response.json()
                message = ""
                for payload in (basic, risk):
                    if isinstance(payload, dict) and payload.get("ok") is not True:
                        message = str(payload.get("message") or "ok=false")
                        break
                if message:
                    # 例如配额用尽：The quota is exhausted, come back tomorrow
                    self._record_failure(f"API 拒绝({message})")
                    return None
                payload = self.parse_payload(ip, basic, risk)
                if payload is None:
                    self._record_failure("payload 不完整或字段变更")
                return payload
            except Exception as exc:
                self._record_failure(f"{type(exc).__name__}: {str(exc)}")
                return None
            finally:
                if page is not None:
                    try:
                        # close 也可能卡住（页面仍在加载/渲染器僵死），限时释放
                        await asyncio.wait_for(page.close(), timeout=5)
                    except Exception:
                        pass

    async def close(self):
        async with self._page_semaphore:
            if self.failure_stats:
                summary = ", ".join(
                    f"{key} x{count}"
                    for key, count in sorted(
                        self.failure_stats.items(), key=lambda kv: -kv[1]
                    )
                )
                print(f"🔍 ippure 失败统计: {summary}")
            if self._browser is not None:
                try:
                    await asyncio.wait_for(self._browser.close(), timeout=10)
                except Exception:
                    pass
                self._browser = None
            if self._playwright is not None:
                try:
                    await asyncio.wait_for(self._playwright.stop(), timeout=10)
                except Exception:
                    pass
                self._playwright = None


class IPAPISource(IPSource):
    name = "ipapi"
    url = "http://ip-api.com/json"
    fields = "status,country,countryCode,regionName,city,isp,as,asname,proxy,hosting,query"

    async def check(self, session, ip: str) -> Optional[Dict]:
        async with self.limiter.acquire():
            pass
        try:
            async with session.get(
                self.url + "/" + ip,
                params={"fields": self.fields, "lang": "zh-CN"},
            ) as resp:
                if resp.status != 200:
                    return None
                data = await resp.json()
        except Exception:
            return None

        if not isinstance(data, dict) or data.get("status") != "success":
            return None

        hosting = as_bool(data.get("hosting"), False)
        proxy = as_bool(data.get("proxy"), False)
        # 纯净度评分：普通住宅/家用 IP 最干净（10），普通机房 IP 稍高（20），
        # 被判为代理/VPN 的 IP 风险最高（95）。
        # 这样机房节点也能落进 purity_split(30) 以内的"绿/白"纯净桶。
        risk_score = 95 if proxy else (20 if hosting else 10)
        return {
            "ip": data.get("query", ip),
            "risk_score": risk_score,
            "is_residential": not hosting,
            "is_datacenter": hosting,
            # ip-api 不提供原生/广播判定，未知时绝不能默认写成“原生”。
            "is_broadcast": None,
            "is_vpn": proxy,
            "shared_users": None,
            "country": data.get("country", ""),
            "country_code": str(data.get("countryCode", "")).upper(),
            "isp": data.get("isp", ""),
            "asname": data.get("asname", ""),
            "source": self.name,
        }


SOURCES = {
    "ippure": IPPureSource,
    "ipapi": IPAPISource,
}


def merge_ip_results(results: List[Dict]) -> Optional[Dict]:
    """合并所有数据源；住宅/机房必须双源一致，冲突时拒绝输出。"""
    valid = [r for r in results if r]
    if not valid:
        return None

    merged = dict(valid[0])

    def ip_type(result: Dict) -> str:
        residential = as_bool(result.get("is_residential"), None)
        datacenter = as_bool(result.get("is_datacenter"), None)
        if residential is True and datacenter is not True:
            return "residential"
        if datacenter is True and residential is not True:
            return "datacenter"
        return "unknown"

    types = [ip_type(r) for r in valid]
    known_types = {t for t in types if t != "unknown"}
    merged["classification_conflict"] = len(known_types) > 1
    merged["type_verified"] = (
        len(valid) >= 2 and len(known_types) == 1
        and all(t != "unknown" for t in types)
    )
    verified_type = next(iter(known_types)) if len(known_types) == 1 else ""
    merged["is_residential"] = verified_type == "residential"
    merged["is_datacenter"] = verified_type == "datacenter"

    native_values = [
        as_bool(r.get("is_broadcast"), None) for r in valid
        if as_bool(r.get("is_broadcast"), None) is not None
    ]
    merged["native_conflict"] = len(set(native_values)) > 1
    merged["is_broadcast"] = native_values[0] if native_values and not merged["native_conflict"] else None

    scores = []
    for result in valid:
        try:
            scores.append(int(float(result.get("risk_score"))))
        except (TypeError, ValueError):
            continue
    merged["risk_score"] = max(scores) if scores else None
    merged["is_vpn"] = any(as_bool(r.get("is_vpn"), False) for r in valid)
    merged["shared_users"] = next(
        (r.get("shared_users") for r in valid if r.get("shared_users") is not None), None
    )

    geo_source = next(
        (r for r in valid if r.get("source") == "ipapi" and r.get("country")),
        valid[0],
    )
    merged["country"] = str(geo_source.get("country") or "").strip()
    merged["country_code"] = str(geo_source.get("country_code") or "").upper()
    # 仅 ippure 成功时没有中文地区名，用国家代码兜底，保证降级输出仍有地区可用
    if not merged["country"] and merged["country_code"]:
        merged["country"] = merged["country_code"]
    country_codes = {
        str(r.get("country_code")).upper() for r in valid if r.get("country_code")
    }
    merged["country_conflict"] = len(country_codes) > 1
    merged["source"] = "+".join(str(r.get("source", "unknown")) for r in valid)
    merged["source_count"] = len(valid)
    merged["cache_version"] = CACHE_VERSION
    return merged


class IPChecker:
    def __init__(self, settings: Dict):
        self.settings = settings
        self.sources = [
            SOURCES[name](settings)
            for name in settings["sources"]
            if name in SOURCES
        ]
        if not self.sources:
            raise RuntimeError("没有可用的 IP 检测数据源，请检查 config/settings.yaml 的 sources")
        self.cache: Dict[str, Optional[Dict]] = {}
        self._ip_locks: Dict[str, asyncio.Lock] = {}
        self.cache_file = settings.get("ip_cache_file", "output/ip_cache.json")
        self._load_disk_cache()

    def _load_disk_cache(self):
        try:
            if os.path.exists(self.cache_file):
                with open(self.cache_file, encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    # 旧缓存可能包含 ip-api 默认“原生”等错误结论，直接弃用。
                    self.cache = {
                        str(k): v for k, v in data.items()
                        if isinstance(v, dict)
                        and v.get("cache_version") == CACHE_VERSION
                        and v.get("source_count") == len(self.sources)
                    }
        except Exception:
            self.cache = {}

    def save_disk_cache(self):
        os.makedirs(os.path.dirname(self.cache_file) or ".", exist_ok=True)
        try:
            with open(self.cache_file, "w", encoding="utf-8") as fh:
                json.dump(self.cache, fh, ensure_ascii=False)
        except Exception:
            pass

    async def check(self, session, ip: str) -> Optional[Dict]:
        if ip in self.cache:
            return self.cache[ip]
        lock = self._ip_locks.setdefault(ip, asyncio.Lock())
        async with lock:
            # 等待同 IP 的前一个任务完成后再查缓存，避免重复请求和结果覆盖。
            if ip in self.cache:
                return self.cache[ip]
            results = []
            for source in self.sources:
                try:
                    result = await source.check(session, ip)
                except Exception:
                    result = None
                if result is not None:
                    results.append(result)
            merged = merge_ip_results(results)
            # 只缓存本轮所有配置源均已返回的结果；单源临时失败必须在下轮重试。
            if merged and merged.get("source_count") == len(self.sources):
                self.cache[ip] = merged
            else:
                self.cache.pop(ip, None)
            return merged

    async def close(self):
        for source in self.sources:
            close = getattr(source, "close", None)
            if close is not None:
                await close()


class NodeProcessor:
    def __init__(self, settings: Dict):
        self.settings = settings
        self.checker = IPChecker(settings)
        self.dns_cache: Dict[str, Optional[str]] = {}
        self.stats = {
            "total": 0,
            "filtered": 0,
            "risky": 0,
            "clean": 0,
            "ip_only": 0,
            "domain_only": 0,
            "unknown": 0,
        }
        self.filtered_log: List[str] = []
        self.risky_log: List[str] = []
        self.results: List[Dict] = []

    async def resolve_ip(self, host: str, loop) -> Optional[str]:
        if IPV4_RE.match(host):
            return host
        if host in self.dns_cache:
            return self.dns_cache[host]
        try:
            # getaddrinfo 无内建超时；解析器黑洞时逐个拖死整批节点
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, None, family=socket.AF_INET,
                                 proto=socket.IPPROTO_TCP),
                timeout=10,
            )
            ip = infos[0][4][0]
        except Exception:
            ip = None
        self.dns_cache[host] = ip
        return ip

    def describe(self, info: Optional[Dict]) -> Tuple[str, str, str]:
        if not info:
            return "❓", "未知", "未知"
        attr = "❓"
        if info.get("is_residential"):
            attr = "住宅"
        elif info.get("is_datacenter"):
            attr = "机房"
        src = "❓"
        if info.get("is_broadcast") is not None:
            src = "广播" if info.get("is_broadcast") else "原生"
        elif info.get("source_count") == 1:
            # 单源降级：ip-api 不提供原生结论，不得冒充双源校验
            src = "单源"
        emoji = purity_emoji(info.get("risk_score"))
        return emoji, attr, src

    def build_label(self, emoji: str, attr: str, src: str, shared: Optional[str]) -> str:
        info = f"{attr}|{src}"
        if info == "❓|❓":
            info = "未知"
        return f"【{emoji}{shared or ''} {info}】"

    def apply_label(self, node: Node, label: str) -> str:
        raw = node.raw
        body, _remark = _split_remark(raw)
        return f"{body}#{label} {node.remark}"

    async def process_one(self, node: Node, session, loop) -> Tuple[Optional[str], Dict]:
        ip = await self.resolve_ip(node.host, loop)

        info = None
        if ip:
            try:
                info = await self.checker.check(session, ip)
            except Exception:
                info = None

        emoji, attr, src = self.describe(info)
        shared = shared_emoji(info.get("shared_users")) if info else ""
        label = self.build_label(emoji, attr, src, shared)
        risk_score = info.get("risk_score") if info else None
        is_vpn = bool(info.get("is_vpn")) if info else False

        record = {
            "protocol": node.protocol,
            "remark": node.remark,
            "host": node.host,
            "port": node.port,
            "ip": ip or "❓",
            "raw": node.raw,
            "remark_old": node.remark,
            "risk_score": risk_score,
            "fraud_score": risk_score,
            "is_residential": bool(info.get("is_residential")) if info else None,
            "is_datacenter": bool(info.get("is_datacenter")) if info else None,
            "is_broadcast": info.get("is_broadcast") if info else None,
            "is_vpn": is_vpn,
            "shared_users": info.get("shared_users") if info else None,
            "country": (info or {}).get("country", ""),
            "country_code": (info or {}).get("country_code", ""),
            "source": (info or {}).get("source", ""),
            "source_count": (info or {}).get("source_count", 0),
            "type_verified": (info or {}).get("type_verified", False),
            "classification_conflict": (info or {}).get("classification_conflict", False),
            "country_conflict": (info or {}).get("country_conflict", False),
            "native_conflict": (info or {}).get("native_conflict", False),
            "emoji": emoji,
            "attr": attr,
            "ip_src": src,
            "label": label,
            "full_string": label,
            "out": self.apply_label(node, label),
            "rating": emoji,
            "attr_cn": attr,
            "src_cn": src,
            "should_filter": False,
            "filter_reason": "",
        }

        if not ip:
            self.stats["unknown"] += 1
            record["risk_level"] = "UNKNOWN"
            return self.apply_label(node, label), record

        if self.settings["filter_blacklist"] and ip in set(self.settings["blacklist_ips"]):
            record["should_filter"] = True
            record["risk_level"] = "UNKNOWN"
            record["filter_reason"] = "IP 黑名单"
            return None, record

        validation_reason = ""
        if info:
            if record["classification_conflict"]:
                validation_reason = "住宅/机房属性在多数据源间冲突"
            elif record["country_conflict"]:
                validation_reason = "国家/地区在多数据源间冲突"
            elif record["native_conflict"] or record["is_broadcast"] is True:
                validation_reason = "非原生或原生属性冲突"
        if validation_reason:
            record["risk_level"] = "RISKY"
            record["should_filter"] = True
            record["filter_reason"] = validation_reason
            return None, record

        risk_level = "CLEAN"
        if is_vpn:
            risk_level = "RISKY"
            record["filter_reason"] = "VPN 节点"
            if self.settings["filter_vpn"]:
                record["should_filter"] = True
        elif (risk_score is not None and risk_score > self.settings["risk_threshold"]):
            risk_level = "RISKY"
            record["filter_reason"] = f"风险分数过高 ({int(risk_score)}%)"
            if self.settings["filter_risky"]:
                record["should_filter"] = True
        record["risk_level"] = risk_level

        return self.apply_label(node, label), record

    async def process(self, nodes: List[Node]) -> Tuple[List[str], List[Dict], List[str]]:
        self.stats["total"] = len(nodes)
        sem = asyncio.Semaphore(max(1, self.settings["concurrency"]))
        loop = asyncio.get_event_loop()
        connector = aiohttp.TCPConnector(limit=max(1, self.settings["concurrency"]))
        headers = {"User-Agent": self.settings["user_agent"]}
        final_nodes: List[str] = []
        risky_nodes: List[str] = []
        unique: Dict[str, str] = {}

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self.settings["request_timeout"]),
            connector=connector,
            headers=headers,
            trust_env=True,
        ) as session:
            async def worker(node: Node):
                async with sem:
                    return await self.process_one(node, session, loop)

            tasks = [asyncio.create_task(worker(node)) for node in nodes]
            # 看门狗：超过预算后剩余节点按未知处理，保证在 job 超时前
            # 一定走到产出与写库阶段，而不是被 Actions 半路掐死。
            watchdog = int(self.settings.get("clean_watchdog_seconds", 0))
            deadline = loop.time() + watchdog if watchdog > 0 else None
            # 单节点硬上限：兜住任何未被内层超时覆盖的挂起
            node_budget = max(30, int(self.settings.get("node_timeout", 180)))

            for idx, (node, task) in enumerate(zip(nodes, tasks), 1):
                if idx % 25 == 0 or idx == len(nodes):
                    print(f"  处理中: {idx}/{len(nodes)}", end="\r", flush=True)

                if IPV4_RE.match(node.host):
                    self.stats["ip_only"] += 1
                else:
                    self.stats["domain_only"] += 1

                if deadline is not None and loop.time() > deadline:
                    remaining = len(nodes) - (idx - 1)
                    print(
                        f"\n⏰ 清洗看门狗触发 (>{watchdog}s)：剩余 {remaining} 个节点按未知处理",
                        flush=True,
                    )
                    for pending in tasks[idx - 1:]:
                        pending.cancel()
                    for rest in nodes[idx - 1:]:
                        self.results.append({
                            "protocol": rest.protocol, "remark": rest.remark,
                            "host": rest.host, "port": rest.port, "ip": "❓",
                            "risk_score": None, "emoji": "❓", "attr": "未知",
                            "ip_src": "未知", "source": "", "country": "",
                            "should_filter": False, "filter_reason": "清洗超时",
                            "risk_level": "UNKNOWN", "label": "",
                            "fraud_score": None, "is_vpn": False,
                            "is_residential": None, "is_datacenter": None,
                            "is_broadcast": None, "shared_users": None,
                            "out": rest.raw, "raw": rest.raw,
                        })
                    break

                try:
                    labeled, record = await asyncio.wait_for(task, node_budget)
                except asyncio.TimeoutError:
                    print(f"\n⚠️ 节点处理超时({node_budget}s): {node.remark[:60]}")
                    record = {
                        "protocol": node.protocol, "remark": node.remark, "host": node.host,
                        "port": node.port, "ip": "❓", "risk_score": None, "emoji": "❓",
                        "attr": "未知", "ip_src": "未知", "source": "", "country": "",
                        "should_filter": False, "filter_reason": "节点处理超时",
                        "risk_level": "UNKNOWN", "label": "", "fraud_score": None,
                        "is_vpn": False, "is_residential": None, "is_datacenter": None,
                        "is_broadcast": None, "shared_users": None,
                        "out": node.raw, "raw": node.raw,
                    }
                    labeled = node.raw
                except Exception as e:
                    print(f"\n⚠️ 处理节点失败: {str(e)[:120]}")
                    record = {
                        "protocol": node.protocol, "remark": node.remark, "host": node.host,
                        "port": node.port, "ip": "❓", "risk_score": None, "emoji": "❓",
                        "attr": "未知", "ip_src": "未知", "source": "", "country": "",
                        "should_filter": False, "filter_reason": "", "risk_level": "UNKNOWN",
                        "label": "", "fraud_score": None, "is_vpn": False,
                        "is_residential": None, "is_datacenter": None, "is_broadcast": None,
                        "shared_users": None, "out": node.raw, "raw": node.raw,
                    }
                    labeled = node.raw

                self.results.append(record)

                if record["should_filter"]:
                    self.stats["filtered"] += 1
                    self.filtered_log.append(
                        f"[{record['filter_reason']}] {record['remark']} | "
                        f"IP: {record['ip']} | 分数: {record['fraud_score']}"
                    )
                    continue

                if record["risk_level"] == "RISKY":
                    self.stats["risky"] += 1
                    risky_nodes.append(labeled)
                    self.risky_log.append(
                        f"[风险保留] {record['remark']} | IP: {record['ip']} | "
                        f"分数: {record['fraud_score']} | {record['filter_reason'] or '风险标记'}"
                    )
                else:
                    self.stats["clean"] += 1

                # 订阅输出必须保留每一个不同的节点串（同一服务器常有多个 uuid/协议），
                # 因此按节点原文去重，IP 层面的重复只靠 checker 缓存避免重复查询
                key = node.raw
                if key not in unique:
                    unique[key] = labeled
                    final_nodes.append(labeled)

        self.checker.save_disk_cache()
        close_checker = getattr(self.checker, "close", None)
        if close_checker is not None:
            await close_checker()

        print("\n")
        return final_nodes, self.results, risky_nodes


QUIC_PROTOCOLS = ("tuic://", "hysteria://", "hysteria2://", "hy2://", "hy://")


def _protocol_uses_tls(node) -> bool:
    """判断该节点是否用 TLS 承载（这类节点做 TCP 探测后还需 TLS 握手确认）"""
    p = node.protocol
    if p == "trojan://":
        return True
    if p == "vless://":
        q = node.raw.split("?", 1)[1] if "?" in node.raw else ""
        return bool(re.search(r"security=(?:tls|xtls)", q))
    if p in ("ss://", "ssr://"):
        q = node.raw.split("?", 1)[1] if "?" in node.raw else ""
        return "tls" in q
    return False


class ReachabilityProber:
    """清洗前的可达性预过滤。

    - TCP 协议：TCP 连接失败即判死
    - TLS 协议（vless-tls / trojan / ss-tls）：TCP 通但 TLS 握手失败判死
    - QUIC 协议（tuic / hysteria* / hy2 / hy）：只做 TCP 探测，失败不判死，
      因为 QUIC 服务器可能不监听 TCP，避免误杀
    """

    def __init__(self, settings: Dict):
        self.timeout = max(1, settings.get("probe_timeout", 5))
        self.do_tls = settings.get("probe_tls", True)
        self.sem = asyncio.Semaphore(max(1, settings.get("concurrency", 16)))

    async def _tcp(self, host: str, port) -> None:
        r, w = await asyncio.wait_for(
            asyncio.open_connection(host, int(port)), self.timeout
        )
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass

    async def _tls(self, host: str, port) -> None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        r, w = await asyncio.wait_for(
            asyncio.open_connection(host, int(port), ssl=ctx, server_hostname=host),
            self.timeout,
        )
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass

    async def probe(self, node) -> Tuple[bool, str]:
        async with self.sem:
            host, port = node.host, node.port
            try:
                await self._tcp(host, port)
            except Exception:
                if node.protocol in QUIC_PROTOCOLS:
                    return True, "QUIC 未验证"
                return False, "TCP 不通"
            if self.do_tls and _protocol_uses_tls(node):
                try:
                    await self._tls(host, port)
                except Exception:
                    return False, "TLS 握手失败"
            return True, "可达"


def extract_node_lines(text: str) -> List[str]:
    lines: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        lines.append(line)
    return lines


def read_raw_nodes(path: str) -> List[str]:
    with open(path, encoding="utf-8") as f:
        return f.read()


def is_base64_block(text: str) -> bool:
    """判断一行是否为 base64 订阅块（长串、只含 base64 字母表、无协议头）。"""
    if len(text) < 16:
        return False
    if "://" in text:
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9+/=\s]+", text))


def rebuild_sources(results: List[Dict], settings: Dict) -> Dict:
    """维护 config/sources.txt，使其成为自维护的节点池。

    写回（由本次清洗结果驱动）：
    - 纯净度 <= purity_split 的节点（含从订阅 URL/base64 解码出来的）
    - 可达但未知（无检测结果）的节点
    删除：
    - base64 块（已解码完毕）、无法连接的节点、纯净度高于 purity_split 的节点、
      命中黑名单/风险的节点
    - 订阅 URL 仅在 keep_source_urls 关闭时删除；默认保留，让节点池每轮
      都能从订阅补充新节点，避免存量节点自我淘汰后池子枯竭
    保留：注释、空行、无法解析的行（按未知处理）
    返回统计字典。
    """
    sources_file = settings["sources_file"]
    split = settings["purity_split"]
    protocols = settings["protocols"]

    keep_clean: Dict[str, str] = {}
    keep_unknown: Dict[str, str] = {}
    for r in results:
        if r.get("should_filter"):
            continue
        raw = r.get("raw")
        if not raw:
            continue
        score = r.get("risk_score")
        if score is not None and int(score) <= split:
            keep_clean[raw] = raw
        elif score is None:
            keep_unknown[raw] = raw

    preamble: List[str] = []
    removed = 0
    if os.path.exists(sources_file):
        with open(sources_file, encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    preamble.append(line)
                    continue
                low = stripped.lower()
                if low.startswith(("http://", "https://")):
                    if settings.get("keep_source_urls", True):
                        preamble.append(line)
                    else:
                        removed += 1
                    continue
                if is_base64_block(stripped):
                    removed += 1
                    continue
                node = parse_node(stripped, protocols)
                if node is None:
                    # 能识别协议头但主机/格式无效的是坏节点，不作为普通未知行保留。
                    if low.startswith(tuple(p.lower() for p in protocols)):
                        removed += 1
                    else:
                        preamble.append(line)
                    continue
                if node.raw in keep_clean or node.raw in keep_unknown:
                    continue
                removed += 1

    with open(sources_file, "w", encoding="utf-8") as f:
        f.writelines(preamble)
        for raw in keep_clean.values():
            f.write(raw + "\n")
        for raw in keep_unknown.values():
            f.write(raw + "\n")

    return {"clean": len(keep_clean), "unknown": len(keep_unknown), "removed": removed}


def is_output_eligible(record: Dict, split: int, allow_fallback: bool = True) -> bool:
    """双源一致、明确原生且地区可用的低风险节点才输出。

    开启降级（allow_fallback）时，单源成功且低风险的节点也可输出，
    但必须满足：未命中过滤规则、属性明确、地区可用、未明确判定为广播。
    """
    try:
        clean = record.get("risk_score") is not None and int(record["risk_score"]) <= split
    except (TypeError, ValueError):
        clean = False
    if not clean or record.get("should_filter"):
        return False
    if not (record.get("is_residential") or record.get("is_datacenter")):
        return False
    region = (
        str(record.get("country") or "").strip()
        or str(record.get("country_code") or "").strip()
    )
    if not region:
        return False
    if record.get("type_verified"):
        return record.get("is_broadcast") is False
    if allow_fallback and record.get("source_count") == 1:
        return record.get("is_broadcast") is not True
    return False


def build_outputs(results: List[Dict], split: int, allow_fallback: bool = True) -> Tuple[List[str], List[str]]:
    """按真实检测地区重新命名，并用序号避免同地区节点重名。"""
    home_nodes = []
    dc_nodes = []
    location_counts = {}
    for record in results:
        if not is_output_eligible(record, split, allow_fallback):
            continue
        country = (
            str(record.get("country") or "").strip()
            or str(record.get("country_code") or "").strip()
        )
        location_counts[country] = location_counts.get(country, 0) + 1
        display_name = f"{record['label']} {country} {location_counts[country]:02d}"
        record["display_name"] = display_name
        record["out"] = replace_remark(record["raw"], display_name)
        if record.get("is_residential"):
            home_nodes.append(record["out"])
        else:
            dc_nodes.append(record["out"])
    return home_nodes, dc_nodes


def rebuild_node_file(results: List[Dict], settings: Dict) -> Dict:
    """Node file 只保留可输出的合格 proxies，其余配置和节点全部删除。"""
    path = settings.get("node_file", "config/Node file")
    if not os.path.exists(path):
        return {"total": 0, "kept": 0, "removed": 0}
    if yaml is None:
        raise RuntimeError("缺少 pyyaml，无法维护 Clash 节点文件")

    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    proxies = data.get("proxies", [])
    if not isinstance(proxies, list):
        raise ValueError(f"{path} 中缺少有效的 proxies 列表")

    split = settings["purity_split"]
    allow_fallback = bool(settings.get("allow_single_source_fallback", True))
    if proxies and results and not any(
        is_output_eligible(r, split, allow_fallback) for r in results
    ):
        raise RuntimeError("本轮没有任何可输出节点，为避免 API 故障误清空，拒绝回写 Node file")

    result_by_raw = {r.get("raw"): r for r in results if r.get("raw")}
    kept = []
    seen = set()
    for proxy in proxies:
        raw = clash_proxy_to_uri(proxy)
        record = result_by_raw.get(raw)
        if not raw or raw in seen or not record or not is_output_eligible(record, split, allow_fallback):
            continue
        seen.add(raw)
        cleaned = dict(proxy)
        cleaned["name"] = record["display_name"]
        kept.append(cleaned)

    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump({"proxies": kept}, f, allow_unicode=True, sort_keys=False)
    return {"total": len(proxies), "kept": len(kept), "removed": len(proxies) - len(kept)}


async def main():
    print("=" * 70)
    print("🚀 节点清洗脚本 (clash-ip-checker 风格标注版)")
    print("=" * 70)

    settings = load_settings()
    print(f"🔧 数据源顺序: {' -> '.join(settings['sources'])}")
    print(f"🔧 风险阈值: {settings['risk_threshold']} | 过滤风险节点: {settings['filter_risky']}")

    if not AIOHTTP_AVAILABLE:
        raise RuntimeError("缺少 aiohttp，请先执行 pip install -r requirements.txt")

    if not os.path.exists(INPUT):
        print(f"❌ 没有找到输入文件: {INPUT}")
        return

    text = read_raw_nodes(INPUT)
    print(f"📊 原始文件大小: {len(text)} 字节")

    raw_lines = extract_node_lines(text)
    nodes: List[Node] = []
    seen = set()
    for line in raw_lines:
        node = parse_node(line, settings["protocols"])
        if node is None:
            continue
        if node.raw in seen:
            continue
        seen.add(node.raw)
        nodes.append(node)

    print(f"📝 发现节点: {len(nodes)} 个")
    if not nodes:
        raise RuntimeError(
            "原始文件中没有可识别节点；为避免误用旧输出或覆盖订阅结果，已中止本轮任务"
        )

    dead_hostport: set = set()
    if settings.get("probe_reachability"):
        print("🛰 正在探测节点可达性...", flush=True)
        prober = ReachabilityProber(settings)
        alive: List[Node] = []
        dead: List[Tuple[Node, str]] = []

        async def _probe_one(node: Node) -> None:
            ok, note = await prober.probe(node)
            if ok:
                alive.append(node)
            else:
                dead.append((node, note))

        await asyncio.gather(*[_probe_one(n) for n in nodes])
        nodes = alive
        if not nodes:
            raise RuntimeError(
                "可达性探测后没有存活节点；保留上一轮输出，不执行清空或回写"
            )
        dead_hostport = {(node.host.lower(), str(node.port)) for node, _ in dead}
        print(f"  🚫 不可达节点: {len(dead)}", flush=True)

    processor = NodeProcessor(settings)
    processor.stats["dead"] = len(dead_hostport)
    final_nodes, results, _risky_nodes = await processor.process(nodes)

    print("\n" + "=" * 70)
    print("📊 处理统计:")
    print("=" * 70)
    print(f"✅ 总节点数:   {processor.stats['total']}")
    print(f"🛰  不可达:     {processor.stats.get('dead', 0)}")
    print(f"🌐 IP 直连:     {processor.stats['ip_only']}")
    print(f"📍 域名解析:    {processor.stats['domain_only']}")
    print(f"✓ 正常节点:     {processor.stats['clean']}")
    print(f"⚠️  风险节点:   {processor.stats['risky']}")
    print(f"❌ 已过滤:     {processor.stats['filtered']}")
    print(f"❔ 无法解析:   {processor.stats['unknown']}")
    print(f"🔄 去重后输出:  {len(final_nodes)}")

    os.makedirs("output", exist_ok=True)

    # 输出条件不变：风险分 <= split，分住宅/机房；另加双源、原生和地区校验。
    # 开启降级时，单源成功的低风险节点也可输出（标注"单源"）。
    split = settings["purity_split"]
    allow_fallback = bool(settings.get("allow_single_source_fallback", True))
    home_nodes, dc_nodes = build_outputs(results, split, allow_fallback)
    if not (home_nodes or dc_nodes):
        raise RuntimeError(
            "本轮没有满足输出条件的节点；保留上一轮订阅文件和 sources.txt，避免空结果覆盖"
        )

    with open(HOME_OUTPUT, "w", encoding="utf-8") as f:
        for node in home_nodes:
            f.write(node + "\n")
    print(f"🏠 原生家宽(纯净度<={split}%): {HOME_OUTPUT} ({len(home_nodes)} 条)")

    with open(DC_OUTPUT, "w", encoding="utf-8") as f:
        for node in dc_nodes:
            f.write(node + "\n")
    print(f"🏢 原生机房(纯净度<={split}%): {DC_OUTPUT} ({len(dc_nodes)} 条)")

    # sources.txt 保持原策略；Node file 严格到“只保留本次可输出节点”。
    if settings.get("reverse_delete_sources"):
        node_stats = rebuild_node_file(results, settings)
        print(
            f"🗑  维护 {settings.get('node_file', 'config/Node file')}: "
            f"保留 {node_stats['kept']} / 删除 {node_stats['removed']}"
        )
        stats = rebuild_sources(results, settings)
        print(
            f"🗑  维护 sources.txt: 删除 {stats['removed']} 条"
            f"（URL/base64 与死/脏节点），写回 纯净 {stats['clean']} / 未知 {stats['unknown']}"
        )
    else:
        print("🗑  sources.txt 与 Node file 维护已关闭 (reverse_delete_sources: false)")

    print("=" * 70)
    print("✨ 所有任务完成！")
    print("=" * 70)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as e:
        # 必须以非零退出码结束，让 GitHub Actions 在 Clean Nodes 步骤就
        # 展示真实失败原因，而不是把失败推迟到输出校验阶段
        print(f"❌ 未捕获异常: {e}")
        sys.exit(1)
