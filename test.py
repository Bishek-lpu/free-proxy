"""
Async proxy checker  (http / https / socks4 / socks5 + SSL check)
------------------------------------------------------------------
Tests thousands of proxies concurrently, 100 at a time, and collects for every
working proxy:

    protocol   -> "http" | "https" | "socks4" | "socks5"  (the one that actually worked)
    anonymity  -> "elite" | "anonymous" | "transparent"
    ssl        -> True if HTTPS sites work through the proxy (valid certificate)
    iso_code   -> ISO 3166-1 alpha-2 country code
    country, city, isp
    latency    -> round-trip time through the proxy, in ms

Accepted input formats (one per line or in a Python list):
    socks5://5.255.99.75:1080
    socks4://1.2.3.4:4145
    http://1.2.3.4:8080
    https://1.2.3.4:443          (TLS to the proxy; falls back to plain http if TLS fails)
    socks5h:// / socks4a://      (remote DNS variants)
    http://user:pass@1.2.3.4:8080
    1.2.3.4:8080                 (no scheme -> every protocol is tried automatically)

Install:
    pip install aiohttp aiohttp-socks

Usage:
    python proxy_checker.py                         # reads proxies.txt
    python proxy_checker.py list.txt -b 200 -t 8
    python proxy_checker.py list.txt --ssl-only     # keep only proxies with SSL
Or from Python:
    from proxy_checker import run
    results = asyncio.run(run(["socks5://5.255.99.75:1080", ...]))
"""

import argparse
import asyncio
import csv
import json
import ssl
import time
from dataclasses import asdict, dataclass
from typing import Optional
from urllib.parse import unquote, urlsplit

import aiohttp
from aiohttp_socks import ProxyConnector, ProxyType
from proxy import filter_proxyscrape_proxies, get_proxyscrape_proxies

# ---------------------------------------------------------------- settings
BATCH_SIZE = 100   # how many proxies are tested at the same time
TIMEOUT = 10       # seconds per request

# Plain-HTTP page that echoes headers + IP -> anonymity + latency.
JUDGE_URL = "http://httpbin.org/get"
# HTTPS page (certificate is verified) -> SSL support.
SSL_JUDGE_URL = "https://httpbin.org/get"
# Your real IP (fetched once, without proxy) -> detects transparent proxies.
REAL_IP_URL = "https://api.ipify.org?format=json"
# Free geo lookup, 100 IPs per request, 15 requests/min.
GEO_BATCH_URL = "http://ip-api.com/batch?fields=status,query,country,countryCode,city,isp"

# Order tried for lines with no scheme ("1.2.3.4:8080").
AUTO_PROTOCOLS = ("socks5", "socks4", "http", "https")

# scheme -> (ProxyType, TLS to proxy?, remote DNS)
SCHEMES = {
    "http":    (ProxyType.HTTP,   False, None),
    "https":   (ProxyType.HTTP,   True,  None),
    "socks4":  (ProxyType.SOCKS4, False, None),
    "socks4a": (ProxyType.SOCKS4, False, True),
    "socks5":  (ProxyType.SOCKS5, False, None),
    "socks5h": (ProxyType.SOCKS5, False, True),
}

# Headers that reveal a proxy is in the middle.
PROXY_HEADERS = {
    "via", "x-forwarded-for", "forwarded", "forwarded-for", "x-forwarded",
    "x-real-ip", "proxy-connection", "x-proxy-id", "client-ip", "x-client-ip",
    "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-proxy-connection",
}

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120 Safari/537.36"}

# TLS to an "https" proxy itself: free proxies use self-signed certs, so don't verify.
# (The target site's certificate IS verified - that's what the ssl check measures.)
PROXY_TLS_CTX = ssl.create_default_context()
PROXY_TLS_CTX.check_hostname = False
PROXY_TLS_CTX.verify_mode = ssl.CERT_NONE


@dataclass
class ProxyInfo:
    proxy: str
    protocol: str
    anonymity: str   # e.g., "elite", "anonymous", "transparent"
    ssl: bool        # HTTPS works through this proxy
    iso_code: str    # ISO 3166-1 alpha-2 country code
    country: str
    city: str
    isp: str
    latency: int     # in milliseconds
    exit_ip: str = ""


@dataclass
class ParsedProxy:
    raw: str
    schemes: tuple[str, ...]
    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None


# ---------------------------------------------------------------- parsing
def parse_proxy(line: str) -> Optional[ParsedProxy]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    has_scheme = "://" in line
    try:
        u = urlsplit(line if has_scheme else f"auto://{line}")
        scheme = u.scheme.lower()
        if not u.hostname or not u.port:
            return None
        if has_scheme and scheme not in SCHEMES:
            return None
        return ParsedProxy(
            raw=line,
            schemes=(scheme,) if has_scheme else AUTO_PROTOCOLS,
            host=u.hostname,
            port=u.port,
            username=unquote(u.username) if u.username else None,
            password=unquote(u.password) if u.password else None,
        )
    except ValueError:
        return None


# ---------------------------------------------------------------- detection
def detect_anonymity(judge_data: dict, real_ip: Optional[str]) -> str:
    headers = {k.lower(): str(v) for k, v in judge_data.get("headers", {}).items()}
    origin = str(judge_data.get("origin", ""))
    everything = origin + " " + " ".join(headers.values())

    if real_ip and real_ip in everything:
        return "transparent"          # your real IP leaked
    if PROXY_HEADERS & headers.keys():
        return "anonymous"            # IP hidden, but says it's a proxy
    return "elite"                    # looks like a normal visitor


def exit_ip_from(judge_data: dict) -> str:
    # httpbin "origin" may be "a, b" when X-Forwarded-For was added; last = exit IP
    return str(judge_data.get("origin", "")).split(",")[-1].strip()


async def get_real_ip() -> Optional[str]:
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as s:
            async with s.get(REAL_IP_URL) as r:
                return (await r.json(content_type=None)).get("ip")
    except Exception:
        print("! Could not get your real IP - transparent proxies may show as 'anonymous'.")
        return None


# ---------------------------------------------------------------- requests
async def timed_get(session: aiohttp.ClientSession, url: str, **kw) -> Optional[tuple[int, dict]]:
    """GET url -> (latency_ms, json) or None on any failure."""
    try:
        start = time.perf_counter()
        async with session.get(url, headers=UA, **kw) as resp:
            if resp.status != 200:
                return None
            data = await resp.json(content_type=None)
        if not isinstance(data, dict):
            return None
        return int((time.perf_counter() - start) * 1000), data
    except Exception:
        return None


def socks_connector(p: ParsedProxy, scheme: str) -> ProxyConnector:
    ptype, tls, rdns = SCHEMES[scheme]
    return ProxyConnector(
        host=p.host, port=p.port, proxy_type=ptype,
        username=p.username, password=p.password, rdns=rdns,
        proxy_ssl=PROXY_TLS_CTX if tls else None,
    )


async def http_judge(p: ParsedProxy, scheme: str) -> Optional[tuple[int, dict]]:
    """Plain-HTTP judge request.
    http/https proxies: real forward-proxy request (GET http://...), so the proxy
    can add Via / X-Forwarded-For headers -> anonymity is detectable.
    socks proxies: through the socks tunnel."""
    timeout = aiohttp.ClientTimeout(total=TIMEOUT)
    if scheme in ("http", "https"):
        auth = aiohttp.BasicAuth(p.username, p.password or "") if p.username else None
        async with aiohttp.ClientSession(timeout=timeout) as s:
            # ssl=False only affects TLS to an https proxy here (target is plain http)
            return await timed_get(s, JUDGE_URL, proxy=f"{scheme}://{p.host}:{p.port}",
                                   proxy_auth=auth, ssl=False)
    async with aiohttp.ClientSession(connector=socks_connector(p, scheme), timeout=timeout) as s:
        return await timed_get(s, JUDGE_URL)


async def ssl_judge(p: ParsedProxy, scheme: str) -> Optional[tuple[int, dict]]:
    """HTTPS judge with certificate verification (CONNECT tunnel for http/https)."""
    timeout = aiohttp.ClientTimeout(total=TIMEOUT)
    async with aiohttp.ClientSession(connector=socks_connector(p, scheme), timeout=timeout) as s:
        return await timed_get(s, SSL_JUDGE_URL)


async def try_protocol(p: ParsedProxy, scheme: str, real_ip: Optional[str]) -> Optional[dict]:
    plain, secure = await asyncio.gather(
        asyncio.wait_for(http_judge(p, scheme), TIMEOUT + 2),
        asyncio.wait_for(ssl_judge(p, scheme), TIMEOUT + 2),
        return_exceptions=True,
    )
    plain = plain if isinstance(plain, tuple) else None
    secure = secure if isinstance(secure, tuple) else None
    if not plain and not secure:
        return None

    if plain:
        latency, data = plain
        anonymity = detect_anonymity(data, real_ip)
    else:
        # Only HTTPS works: proxy can't inject headers into TLS, just compare IPs
        latency, data = secure
        anonymity = "transparent" if real_ip and real_ip in str(data.get("origin")) else "elite"

    return {
        "protocol": "https" if scheme == "https" else scheme.rstrip("ah"),
        "latency": latency,
        "anonymity": anonymity,
        "ssl": secure is not None,
        "exit_ip": exit_ip_from(data),
    }


async def check_proxy(p: ParsedProxy, real_ip: Optional[str], sem: asyncio.Semaphore) -> Optional[dict]:
    async with sem:
        if len(p.schemes) > 1:
            # Unknown protocol: try all at once, keep the first in AUTO_PROTOCOLS order
            results = await asyncio.gather(*(try_protocol(p, s, real_ip) for s in p.schemes))
            res = next((r for r in results if r), None)
        else:
            res = await try_protocol(p, p.schemes[0], real_ip)
            # Many lists label CONNECT-capable http proxies as "https"
            if res is None and p.schemes[0] == "https":
                res = await try_protocol(p, "http", real_ip)
        if res:
            res["proxy"] = p.raw
        return res


# ---------------------------------------------------------------- geo lookup
async def geolocate(ips: list[str]) -> dict[str, dict]:
    """Looks up country/city/isp for many IPs using ip-api batch (100 per call)."""
    unique = [ip for ip in dict.fromkeys(ips) if ip]
    geo: dict[str, dict] = {}
    if not unique:
        return geo

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=30)) as session:
        for i in range(0, len(unique), 100):
            chunk = unique[i:i + 100]
            for _ in range(3):
                try:
                    async with session.post(GEO_BATCH_URL, json=chunk) as resp:
                        remaining = int(resp.headers.get("X-Rl", "1"))
                        wait = int(resp.headers.get("X-Ttl", "60")) + 1
                        if resp.status == 429:
                            print(f"  geo rate limit, waiting {wait}s ...")
                            await asyncio.sleep(wait)
                            continue
                        data = await resp.json(content_type=None)
                    for item in data:
                        if item.get("status") == "success":
                            geo[item["query"]] = item
                    if remaining == 0 and i + 100 < len(unique):
                        print(f"  geo rate limit reached, waiting {wait}s ...")
                        await asyncio.sleep(wait)
                    break
                except Exception as e:
                    print(f"  geo lookup error: {type(e).__name__}, retrying ...")
                    await asyncio.sleep(5)
            print(f"  geo: {min(i + 100, len(unique))}/{len(unique)} IPs")
    return geo


# ---------------------------------------------------------------- runner
async def run(proxies: list[str], batch_size: int = BATCH_SIZE, ssl_only: bool = False) -> list[ProxyInfo]:
    parsed, seen, bad = [], set(), 0
    for line in proxies:
        p = parse_proxy(line)
        if p is None:
            bad += line.strip() != ""
            continue
        key = (p.schemes, p.host, p.port, p.username)
        if key not in seen:
            seen.add(key)
            parsed.append(p)

    total = len(parsed)
    print(f"Testing {total} proxies ({bad} invalid lines skipped), "
          f"{batch_size} at a time, timeout {TIMEOUT}s")

    real_ip = await get_real_ip()
    print(f"Your real IP: {real_ip}")

    # Semaphore = sliding batch: as soon as one of the 100 finishes, the next starts.
    sem = asyncio.Semaphore(batch_size)
    tasks = [asyncio.create_task(check_proxy(p, real_ip, sem)) for p in parsed]

    alive: list[dict] = []
    done = 0
    started = time.perf_counter()
    for coro in asyncio.as_completed(tasks):
        res = await coro
        done += 1
        if res and (res["ssl"] or not ssl_only):
            alive.append(res)
        if done % batch_size == 0 or done == total:
            n_ssl = sum(r["ssl"] for r in alive)
            print(f"  checked {done}/{total} | working: {len(alive)} (ssl: {n_ssl}) "
                  f"| {time.perf_counter() - started:.0f}s")

    print(f"\nLooking up location for {len(alive)} working proxies ...")
    geo = await geolocate([r["exit_ip"] for r in alive])

    results = []
    for r in alive:
        g = geo.get(r["exit_ip"], {})
        results.append(ProxyInfo(
            proxy=r["proxy"], protocol=r["protocol"], anonymity=r["anonymity"],
            ssl=r["ssl"], iso_code=g.get("countryCode", ""), country=g.get("country", ""),
            city=g.get("city", ""), isp=g.get("isp", ""), latency=r["latency"],
            exit_ip=r["exit_ip"],
        ))
    results.sort(key=lambda x: x.latency)
    return results


def save(results: list[ProxyInfo], base: str = "working_proxies") -> None:
    rows = [asdict(r) for r in results]
    with open(f"{base}.json", "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2, ensure_ascii=False)
    with open(f"{base}.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(ProxyInfo.__dataclass_fields__))
        writer.writeheader()
        writer.writerows(rows)
    # Ready-to-use lists, e.g. working_proxies_socks5.txt; always written with the
    # detected scheme so auto-detected "ip:port" lines become "socks5://ip:port".
    def url(r: ProxyInfo) -> str:
        return f"{r.protocol}://{r.proxy.split('://', 1)[-1]}"

    by_proto: dict[str, list[str]] = {}
    for r in results:
        by_proto.setdefault(r.protocol, []).append(url(r))
    for proto, lines in by_proto.items():
        with open(f"{base}_{proto}.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(dict.fromkeys(lines)))
    with open(f"{base}_ssl.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(dict.fromkeys(url(r) for r in results if r.ssl)))
    print(f"Saved {len(results)} proxies -> {base}.json / .csv / _<protocol>.txt / _ssl.txt")


def main() -> None:
    global TIMEOUT, JUDGE_URL, SSL_JUDGE_URL
    ap = argparse.ArgumentParser(description="Async proxy checker (http/https/socks4/socks5)")
    ap.add_argument("-o", "--out", default="working_proxies", help="output file name (no extension)")
    args = ap.parse_args()

    data = get_proxyscrape_proxies()
    proxies = filter_proxyscrape_proxies(data)

    results = asyncio.run(run(proxies, BATCH_SIZE, False))

    by_proto, by_anon = {}, {}
    for r in results:
        by_proto[r.protocol] = by_proto.get(r.protocol, 0) + 1
        by_anon[r.anonymity] = by_anon.get(r.anonymity, 0) + 1
    print(f"\nWorking: {len(results)} | SSL: {sum(r.ssl for r in results)}")
    print(f"  by protocol:  {by_proto}")
    print(f"  by anonymity: {by_anon}")
    for r in results[:10]:
        print(f"  {r.latency:>5} ms  {r.protocol:<6} {r.anonymity:<11} "
              f"ssl={'yes' if r.ssl else 'no ':<3} {r.iso_code:<3} {r.proxy}")
    save(results, args.out)


if __name__ == "__main__":
    main()