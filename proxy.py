import requests
import json
from typing import Dict, Any
from dataclasses import dataclass

@dataclass
class Proxy:
    ip: str
    port: int
    protocol: str
    anonymity: str # e.g., "elite", "anonymous", "transparent"
    iso_code: str  # ISO 3166-1 alpha-2 country code
    country: str
    city: str
    isp: str
    latency: int  # in milliseconds
    last_checked: str  # ISO 8601 format
    speed: int|None  = None # in kbps
    alive: bool = True




def get_proxyscrape_proxies() -> Dict[str, Any]:

    url = "https://api.proxyscrape.com/v4/free-proxy-list/get"

    params = {
        "request": "display_proxies",
        "proxy_format": "protocolipport",
        "format": "json",
    }

    response = requests.get(url, params=params, timeout=30)
    response.raise_for_status()

    return response.json()


def filter_proxyscrape_proxies(proxies: Dict) -> list:
    proxies = data.get("proxies", [])
    proxy_list = [
        p["proxy"] for p in proxies
        if p.get("alive") is True
        and p.get("ssl") is True
    ]
    return proxy_list


data = get_proxyscrape_proxies()
proxy_list = filter_proxyscrape_proxies(data)

print("top 10 proxies:", proxy_list[:10])








