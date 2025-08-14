from dataclasses import dataclass
from typing import List, Optional, Dict

@dataclass
class ScanResult:
    host: str
    status: str 
    services: List['Service']
    error: Optional[str] = None

@dataclass
class Service:
    port: int
    state: str
    service: str
    version: str
    banner: str = ""
    cpe: str = ""

@dataclass
class Geolocation:
    country: str
    region: str
    city: str
    isp: str