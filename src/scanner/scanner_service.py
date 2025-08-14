from nmap import PortScanner
import concurrent.futures
import socket
import os
from typing import List
from scanner.models import Service, ScanResult
import requests

class ScannerService:
    def __init__(self):
        self.scan_mode = "SYN (требуются права root)" if os.geteuid() == 0 else "TCP Connect (обычный пользователь)"
    
    @staticmethod
    def is_valid_target(target: str) -> bool:
        target = target.strip()
        if not target:
            return False
        
        try:
            socket.inet_aton(target)
            return True
        except socket.error:
            pass
        
        try:
            socket.getaddrinfo(target, None)
            return True
        except socket.gaierror:
            return False
    
    def scan_single_target(self, target: str) -> ScanResult:
        scanner = PortScanner()
        target = target.strip()
        
        if not target or not self.is_valid_target(target):
            return ScanResult(host=target, status='down', services=[], error='Invalid target format')

        try:
            scanner.scan(hosts=target, arguments='-sn')
            if target not in scanner.all_hosts():
                return ScanResult(host=target, status='down', services=[])
            
            if os.geteuid() == 0:
                scan_args = '-sS -T4 -p 1-1024,8000-9000 -sV --script=banner'
            else:
                scan_args = '-sT -T4 -p 1-1024,8000-9000 -sV --script=banner'
            
            scanner.scan(hosts=target, arguments=scan_args)
            
            services = []
            for proto in scanner[target].all_protocols():
                for port, data in scanner[target][proto].items():
                    service = Service(
                        port=port,
                        state=data['state'],
                        service=data['name'],
                        version=data['version'],
                        banner=data.get('script', {}).get('banner', ''),
                        cpe=data.get('cpe', '')
                    )
                    services.append(service)
            
            return ScanResult(host=target, status='up', services=services)
        
        except Exception as e:
            return ScanResult(host=target, status='down', services=[], error=str(e))
    
    def scan_multiple_targets(self, targets: List[str]) -> List[ScanResult]:
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(self.scan_single_target, target) for target in targets]
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())
        return results
    
    @staticmethod
    def get_geolocation(ip: str):
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
            data = response.json()
            if data['status'] == 'success':
                return {
                    'country': data['country'],
                    'region': data['regionName'],
                    'city': data['city'],
                    'isp': data['isp']
                }
        except:
            return None