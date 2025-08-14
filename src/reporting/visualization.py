import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
from typing import List
from scanner.models import ScanResult

class ResultVisualizer:
    def __init__(self, output_dir: str = "results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def visualize_results(self, results: List[ScanResult]):
        open_ports = {}
        service_counts = {}
        
        for host in results:
            if host.status == 'up':
                for service in host.services:
                    if service.state == 'open':
                        port = service.port
                        open_ports[port] = open_ports.get(port, 0) + 1
                        
                        svc_name = service.service.lower()
                        if svc_name not in ['', 'tcpwrapped']:
                            service_counts[svc_name] = service_counts.get(svc_name, 0) + 1

        if open_ports:
            self._plot_open_ports(open_ports)
        
        if service_counts:
            self._plot_service_distribution(service_counts)
    
    def _plot_open_ports(self, open_ports: dict):
        plt.figure(figsize=(12, 6))
        ports = sorted(open_ports.items(), key=lambda x: x[1], reverse=True)[:15]
        plt.bar([str(p[0]) for p in ports], [p[1] for p in ports])
        plt.title('Топ 15 открытых портов')
        plt.xlabel('Номер порта')
        plt.ylabel('Количество хостов')
        plt.tight_layout()
        plt.savefig(self.output_dir / 'open_ports_top15.png')
        plt.close()
    
    def _plot_service_distribution(self, service_counts: dict):
        plt.figure(figsize=(12, 8))
        services = sorted(service_counts.items(), key=lambda x: x[1], reverse=True)[:10]
        plt.pie(
            [s[1] for s in services],
            labels=[s[0] for s in services],
            autopct='%1.1f%%',
            startangle=90
        )
        plt.title('Распределение сервисов (Топ 10)')
        plt.axis('equal')
        plt.savefig(self.output_dir / 'services_distribution.png')
        plt.close()