import json
import time
from prettytable import PrettyTable
from pathlib import Path
from typing import List
from scanner.models import ScanResult

class ReportService:
    def __init__(self, output_dir: str = "results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def generate_json_report(self, results: List[ScanResult]):
        report_path = self.output_dir / 'scan_report.json'
        with report_path.open('w') as f:
            json.dump([r.__dict__ for r in results], f, indent=2, default=self._serialize)
    
    def generate_html_report(self, results: List[ScanResult]):
        report_path = self.output_dir / 'scan_report.html'
        with report_path.open('w', encoding='utf-8') as f:
            html_template = f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <title>Отчёт сканирования безопасности</title>
    <style>
        body {{ font-family: Arial, sans-serif; }}
        h1 {{ color: #2c3e50; }}
        h2 {{ color: #34495e; border-bottom: 1px solid #eee; padding-bottom: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin-bottom: 20px; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
        .down {{ color: #95a5a6; }}
        .error {{ color: #e74c3c; }}
        .vuln {{ background-color: #fdebd0; }}
    </style>
</head>
<body>
    <h1>Отчёт сканирования безопасности</h1>
    <p>Сгенерировано: {time.strftime("%Y-%m-%d %H:%M:%S")}</p>
"""
            f.write(html_template)
            
            for host in results:
                if host.error:
                    f.write(f"<div class='error'><h2>{host.host} - ОШИБКА</h2><p>{host.error}</p></div>")
                elif host.status == 'down':
                    f.write(f"<div class='down'><h2>{host.host} - НЕДОСТУПЕН</h2></div>")
                else:
                    f.write(f"<div><h2>Хост: {host.host}</h2>")
                    
                    if host.services:
                        f.write("<table><tr><th>Порт</th><th>Сервис</th><th>Версия</th><th>Баннер</th><th>Статус</th></tr>")
                        for service in host.services:
                            state_class = "vuln" if "open" in service.state.lower() else ""
                            f.write(f"<tr class='{state_class}'><td>{service.port}</td><td>{service.service}</td>")
                            f.write(f"<td>{service.version}</td><td>{service.banner[:100]}</td>")
                            f.write(f"<td>{service.state}</td></tr>")
                        f.write("</table>")
                    else:
                        f.write("<p>Нет открытых портов</p>")
                    f.write("</div>")
            
            f.write("</body></html>")
    
    def generate_text_report(self, results: List[ScanResult]):
        report_path = self.output_dir / 'scan_report.txt'
        with report_path.open('w', encoding='utf-8') as f:
            f.write(f"Отчёт сканирования безопасности\n")
            f.write(f"Сгенерировано: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"{'=' * 70}\n\n")
            
            for host in results:
                if host.error:
                    f.write(f"[ОШИБКА] Хост: {host.host}\n")
                    f.write(f"Причина: {host.error}\n\n")
                    continue
                    
                if host.status == 'down':
                    f.write(f"[НЕДОСТУПЕН] Хост: {host.host}\n\n")
                    continue
                
                f.write(f"[АКТИВЕН] Хост: {host.host}\n")
                
                if host.services:
                    table = PrettyTable()
                    table.field_names = ["Порт", "Сервис", "Версия", "Статус"]
                    table.align = "l"
                    
                    for service in host.services:
                        table.add_row([
                            service.port,
                            service.service,
                            service.version[:30],
                            service.state
                        ])
                    
                    f.write(str(table))
                else:
                    f.write("Нет открытых портов\n")
                
                f.write("\n" + "-" * 70 + "\n\n")
    
    def _serialize(self, obj):
        if hasattr(obj, '__dict__'):
            return obj.__dict__
        return str(obj)