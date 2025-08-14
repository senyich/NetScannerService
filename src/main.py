import sys
import time
from pathlib import Path
from scanner.scanner_service import ScannerService
from reporting.reporting_service import ReportService
from reporting.visualization import ResultVisualizer
import os
def print_banner():
    print("""
    ███╗   ██╗███╗   ███╗ █████╗ ██████╗      ██████╗ ███████╗
    ████╗  ██║████╗ ████║██╔══██╗██╔══██╗    ██╔═══██╗██╔════╝
    ██╔██╗ ██║██╔████╔██║███████║██████╔╝    ██║   ██║███████╗
    ██║╚██╗██║██║╚██╔╝██║██╔══██║██╔═══╝     ██║   ██║╚════██║
    ██║ ╚████║██║ ╚═╝ ██║██║  ██║██║         ╚██████╔╝███████║
    ╚═╝  ╚═══╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝          ╚═════╝ ╚══════╝
    """)

def load_targets(file_path: str = None) -> list:
    if file_path is None:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        file_path = os.path.join(base_dir, '..', 'addresses.txt')
    try:
        with open(file_path, 'r') as f:
            return [t.strip() for t in f.readlines() if t.strip()]
    except FileNotFoundError:
        print(f"[!] Ошибка: Файл {file_path} не найден")
        print("    Создайте файл с IP-адресами или доменами (по одному на строку)")
        sys.exit(1)

def main():
    print_banner()
    start_time = time.time()

    scanner = ScannerService()
    reporter = ReportService()
    visualizer = ResultVisualizer()
    
    print(f"[*] Режим сканирования: {scanner.scan_mode}")
    
    targets = load_targets()
    if not targets:
        print("[!] Ошибка: Нет целей для сканирования")
        sys.exit(1)
    
    print(f"[*] Найдено целей: {len(targets)}")
    print("[*] Начато сканирование...")
    
    results = scanner.scan_multiple_targets(targets)
    
    print("\n[*] Генерация отчетов...")
    reporter.generate_text_report(results)
    reporter.generate_html_report(results)
    
    print("[*] Создание графиков...")
    visualizer.visualize_results(results)
    
    duration = time.time() - start_time
    up_hosts = sum(1 for r in results if r.status == 'up')
    down_hosts = sum(1 for r in results if r.status == 'down')
    error_hosts = sum(1 for r in results if r.error)
    
    print("\n" + "=" * 50)
    print("[+] Сканирование завершено!")
    print(f"    Время выполнения: {duration:.2f} секунд")
    print(f"    Всего хостов: {len(targets)}")
    print(f"    Активных: {up_hosts}, Недоступных: {down_hosts}, Ошибок: {error_hosts}")
    print("\n    Отчёты сохранены в папке 'results':")
    print("      - scan_report.txt (текстовый)")
    print("      - scan_report.html (HTML)")
    print("      - open_ports_top15.png")
    print("      - services_distribution.png")
    print("=" * 50)

if __name__ == '__main__':
    main()