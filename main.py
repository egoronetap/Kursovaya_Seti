import subprocess
import xml.etree.ElementTree as ET


def run_nmap_scan(target):
    print(f"[+] Сканирование сети: {target}")

    command = ["nmap", "-sS", "-oX", "scan.xml", target]
    subprocess.run(command)

    print("[+] Сканирование завершено, результаты сохранены в scan.xml")


def parse_nmap_xml(file):
    print("[+] Парсинг результатов...")

    tree = ET.parse(file)
    root = tree.getroot()

    hosts_data = []

    for host in root.findall("host"):
        ip = host.find("address").get("addr")
        ports = []

        for port in host.findall(".//port"):
            port_id = port.get("portid")
            state = port.find("state").get("state")

            if state == "open":
                service = port.find("service")
                service_name = service.get("name") if service is not None else "unknown"

                ports.append({
                    "port": port_id,
                    "service": service_name
                })

        hosts_data.append({
            "ip": ip,
            "ports": ports
        })

    return hosts_data


def print_results(data):
    print("\n[+] Результаты сканирования:\n")

    for host in data:
        print(f"IP: {host['ip']}")
        if host["ports"]:
            for p in host["ports"]:
                print(f"  - Порт {p['port']} ({p['service']})")
        else:
            print("  - Открытых портов нет")
        print()


if __name__ == "__main__":
    target_network = "192.168.1.0/24"  # поменяешь под свою сеть

    run_nmap_scan(target_network)
    results = parse_nmap_xml("scan.xml")
    print_results(results)