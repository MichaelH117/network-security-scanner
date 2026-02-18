import scapy.all as scapy
from typing import List, Dict
import ipaddress

def get_local_ip() -> str:
    """Get the local IP address of the machine."""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Connect to a public DNS server (doesn't actually send data)
        s.connect(('8.8.8.8', 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = '127.0.0.1'
    finally:
        s.close()
    return local_ip

def get_network_range(ip: str) -> str:
    """Calculate the network range (CIDR) from an IP address."""
    # Assume /24 subnet (most common for home networks)
    network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
    return str(network)

def scan_network(target_ip: str) -> List[Dict[str, str]]:
    """
    Scan the network for active devices.
    
    Args:
        target_ip: IP range in CIDR notation (e.g., "192.168.1.0/24")
    
    Returns:
        List of dictionaries containing IP and MAC addresses
    """
    print(f"[*] Scanning network: {target_ip}")
    
    # Create ARP request packet
    arp_request = scapy.ARP(pdst=target_ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request
    
    # Send packet and capture responses
    answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]
    
    devices = []
    for element in answered_list:
        device_dict = {
            "ip": element[1].psrc,
            "mac": element[1].hwsrc
        }
        devices.append(device_dict)
    
    return devices

def display_scan_results(devices: List[Dict[str, str]]) -> None:
    """Display scan results in a formatted table."""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    table = Table(title="Network Scan Results")
    
    table.add_column("IP Address", style="cyan")
    table.add_column("MAC Address", style="magenta")
    
    for device in devices:
        table.add_row(device['ip'], device['mac'])
    
    console.print(table)
    print(f"\n[+] Total devices found: {len(devices)}")