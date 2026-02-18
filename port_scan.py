import socket
from typing import List, Dict
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.progress import Progress, SpinnerColumn, TextColumn

# Common ports to scan
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt"
}

def scan_port(ip: str, port: int, timeout: float = 1.0) -> Dict:
    """
    Scan a single port on a target IP.
    
    Args:
        ip: Target IP address
        port: Port number to scan
        timeout: Socket timeout in seconds
    
    Returns:
        Dictionary with port info if open, None if closed
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    
    try:
        result = sock.connect_ex((ip, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "Unknown")
            return {
                "port": port,
                "state": "open",
                "service": service
            }
    except socket.error:
        pass
    finally:
        sock.close()
    
    return None

def scan_ports(ip: str, ports: List[int] = None, max_workers: int = 50) -> List[Dict]:
    """
    Scan multiple ports on a target IP using multithreading.
    
    Args:
        ip: Target IP address
        ports: List of ports to scan (defaults to COMMON_PORTS)
        max_workers: Number of concurrent threads
    
    Returns:
        List of open ports with their info
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())
    
    open_ports = []
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True
    ) as progress:
        task = progress.add_task(f"[cyan]Scanning {len(ports)} ports on {ip}...", total=None)
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(scan_port, ip, port): port for port in ports}
            
            for future in as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)
        
        progress.update(task, completed=True)
    
    return sorted(open_ports, key=lambda x: x['port'])

def display_port_results(ip: str, open_ports: List[Dict]) -> None:
    """Display port scan results in a formatted table."""
    from rich.console import Console
    from rich.table import Table
    
    console = Console()
    
    if not open_ports:
        console.print(f"[yellow]No open ports found on {ip}[/yellow]\n")
        return
    
    table = Table(title=f"Open Ports on {ip}")
    table.add_column("Port", style="cyan")
    table.add_column("State", style="green")
    table.add_column("Service", style="magenta")
    
    for port_info in open_ports:
        table.add_row(
            str(port_info['port']),
            port_info['state'],
            port_info['service']
        )
    
    console.print(table)
    print(f"[+] Total open ports: {len(open_ports)}\n")