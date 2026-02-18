#!/usr/bin/env python3
"""
Network Security Scanner
A CLI tool for network discovery and vulnerability assessment
"""

import argparse
from rich.console import Console
from network_scan import get_local_ip, get_network_range, scan_network, display_scan_results
from port_scan import scan_ports, display_port_results
from vulnerability import analyze_vulnerabilities, display_vulnerabilities, generate_security_score, display_security_score
from report import generate_pdf_report

console = Console()

def main():
    parser = argparse.ArgumentParser(
        description="Network Security Scanner - Discover devices and assess vulnerabilities"
    )
    parser.add_argument(
        "-t", "--target",
        help="Target IP range in CIDR notation (e.g., 192.168.1.0/24)",
        default=None
    )
    parser.add_argument(
        "-p", "--ports",
        help="Scan ports on discovered devices",
        action="store_true"
    )
    parser.add_argument(
        "-v", "--vuln",
        help="Perform vulnerability assessment",
        action="store_true"
    )
    parser.add_argument(
        "-r", "--report",
        help="Generate PDF report",
        action="store_true"
    )
    parser.add_argument(
        "-o", "--output",
        help="Output filename for PDF report",
        default=None
    )
    
    args = parser.parse_args()
    
    # Print banner
    console.print("\n[bold cyan]═══════════════════════════════════════[/bold cyan]")
    console.print("[bold cyan]   Network Security Scanner v1.0[/bold cyan]")
    console.print("[bold cyan]═══════════════════════════════════════[/bold cyan]\n")
    
    # Determine target network
    if args.target:
        target_network = args.target
    else:
        local_ip = get_local_ip()
        target_network = get_network_range(local_ip)
        console.print(f"[yellow]No target specified. Using local network: {target_network}[/yellow]\n")
    
    # Scan network
    devices = scan_network(target_network)
    
    # Initialize result storage for PDF report
    port_results = {}
    vulnerability_results = {}
    security_scores = {}
    
    # Display results
    if devices:
        display_scan_results(devices)
        
        # Port scanning if requested
        if args.ports or args.vuln or args.report:
            console.print("\n[bold yellow]Starting port scan on discovered devices...[/bold yellow]\n")
            for device in devices:
                ip = device['ip']
                open_ports = scan_ports(ip)
                display_port_results(ip, open_ports)
                port_results[ip] = open_ports
                
                # Vulnerability assessment if requested
                if args.vuln or args.report:
                    vulnerabilities = analyze_vulnerabilities(open_ports)
                    display_vulnerabilities(ip, vulnerabilities)
                    score = generate_security_score(vulnerabilities)
                    display_security_score(ip, score)
                    vulnerability_results[ip] = vulnerabilities
                    security_scores[ip] = score
        
        # Generate PDF report if requested
        if args.report:
            console.print("\n[bold cyan]Generating PDF report...[/bold cyan]")
            filename = generate_pdf_report(
                devices,
                port_results,
                vulnerability_results,
                security_scores,
                args.output
            )
            console.print(f"[green]✓ Report saved to: {filename}[/green]\n")
    else:
        console.print("[red]No devices found on the network.[/red]")

if __name__ == "__main__":
    main()