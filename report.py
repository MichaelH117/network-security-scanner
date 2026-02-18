from datetime import datetime
from typing import List, Dict
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.enums import TA_CENTER, TA_LEFT

def generate_pdf_report(
    devices: List[Dict],
    port_results: Dict[str, List[Dict]],
    vulnerability_results: Dict[str, List[Dict]],
    security_scores: Dict[str, int],
    filename: str = None
) -> str:
    """
    Generate a comprehensive PDF security report.
    
    Args:
        devices: List of discovered devices
        port_results: Dictionary mapping IPs to their open ports
        vulnerability_results: Dictionary mapping IPs to their vulnerabilities
        security_scores: Dictionary mapping IPs to their security scores
        filename: Output filename (auto-generated if None)
    
    Returns:
        Path to generated PDF file
    """
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"security_report_{timestamp}.pdf"
    
    # Create PDF document
    doc = SimpleDocTemplate(filename, pagesize=letter)
    story = []
    styles = getSampleStyleSheet()
    
    # Custom styles
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#2E75B6'),
        spaceAfter=30,
        alignment=TA_CENTER
    )
    
    heading_style = ParagraphStyle(
        'CustomHeading',
        parent=styles['Heading2'],
        fontSize=16,
        textColor=colors.HexColor('#2E75B6'),
        spaceAfter=12,
        spaceBefore=12
    )
    
    # Title
    title = Paragraph("Network Security Assessment Report", title_style)
    story.append(title)
    
    # Report metadata
    report_info = [
        ["Report Generated:", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
        ["Total Devices Scanned:", str(len(devices))],
        ["Scanner Version:", "1.0"]
    ]
    
    info_table = Table(report_info, colWidths=[2*inch, 4*inch])
    info_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#E7E6E6')),
        ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('GRID', (0, 0), (-1, -1), 1, colors.grey)
    ]))
    
    story.append(info_table)
    story.append(Spacer(1, 0.3*inch))
    
    # Executive Summary
    story.append(Paragraph("Executive Summary", heading_style))
    
    # Calculate overall statistics
    total_open_ports = sum(len(ports) for ports in port_results.values())
    total_vulnerabilities = sum(len(vulns) for vulns in vulnerability_results.values())
    avg_score = sum(security_scores.values()) / len(security_scores) if security_scores else 0
    
    summary_data = [
        ["Metric", "Value"],
        ["Total Open Ports", str(total_open_ports)],
        ["Total Vulnerabilities", str(total_vulnerabilities)],
        ["Average Security Score", f"{avg_score:.1f}/100"]
    ]
    
    summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2E75B6')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    
    story.append(summary_table)
    story.append(Spacer(1, 0.3*inch))
    
    # Detailed findings for each device
    story.append(Paragraph("Detailed Findings", heading_style))
    
    for device in devices:
        ip = device['ip']
        mac = device['mac']
        
        # Device header
        device_header = Paragraph(f"<b>Device: {ip}</b> (MAC: {mac})", styles['Heading3'])
        story.append(device_header)
        story.append(Spacer(1, 0.1*inch))
        
        # Security score
        score = security_scores.get(ip, 0)
        score_color = get_score_color(score)
        score_text = Paragraph(
            f"<b>Security Score:</b> <font color='{score_color}'>{score}/100</font>",
            styles['Normal']
        )
        story.append(score_text)
        story.append(Spacer(1, 0.1*inch))
        
        # Open ports
        open_ports = port_results.get(ip, [])
        if open_ports:
            story.append(Paragraph("<b>Open Ports:</b>", styles['Normal']))
            port_data = [["Port", "Service", "State"]]
            for port in open_ports:
                port_data.append([
                    str(port['port']),
                    port['service'],
                    port['state']
                ])
            
            port_table = Table(port_data, colWidths=[1*inch, 2*inch, 1*inch])
            port_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
            ]))
            
            story.append(port_table)
            story.append(Spacer(1, 0.1*inch))
        
       # Vulnerabilities
        vulnerabilities = vulnerability_results.get(ip, [])
        if vulnerabilities:
            story.append(Paragraph("<b>Vulnerabilities:</b>", styles['Normal']))
            
            vuln_data = [["Port", "Risk", "Description", "Recommendation"]]
            for vuln in vulnerabilities:
                vuln_data.append([
                    Paragraph(str(vuln['port']), styles['Normal']),
                    Paragraph(vuln['risk'], styles['Normal']),
                    Paragraph(vuln['description'], styles['Normal']),
                    Paragraph(vuln['recommendation'], styles['Normal'])
                ])
            
            vuln_table = Table(vuln_data, colWidths=[0.5*inch, 0.7*inch, 2.4*inch, 2.4*inch])
            vuln_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 8),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 8),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
                ('VALIGN', (0, 0), (-1, -1), 'TOP')
            ]))
            
            story.append(vuln_table)
        else:
            story.append(Paragraph("<font color='green'>✓ No vulnerabilities detected</font>", styles['Normal']))
        
        story.append(Spacer(1, 0.3*inch))
    
    # Build PDF
    doc.build(story)
    return filename

def get_score_color(score: int) -> str:
    """Return hex color based on security score."""
    if score >= 80:
        return '#00AA00'  # Green
    elif score >= 60:
        return '#FFA500'  # Orange
    elif score >= 40:
        return '#FF0000'  # Red
    else:
        return '#8B0000'  # Dark red

def get_risk_color(risk: str) -> str:
    """Return hex color based on risk level."""
    risk_colors = {
        "CRITICAL": '#8B0000',
        "HIGH": '#FF0000',
        "MEDIUM": '#FFA500',
        "LOW": '#00AA00'
    }
    return risk_colors.get(risk, '#000000')