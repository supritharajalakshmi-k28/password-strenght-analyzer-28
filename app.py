import datetime
import re
from flask import Flask, render_template, request, redirect, url_for, session, Response

app = Flask(__name__)
app.secret_key = "educational_vuln_scanner_dashboard_key"

# Educational static rule database
VULN_RULES = [
    {
        "id": "RULE-001",
        "title": "Cleartext Protocol Enabled (FTP)",
        "description": "FTP (File Transfer Protocol) transmits data, including usernames and passwords, in unencrypted cleartext. An attacker on the local network could intercept this sensitive information.",
        "remediation": "Migrate from FTP to a secure alternative such as SFTP (SSH File Transfer Protocol) or FTPS (FTP Secure). Ensure port 21 is closed and port 22 is used instead.",
        "risk": "High",
        "category": "Insecure Protocol",
        "cve": "N/A"
    },
    {
        "id": "RULE-002",
        "title": "Cleartext Remote Management Protocol (Telnet)",
        "description": "Telnet does not encrypt session data. All commands, passwords, and server outputs are transmitted in plaintext, allowing eavesdropping and session hijacking.",
        "remediation": "Disable Telnet (port 23) and use SSH (Secure Shell) on port 22 for secure remote shell sessions.",
        "risk": "High",
        "category": "Insecure Protocol",
        "cve": "N/A"
    },
    {
        "id": "RULE-003",
        "title": "Unencrypted HTTP Communication",
        "description": "HTTP (port 80) transmits web session data in plaintext, exposing users to credential harvesting, session theft, and content injection attacks.",
        "remediation": "Configure TLS/SSL on the web server, transition to HTTPS (port 443), and install a valid SSL/TLS certificate. Implement HTTP Strict Transport Security (HSTS) headers.",
        "risk": "Medium",
        "category": "Encryption Lack",
        "cve": "N/A"
    },
    {
        "id": "RULE-004",
        "title": "Unencrypted Mail Protocol (SMTP/POP3/IMAP)",
        "description": "Exposing SMTP (25), POP3 (110), or IMAP (143) without encryption allows interception of email content and user authentication details.",
        "remediation": "Enforce TLS-encrypted protocols: SMTP over TLS/STARTTLS (587), POP3S (995), or IMAPS (993). Disable cleartext access.",
        "risk": "Medium",
        "category": "Encryption Lack",
        "cve": "N/A"
    },
    {
        "id": "RULE-005",
        "title": "vsftpd 2.3.4 Backdoor Vulnerability",
        "description": "The vsftpd version 2.3.4 source code was compromised and distributed with a backdoor that opens a root shell on port 6200 when a username ending in ':)' is supplied.",
        "remediation": "Immediately upgrade vsftpd to a supported, clean version (e.g., vsftpd 3.0.5 or newer). Confirm the backdoor has not been exploited on this host.",
        "risk": "High",
        "category": "Software Vulnerability",
        "cve": "CVE-2011-2523"
    },
    {
        "id": "RULE-006",
        "title": "Outdated Apache HTTP Server (Path Traversal/RCE)",
        "description": "Apache HTTP Server versions 2.4.49 and 2.4.50 contain path traversal and file disclosure bugs that can lead to remote code execution (RCE) if 'require all granted' config is enabled.",
        "remediation": "Update Apache HTTP Server to version 2.4.51 or newer. Restrict access to system directories in the config file.",
        "risk": "High",
        "category": "Software Vulnerability",
        "cve": "CVE-2021-41773"
    },
    {
        "id": "RULE-007",
        "title": "Outdated SSH Daemon (Terrapin Attack)",
        "description": "Older versions of OpenSSH and other SSH implementations are vulnerable to the Terrapin attack, which allows attackers to degrade connection security negotiators.",
        "remediation": "Upgrade OpenSSH to version 9.6 or newer. Disable weak cryptosystems (like ChaCha20-Poly1305 and CBC ciphers) in your sshd_config.",
        "risk": "Medium",
        "category": "Software Vulnerability",
        "cve": "CVE-2023-48795"
    },
    {
        "id": "RULE-008",
        "title": "Exposed Database Port",
        "description": "Exposing database service ports (such as MySQL port 3306 or PostgreSQL 5432) directly to the public internet invites brute-force attacks and exploit attempts against the database engine.",
        "remediation": "Bind the database service to localhost (127.0.0.1) or a private subnet. Use a firewall (IP tables or cloud security groups) to restrict connection to authorized IPs only. Force SSL connection.",
        "risk": "Medium",
        "category": "Network Exposure",
        "cve": "N/A"
    },
    {
        "id": "RULE-009",
        "title": "Outdated SMBv1 Protocol exposed",
        "description": "The SMBv1 protocol (active on ports 139/445) is highly outdated and lacks modern encryption and protection. It is vulnerable to severe remote code execution exploits.",
        "remediation": "Disable SMBv1 completely on the system. Enforce SMBv2 or SMBv3. Block ports 139 and 445 at the network boundary.",
        "risk": "High",
        "category": "Insecure Protocol",
        "cve": "CVE-2017-0144 (EternalBlue)"
    }
]

def parse_version(version_str):
    """Simple parser to extract numerical components of version string."""
    numbers = re.findall(r'\d+', version_str)
    return [int(n) for n in numbers] if numbers else []

def analyze_configuration(host, port, service, version):
    """
    Statically analyzes manually entered configurations.
    Does not connect to any target or network device.
    """
    findings = []
    service_lower = service.lower().strip()
    version_lower = version.lower().strip()
    
    # 1. FTP check
    if port == 21 or "ftp" in service_lower:
        rule = next(r for r in VULN_RULES if r["id"] == "RULE-001")
        # Check for vsftpd 2.3.4 backdoor
        if "vsftpd" in service_lower and "2.3.4" in version:
            rule = next(r for r in VULN_RULES if r["id"] == "RULE-005")
        findings.append(rule.copy())
        
    # 2. Telnet check
    elif port == 23 or "telnet" in service_lower:
        rule = next(r for r in VULN_RULES if r["id"] == "RULE-002")
        findings.append(rule.copy())
        
    # 3. HTTP check
    elif port == 80 or "http" in service_lower and "https" not in service_lower:
        rule = next(r for r in VULN_RULES if r["id"] == "RULE-003")
        findings.append(rule.copy())
        
        # Check for outdated Apache (CVE-2021-41773/CVE-2021-42013)
        if "apache" in service_lower:
            ver_nums = parse_version(version)
            if len(ver_nums) >= 3 and ver_nums[0] == 2 and ver_nums[1] == 4 and (ver_nums[2] in [49, 50]):
                apache_rule = next(r for r in VULN_RULES if r["id"] == "RULE-006")
                findings.append(apache_rule.copy())
                
    # 4. Mail checks
    elif port in [25, 110, 143] or any(p in service_lower for p in ["smtp", "pop3", "imap"]):
        # Excludes SMTPS/IMAPS/POP3S common ports
        if port not in [465, 587, 993, 995] and "s" not in service_lower:
            rule = next(r for r in VULN_RULES if r["id"] == "RULE-004")
            findings.append(rule.copy())
            
    # 5. SSH check (Outdated/Terrapin)
    elif port == 22 or "ssh" in service_lower:
        if "openssh" in service_lower:
            ver_nums = parse_version(version)
            # Flag older than 9.6
            if ver_nums and (ver_nums[0] < 9 or (ver_nums[0] == 9 and len(ver_nums) >= 2 and ver_nums[1] < 6)):
                rule = next(r for r in VULN_RULES if r["id"] == "RULE-007")
                findings.append(rule.copy())
                
    # 6. Database Check
    elif port in [3306, 5432] or any(db in service_lower for db in ["mysql", "postgres", "sql"]):
        rule = next(r for r in VULN_RULES if r["id"] == "RULE-008")
        findings.append(rule.copy())
        
    # 7. SMB Check
    elif port in [139, 445] or "smb" in service_lower:
        rule = next(r for r in VULN_RULES if r["id"] == "RULE-009")
        findings.append(rule.copy())

    # Fallback to Low Risk if no rules matched
    if not findings:
        findings.append({
            "id": "RULE-LOW",
            "title": f"Service Exposed ({service or 'Unknown'})",
            "description": f"The service '{service}' is running on port {port}. No critical misconfigurations or legacy cleartext issues were statically identified for this port.",
            "remediation": "Ensure this service is patched, implements strong access credentials, and is only accessible to authorized hosts.",
            "risk": "Low",
            "category": "Exposure Audit",
            "cve": "N/A"
        })
        
    return findings

@app.route("/", methods=["GET", "POST"])
def index():
    if "scans" not in session:
        session["scans"] = []

    # Calculate statistics
    scans = session["scans"]
    total_ports = len(scans)
    high_count = sum(1 for s in scans if s["findings"][0]["risk"] == "High")
    med_count = sum(1 for s in scans if s["findings"][0]["risk"] == "Medium")
    low_count = sum(1 for s in scans if s["findings"][0]["risk"] == "Low")
    risk_score = round((high_count * 85 + med_count * 45 + low_count * 15) / total_ports) if total_ports > 0 else 0

    # Group counts for Chart.js
    categories = {}
    for scan in scans:
        for f in scan["findings"]:
            cat = f.get("category", "General")
            categories[cat] = categories.get(cat, 0) + 1

    return render_template(
        "index.html",
        scans=scans,
        total_ports=total_ports,
        high_count=high_count,
        med_count=med_count,
        low_count=low_count,
        risk_score=risk_score,
        categories=categories,
        date_now=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

@app.route("/analyze", methods=["POST"])
def analyze():
    host = request.form.get("host", "127.0.0.1").strip() or "127.0.0.1"
    port_str = request.form.get("port", "").strip()
    service = request.form.get("service", "").strip() or "Unknown"
    version = request.form.get("version", "").strip() or "N/A"

    # Input validation
    try:
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError()
    except ValueError:
        # Pass an error message or fallback
        port = 80

    # Perform static rule check
    findings = analyze_configuration(host, port, service, version)
    
    # Store record
    scan_record = {
        "host": host,
        "port": port,
        "service": service,
        "version": version,
        "findings": findings,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    
    scans = session.get("scans", [])
    scans.append(scan_record)
    session["scans"] = scans
    session.modified = True
    
    return redirect(url_for("index"))

@app.route("/clear", methods=["POST"])
def clear():
    session["scans"] = []
    session.modified = True
    return redirect(url_for("index"))

@app.route("/export/txt", methods=["GET"])
def export_txt():
    scans = session.get("scans", [])
    report = []
    report.append("=====================================================================")
    report.append("               EDUCATIONAL VULNERABILITY REPORT                      ")
    report.append("=====================================================================")
    report.append(f"Scan Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"Total Hosts/Ports Analyzed: {len(scans)}")
    
    high = sum(1 for s in scans if s["findings"][0]["risk"] == "High")
    med = sum(1 for s in scans if s["findings"][0]["risk"] == "Medium")
    low = sum(1 for s in scans if s["findings"][0]["risk"] == "Low")
    
    report.append(f"Summary: High Risk: {high} | Medium Risk: {med} | Low Risk: {low}")
    report.append("=====================================================================\n")

    for idx, s in enumerate(scans, 1):
        report.append(f"Finding #{idx}")
        report.append(f"Target: {s['host']}:{s['port']}")
        report.append(f"Service: {s['service']} (Version: {s['version']})")
        
        for f in s["findings"]:
            report.append(f"  - Risk: [{f['risk']}] {f['title']}")
            report.append(f"  - Category: {f['category']}")
            if f["cve"] != "N/A":
                report.append(f"  - CVE Reference: {f['cve']}")
            report.append(f"  - Description: {f['description']}")
            report.append(f"  - Remediation: {f['remediation']}")
        report.append("-" * 69)

    report_content = "\n".join(report)
    return Response(
        report_content,
        mimetype="text/plain",
        headers={"Content-disposition": "attachment; filename=Vulnerability_Report.txt"}
    )

@app.route("/export/report-view", methods=["GET"])
def print_report():
    scans = session.get("scans", [])
    total_ports = len(scans)
    high_count = sum(1 for s in scans if s["findings"][0]["risk"] == "High")
    med_count = sum(1 for s in scans if s["findings"][0]["risk"] == "Medium")
    low_count = sum(1 for s in scans if s["findings"][0]["risk"] == "Low")
    risk_score = round((high_count * 85 + med_count * 45 + low_count * 15) / total_ports) if total_ports > 0 else 0
    
    return render_template(
        "print_report.html",
        scans=scans,
        total_ports=total_ports,
        high_count=high_count,
        med_count=med_count,
        low_count=low_count,
        risk_score=risk_score,
        date_now=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    )

if __name__ == "__main__":
    app.run(debug=True, port=5000)
