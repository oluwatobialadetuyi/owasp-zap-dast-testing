#!/usr/bin/env python3
"""
Enterprise Security Vulnerability Scanner
Scans endpoints in real-time, enumerates vulnerabilities, analyzes risks,
maps to OWASP Top 10, provides recommendations, and generates executive reports.
"""

import requests
import json
import time
import hashlib
import re
from datetime import datetime
from typing import Dict, List, Tuple, Any
from urllib.parse import urljoin, urlparse
from dataclasses import dataclass, asdict
from enum import Enum
import sys


class SeverityLevel(Enum):
    """Severity classification for vulnerabilities"""
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class OwaspCategory(Enum):
    """OWASP Top 10 (2021) Categories"""
    A01 = "Broken Access Control"
    A02 = "Cryptographic Failures"
    A03 = "Injection"
    A04 = "Insecure Design"
    A05 = "Security Misconfiguration"
    A06 = "Vulnerable and Outdated Components"
    A07 = "Identification and Authentication Failures"
    A08 = "Software and Data Integrity Failures"
    A09 = "Logging and Monitoring Failures"
    A10 = "Server-Side Request Forgery (SSRF)"


@dataclass
class Vulnerability:
    """Represents a detected vulnerability"""
    id: str
    title: str
    description: str
    severity: SeverityLevel
    owasp_category: OwaspCategory
    affected_component: str
    evidence: str
    recommendation: str
    cvss_score: float
    
    def to_dict(self) -> Dict:
        """Convert to dictionary"""
        return {
            'id': self.id,
            'title': self.title,
            'description': self.description,
            'severity': self.severity.value,
            'owasp_category': self.owasp_category.name + ": " + self.owasp_category.value,
            'affected_component': self.affected_component,
            'evidence': self.evidence,
            'recommendation': self.recommendation,
            'cvss_score': self.cvss_score
        }


class SecurityScanner:
    """Main security scanner class"""
    
    def __init__(self, target_url: str, timeout: int = 10):
        self.target_url = target_url.rstrip('/')
        self.timeout = timeout
        self.vulnerabilities: List[Vulnerability] = []
        self.scan_start_time = None
        self.scan_end_time = None
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Security Scanner/1.0)'
        }
        self._validate_url()
    
    def _validate_url(self):
        """Validate target URL"""
        try:
            result = urlparse(self.target_url)
            if not result.scheme:
                self.target_url = 'http://' + self.target_url
            if not result.netloc:
                raise ValueError("Invalid URL format")
        except Exception as e:
            raise ValueError(f"Invalid target URL: {e}")
    
    def run_full_scan(self) -> Dict[str, Any]:
        """Execute full security scan"""
        print(f"\n{'='*70}")
        print(f"SECURITY VULNERABILITY SCANNER")
        print(f"{'='*70}")
        print(f"\nTarget: {self.target_url}")
        print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"\n{'='*70}\n")
        
        self.scan_start_time = time.time()
        
        # Execute all security checks
        print("[*] Scanning HTTP Security Headers...")
        self._check_security_headers()
        
        print("[*] Checking SSL/TLS Configuration...")
        self._check_ssl_tls()
        
        print("[*] Testing Input Validation (Injection)...")
        self._check_injection_vulnerabilities()
        
        print("[*] Checking Authentication Mechanisms...")
        self._check_authentication()
        
        print("[*] Testing Access Control...")
        self._check_access_control()
        
        print("[*] Checking Information Disclosure...")
        self._check_information_disclosure()
        
        print("[*] Analyzing Server Configuration...")
        self._check_server_misconfiguration()
        
        print("[*] Checking CORS Configuration...")
        self._check_cors()
        
        print("[*] Testing API Security...")
        self._check_api_security()
        
        self.scan_end_time = time.time()
        
        return self.generate_report()
    
    def _check_security_headers(self):
        """Check for missing or misconfigured security headers"""
        try:
            response = requests.get(self.target_url, headers=self.headers, 
                                  timeout=self.timeout, verify=False)
            headers = response.headers
            
            security_headers = {
                'Strict-Transport-Security': 'HSTS',
                'X-Content-Type-Options': 'X-Content-Type-Options',
                'X-Frame-Options': 'Clickjacking Protection',
                'Content-Security-Policy': 'CSP',
                'X-XSS-Protection': 'XSS Protection'
            }
            
            for header, description in security_headers.items():
                if header not in headers:
                    vuln = Vulnerability(
                        id=f"HEADER_MISSING_{header.upper()}",
                        title=f"Missing {description} Header",
                        description=f"The {header} security header is not configured",
                        severity=SeverityLevel.MEDIUM,
                        owasp_category=OwaspCategory.A05,
                        affected_component="HTTP Headers",
                        evidence=f"Header '{header}' not found in response",
                        recommendation=f"Configure the {header} header in server configuration",
                        cvss_score=5.3
                    )
                    self.vulnerabilities.append(vuln)
                    print(f"  [!] Found: Missing {description}")
        
        except Exception as e:
            print(f"  [-] Error checking headers: {e}")
    
    def _check_ssl_tls(self):
        """Check SSL/TLS configuration"""
        try:
            parsed_url = urlparse(self.target_url)
            if parsed_url.scheme != 'https':
                vuln = Vulnerability(
                    id="SSL_NOT_ENFORCED",
                    title="HTTPS Not Enforced",
                    description="The endpoint does not enforce HTTPS/SSL encryption",
                    severity=SeverityLevel.HIGH,
                    owasp_category=OwaspCategory.A02,
                    affected_component="SSL/TLS",
                    evidence="Target uses HTTP instead of HTTPS",
                    recommendation="Configure SSL/TLS certificate and enforce HTTPS",
                    cvss_score=7.5
                )
                self.vulnerabilities.append(vuln)
                print("  [!] Found: HTTPS not enforced")
        except Exception as e:
            print(f"  [-] Error checking SSL/TLS: {e}")
    
    def _check_injection_vulnerabilities(self):
        """Test for injection vulnerabilities"""
        injection_payloads = {
            'SQL': ["' OR '1'='1", "1' UNION SELECT NULL--", "'; DROP TABLE users--"],
            'XSS': ["<script>alert('XSS')</script>", "'\"><script>alert(1)</script>"],
            'Command': ["'; id; '", "| whoami", "` ls -la `"],
            'LDAP': ["*", "*)(uid=*", "*)(|(uid=*"]
        }
        
        test_endpoints = [
            f"{self.target_url}/?search=",
            f"{self.target_url}/api/search?q=",
            f"{self.target_url}/login",
        ]
        
        for endpoint in test_endpoints:
            for injection_type, payloads in injection_payloads.items():
                for payload in payloads:
                    try:
                        response = requests.get(
                            endpoint + payload,
                            headers=self.headers,
                            timeout=self.timeout,
                            verify=False
                        )
                        
                        if self._detect_injection_response(response, injection_type):
                            vuln = Vulnerability(
                                id=f"INJECTION_{injection_type.upper()}",
                                title=f"{injection_type} Injection Vulnerability",
                                description=f"The endpoint is vulnerable to {injection_type} injection",
                                severity=SeverityLevel.CRITICAL,
                                owasp_category=OwaspCategory.A03,
                                affected_component=endpoint,
                                evidence=f"Payload: {payload[:50]}...",
                                recommendation=f"Implement input validation and parameterized queries for {injection_type}",
                                cvss_score=9.8
                            )
                            self.vulnerabilities.append(vuln)
                            print(f"  [!] Found: {injection_type} Injection")
                            return
                    except Exception:
                        continue
    
    def _detect_injection_response(self, response, injection_type: str) -> bool:
        """Detect if response indicates successful injection"""
        response_text = response.text.lower()
        
        if injection_type == 'SQL':
            sql_errors = ['sql syntax', 'mysql_fetch', 'syntax error', 'database error']
            return any(error in response_text for error in sql_errors)
        elif injection_type == 'XSS':
            return '<script>' in response.text and 'alert' in response.text
        elif injection_type == 'Command':
            command_indicators = ['uid=', 'root', 'bin/bash', 'total ']
            return any(indicator in response_text for indicator in command_indicators)
        
        return False
    
    def _check_authentication(self):
        """Check authentication mechanisms"""
        try:
            response = requests.get(self.target_url, headers=self.headers, 
                                  timeout=self.timeout, verify=False)
            
            auth_headers = ['authorization', 'www-authenticate']
            has_auth = any(h in response.headers for h in auth_headers)
            
            if not has_auth and response.status_code != 401:
                vuln = Vulnerability(
                    id="AUTH_MISSING",
                    title="Weak Authentication Implementation",
                    description="The endpoint lacks proper authentication mechanisms",
                    severity=SeverityLevel.HIGH,
                    owasp_category=OwaspCategory.A07,
                    affected_component="Authentication",
                    evidence="No authentication headers detected",
                    recommendation="Implement strong authentication (OAuth2, JWT, SAML)",
                    cvss_score=7.5
                )
                self.vulnerabilities.append(vuln)
                print("  [!] Found: Weak Authentication")
        
        except Exception as e:
            print(f"  [-] Error checking authentication: {e}")
    
    def _check_access_control(self):
        """Check access control implementation"""
        try:
            # Test with no credentials
            response = requests.get(self.target_url + "/admin", 
                                  headers=self.headers, 
                                  timeout=self.timeout, 
                                  verify=False)
            
            if response.status_code in [200, 301, 302]:
                vuln = Vulnerability(
                    id="ACCESS_CONTROL_BROKEN",
                    title="Broken Access Control",
                    description="Admin or protected resources are accessible without authentication",
                    severity=SeverityLevel.CRITICAL,
                    owasp_category=OwaspCategory.A01,
                    affected_component="/admin",
                    evidence=f"Admin page accessible with status code {response.status_code}",
                    recommendation="Implement proper access control and authentication checks",
                    cvss_score=9.1
                )
                self.vulnerabilities.append(vuln)
                print("  [!] Found: Broken Access Control")
        except Exception:
            pass
    
    def _check_information_disclosure(self):
        """Check for information disclosure vulnerabilities"""
        try:
            response = requests.get(self.target_url, headers=self.headers, 
                                  timeout=self.timeout, verify=False)
            
            disclosure_patterns = {
                'Version Disclosure': r'(Apache|Nginx|IIS|nginx)/[\d.]+',
                'Framework Version': r'(Express|Django|Laravel|Rails)/[\d.]+',
                'Debug Mode': r'(debug|DEBUG|Debug)\s*[=:]\s*(true|True|1)',
                'Error Details': r'(Exception|Error|Fatal|Warning):'
            }
            
            for issue_name, pattern in disclosure_patterns.items():
                if re.search(pattern, response.text + str(response.headers)):
                    vuln = Vulnerability(
                        id=f"INFO_DISCLOSURE_{issue_name.replace(' ', '_').upper()}",
                        title=f"Information Disclosure - {issue_name}",
                        description=f"Sensitive information exposed: {issue_name}",
                        severity=SeverityLevel.MEDIUM,
                        owasp_category=OwaspCategory.A05,
                        affected_component="HTTP Response",
                        evidence=f"Pattern matched: {issue_name}",
                        recommendation="Remove version information and error details from responses",
                        cvss_score=5.3
                    )
                    self.vulnerabilities.append(vuln)
                    print(f"  [!] Found: {issue_name}")
        
        except Exception as e:
            print(f"  [-] Error checking information disclosure: {e}")
    
    def _check_server_misconfiguration(self):
        """Check for server misconfiguration"""
        try:
            response = requests.get(self.target_url, headers=self.headers, 
                                  timeout=self.timeout, verify=False)
            headers = response.headers
            
            # Check for insecure cookies
            if 'set-cookie' in headers:
                cookie = headers['set-cookie'].lower()
                if 'secure' not in cookie:
                    vuln = Vulnerability(
                        id="COOKIE_INSECURE",
                        title="Insecure Cookie Configuration",
                        description="Cookies are transmitted over unencrypted connections",
                        severity=SeverityLevel.HIGH,
                        owasp_category=OwaspCategory.A05,
                        affected_component="Cookies",
                        evidence="Cookie missing 'Secure' flag",
                        recommendation="Add Secure and HttpOnly flags to all cookies",
                        cvss_score=6.5
                    )
                    self.vulnerabilities.append(vuln)
                    print("  [!] Found: Insecure Cookie Configuration")
        
        except Exception as e:
            print(f"  [-] Error checking server configuration: {e}")
    
    def _check_cors(self):
        """Check CORS configuration"""
        try:
            headers_to_send = {**self.headers, 'Origin': 'http://evil.com'}
            response = requests.get(self.target_url, headers=headers_to_send, 
                                  timeout=self.timeout, verify=False)
            
            cors_header = response.headers.get('Access-Control-Allow-Origin', '')
            if cors_header == '*':
                vuln = Vulnerability(
                    id="CORS_MISCONFIGURED",
                    title="Overly Permissive CORS Policy",
                    description="CORS allows requests from any origin",
                    severity=SeverityLevel.HIGH,
                    owasp_category=OwaspCategory.A05,
                    affected_component="CORS Headers",
                    evidence="Access-Control-Allow-Origin: *",
                    recommendation="Configure CORS to only allow trusted origins",
                    cvss_score=6.1
                )
                self.vulnerabilities.append(vuln)
                print("  [!] Found: Overly Permissive CORS")
        
        except Exception as e:
            print(f"  [-] Error checking CORS: {e}")
    
    def _check_api_security(self):
        """Check API security"""
        try:
            # Check for API endpoints
            api_endpoints = [
                f"{self.target_url}/api/v1",
                f"{self.target_url}/api/v2",
                f"{self.target_url}/api",
            ]
            
            for endpoint in api_endpoints:
                response = requests.get(endpoint, headers=self.headers, 
                                      timeout=self.timeout, verify=False)
                
                if response.status_code == 200:
                    # Check for rate limiting
                    ratelimit_headers = [h for h in response.headers 
                                       if 'rate' in h.lower() or 'limit' in h.lower()]
                    
                    if not ratelimit_headers:
                        vuln = Vulnerability(
                            id="API_NO_RATE_LIMIT",
                            title="Missing Rate Limiting",
                            description="API endpoints lack rate limiting protection",
                            severity=SeverityLevel.MEDIUM,
                            owasp_category=OwaspCategory.A04,
                            affected_component=endpoint,
                            evidence="No rate-limit headers detected",
                            recommendation="Implement rate limiting to prevent abuse",
                            cvss_score=5.3
                        )
                        self.vulnerabilities.append(vuln)
                        print("  [!] Found: Missing Rate Limiting")
        
        except Exception as e:
            print(f"  [-] Error checking API security: {e}")
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive security report"""
        severity_counts = {}
        owasp_counts = {}
        
        for vuln in self.vulnerabilities:
            severity = vuln.severity.value
            owasp = vuln.owasp_category.name
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            owasp_counts[owasp] = owasp_counts.get(owasp, 0) + 1
        
        scan_duration = self.scan_end_time - self.scan_start_time if self.scan_end_time else 0
        
        report = {
            'scan_metadata': {
                'target_url': self.target_url,
                'scan_date': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'scan_duration_seconds': round(scan_duration, 2),
                'total_vulnerabilities': len(self.vulnerabilities),
                'scanner_version': '1.0'
            },
            'vulnerability_summary': {
                'by_severity': severity_counts,
                'by_owasp_category': owasp_counts,
            },
            'risk_rating': self._calculate_risk_rating(),
            'vulnerabilities': [v.to_dict() for v in self.vulnerabilities],
            'recommendations': self._generate_recommendations(),
            'executive_summary': self._generate_executive_summary()
        }
        
        return report
    
    def _calculate_risk_rating(self) -> str:
        """Calculate overall risk rating"""
        if not self.vulnerabilities:
            return "Low"
        
        critical_count = sum(1 for v in self.vulnerabilities 
                            if v.severity == SeverityLevel.CRITICAL)
        high_count = sum(1 for v in self.vulnerabilities 
                        if v.severity == SeverityLevel.HIGH)
        
        if critical_count > 0:
            return "Critical"
        elif high_count >= 3:
            return "Critical"
        elif high_count >= 1:
            return "High"
        else:
            return "Medium"
    
    def _generate_recommendations(self) -> List[str]:
        """Generate prioritized recommendations"""
        recommendations = []
        
        critical_vulns = [v for v in self.vulnerabilities 
                         if v.severity == SeverityLevel.CRITICAL]
        high_vulns = [v for v in self.vulnerabilities 
                     if v.severity == SeverityLevel.HIGH]
        
        if critical_vulns:
            recommendations.append(
                f"URGENT: Address {len(critical_vulns)} critical vulnerabilities immediately"
            )
        
        if high_vulns:
            recommendations.append(
                f"Priority: Remediate {len(high_vulns)} high-severity vulnerabilities within 30 days"
            )
        
        # Collect unique recommendations from vulnerabilities
        unique_recs = set()
        for vuln in self.vulnerabilities:
            unique_recs.add(vuln.recommendation)
        
        recommendations.extend(list(unique_recs)[:10])  # Top 10 recommendations
        
        return recommendations
    
    def _generate_executive_summary(self) -> str:
        """Generate executive summary"""
        total = len(self.vulnerabilities)
        critical = sum(1 for v in self.vulnerabilities 
                      if v.severity == SeverityLevel.CRITICAL)
        high = sum(1 for v in self.vulnerabilities 
                  if v.severity == SeverityLevel.HIGH)
        
        summary = f"""
SECURITY ASSESSMENT EXECUTIVE SUMMARY
{'='*60}

Target: {self.target_url}
Assessment Date: {datetime.now().strftime('%Y-%m-%d')}

FINDINGS:
- Total Vulnerabilities Identified: {total}
- Critical Issues: {critical}
- High Severity Issues: {high}
- Overall Risk Rating: {self._calculate_risk_rating()}

KEY CONCERNS:
The security assessment has identified multiple vulnerabilities that require
immediate attention. The most critical issues involve:
1. Broken Access Control mechanisms
2. Missing security headers
3. Potential injection vulnerabilities
4. Weak authentication implementation

RECOMMENDATIONS:
1. Conduct immediate security remediation for all critical findings
2. Implement security headers and SSL/TLS best practices
3. Deploy comprehensive input validation
4. Establish regular security testing program
5. Implement Web Application Firewall (WAF)
6. Conduct security awareness training for development team

NEXT STEPS:
1. Prioritize remediation of critical findings
2. Establish security baseline
3. Implement continuous security monitoring
4. Schedule follow-up assessment in 30 days

Assessment performed using Enterprise Security Scanner v1.0
"""
        return summary


class ReportGenerator:
    """Generate various report formats"""
    
    @staticmethod
    def generate_json_report(report: Dict, filename: str = "security_report.json"):
        """Generate JSON report"""
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\n[+] JSON report saved: {filename}")
    
    @staticmethod
    def generate_html_report(report: Dict, filename: str = "security_report.html"):
        """Generate HTML report"""
        html_content = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Assessment Report</title>
    <style>
        * {{ margin: 0; padding: 0; }}
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 20px auto; background: white; padding: 40px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ border-bottom: 3px solid #d32f2f; margin-bottom: 30px; padding-bottom: 20px; }}
        .header h1 {{ color: #1a1a1a; margin-bottom: 10px; }}
        .header p {{ color: #666; }}
        .risk-critical {{ background: #d32f2f; color: white; padding: 10px 15px; border-radius: 4px; display: inline-block; }}
        .risk-high {{ background: #f57c00; color: white; padding: 10px 15px; border-radius: 4px; display: inline-block; }}
        .risk-medium {{ background: #fbc02d; color: #333; padding: 10px 15px; border-radius: 4px; display: inline-block; }}
        .risk-low {{ background: #388e3c; color: white; padding: 10px 15px; border-radius: 4px; display: inline-block; }}
        .metrics {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin: 30px 0; }}
        .metric {{ background: #f9f9f9; padding: 20px; border-left: 4px solid #d32f2f; border-radius: 4px; }}
        .metric-value {{ font-size: 28px; font-weight: bold; color: #d32f2f; }}
        .metric-label {{ color: #666; margin-top: 10px; }}
        .section {{ margin: 30px 0; }}
        .section h2 {{ color: #1a1a1a; margin-bottom: 15px; border-bottom: 2px solid #e0e0e0; padding-bottom: 10px; }}
        .vulnerability {{ background: #fafafa; border-left: 4px solid #d32f2f; padding: 15px; margin-bottom: 15px; border-radius: 4px; }}
        .vuln-title {{ font-weight: bold; color: #1a1a1a; margin-bottom: 8px; }}
        .vuln-meta {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; font-size: 13px; color: #666; margin-bottom: 10px; }}
        .vuln-description {{ color: #333; margin-bottom: 10px; }}
        .vuln-recommendation {{ background: #e8f5e9; padding: 10px; border-radius: 3px; color: #1b5e20; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th {{ background: #f5f5f5; padding: 12px; text-align: left; font-weight: 600; border-bottom: 2px solid #ddd; }}
        td {{ padding: 12px; border-bottom: 1px solid #ddd; }}
        .owasp-table {{ margin-top: 20px; }}
        .footer {{ margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; color: #666; font-size: 12px; text-align: center; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 Security Assessment Report</h1>
            <p>Comprehensive vulnerability assessment and remediation roadmap</p>
        </div>

        <div class="section">
            <h2>Executive Summary</h2>
            <pre style="background: #f5f5f5; padding: 15px; border-radius: 4px; white-space: pre-wrap; word-wrap: break-word; overflow-x: auto;">{report['executive_summary']}</pre>
        </div>

        <div class="metrics">
            <div class="metric">
                <div class="metric-value">{report['scan_metadata']['total_vulnerabilities']}</div>
                <div class="metric-label">Total Vulnerabilities</div>
            </div>
            <div class="metric">
                <div class="metric-value">{report['vulnerability_summary']['by_severity'].get('Critical', 0)}</div>
                <div class="metric-label">Critical Issues</div>
            </div>
            <div class="metric">
                <div class="metric-value">{report['vulnerability_summary']['by_severity'].get('High', 0)}</div>
                <div class="metric-label">High Issues</div>
            </div>
            <div class="metric">
                <div class="risk-{report['risk_rating'].lower()}">{report['risk_rating'].upper()}</div>
                <div class="metric-label">Risk Rating</div>
            </div>
        </div>

        <div class="section">
            <h2>OWASP Top 10 Mapping</h2>
            <table class="owasp-table">
                <tr>
                    <th>OWASP Category</th>
                    <th>Count</th>
                </tr>
"""
        
        for category, count in sorted(report['vulnerability_summary']['by_owasp_category'].items()):
            html_content += f"                <tr><td>{category}</td><td>{count}</td></tr>\n"
        
        html_content += f"""
            </table>
        </div>

        <div class="section">
            <h2>Vulnerabilities</h2>
"""
        
        for vuln in report['vulnerabilities']:
            severity_class = vuln['severity'].lower()
            html_content += f"""
            <div class="vulnerability">
                <div class="vuln-title">{vuln['title']}</div>
                <div class="vuln-meta">
                    <div><strong>Severity:</strong> <span class="risk-{severity_class}">{vuln['severity']}</span></div>
                    <div><strong>OWASP:</strong> {vuln['owasp_category']}</div>
                    <div><strong>CVSS:</strong> {vuln['cvss_score']}/10</div>
                </div>
                <div class="vuln-description"><strong>Description:</strong> {vuln['description']}</div>
                <div><strong>Evidence:</strong> {vuln['evidence']}</div>
                <div class="vuln-recommendation"><strong>Recommendation:</strong> {vuln['recommendation']}</div>
            </div>
"""
        
        html_content += f"""
        </div>

        <div class="section">
            <h2>Recommendations</h2>
            <ol>
"""
        
        for i, rec in enumerate(report['recommendations'], 1):
            html_content += f"                <li>{rec}</li>\n"
        
        html_content += f"""
            </ol>
        </div>

        <div class="section">
            <h2>Scan Metadata</h2>
            <table>
                <tr><th>Property</th><th>Value</th></tr>
                <tr><td>Target URL</td><td>{report['scan_metadata']['target_url']}</td></tr>
                <tr><td>Scan Date</td><td>{report['scan_metadata']['scan_date']}</td></tr>
                <tr><td>Scan Duration</td><td>{report['scan_metadata']['scan_duration_seconds']} seconds</td></tr>
                <tr><td>Scanner Version</td><td>{report['scan_metadata']['scanner_version']}</td></tr>
            </table>
        </div>

        <div class="footer">
            <p>Generated by Enterprise Security Scanner v{report['scan_metadata']['scanner_version']} on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p>Confidential - For authorized use only</p>
        </div>
    </div>
</body>
</html>
"""
        
        with open(filename, 'w') as f:
            f.write(html_content)
        print(f"[+] HTML report saved: {filename}")
    
    @staticmethod
    def generate_text_report(report: Dict, filename: str = "security_report.txt"):
        """Generate text report"""
        text_content = f"""
{'='*80}
ENTERPRISE SECURITY ASSESSMENT REPORT
{'='*80}

SCAN METADATA
{'='*80}
Target URL: {report['scan_metadata']['target_url']}
Scan Date: {report['scan_metadata']['scan_date']}
Scan Duration: {report['scan_metadata']['scan_duration_seconds']} seconds
Scanner Version: {report['scan_metadata']['scanner_version']}

VULNERABILITY SUMMARY
{'='*80}
Total Vulnerabilities: {report['scan_metadata']['total_vulnerabilities']}
Overall Risk Rating: {report['risk_rating']}

By Severity:
"""
        
        for severity, count in sorted(report['vulnerability_summary']['by_severity'].items()):
            text_content += f"  - {severity}: {count}\n"
        
        text_content += f"\nBy OWASP Category:\n"
        for category, count in sorted(report['vulnerability_summary']['by_owasp_category'].items()):
            text_content += f"  - {category}: {count}\n"
        
        text_content += f"""

EXECUTIVE SUMMARY
{'='*80}
{report['executive_summary']}

VULNERABILITIES
{'='*80}
"""
        
        for i, vuln in enumerate(report['vulnerabilities'], 1):
            text_content += f"""
[{i}] {vuln['title']}
    ID: {vuln['id']}
    Severity: {vuln['severity']}
    OWASP Category: {vuln['owasp_category']}
    CVSS Score: {vuln['cvss_score']}/10
    Component: {vuln['affected_component']}
    Description: {vuln['description']}
    Evidence: {vuln['evidence']}
    Recommendation: {vuln['recommendation']}
"""
        
        text_content += f"""

RECOMMENDATIONS
{'='*80}
"""
        
        for i, rec in enumerate(report['recommendations'], 1):
            text_content += f"{i}. {rec}\n"
        
        text_content += f"""

{'='*80}
End of Report
{'='*80}
"""
        
        with open(filename, 'w') as f:
            f.write(text_content)
        print(f"[+] Text report saved: {filename}")


def main():
    """Main function"""
    if len(sys.argv) < 2:
        print("Usage: python security_scanner.py <target_url> [--format json|html|text|all]")
        print("Example: python security_scanner.py https://example.com --format all")
        sys.exit(1)
    
    target_url = sys.argv[1]
    report_format = "all"
    
    if len(sys.argv) > 3 and sys.argv[2] == "--format":
        report_format = sys.argv[3]
    
    # Disable SSL warnings
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    
    try:
        # Run scanner
        scanner = SecurityScanner(target_url)
        report = scanner.run_full_scan()
        
        # Generate reports
        print(f"\n{'='*70}")
        print("REPORT GENERATION")
        print(f"{'='*70}\n")
        
        if report_format in ["all", "json"]:
            ReportGenerator.generate_json_report(report)
        
        if report_format in ["all", "html"]:
            ReportGenerator.generate_html_report(report)
        
        if report_format in ["all", "text"]:
            ReportGenerator.generate_text_report(report)
        
        print(f"\n{'='*70}")
        print("SCAN COMPLETE")
        print(f"{'='*70}\n")
        print(f"Total Vulnerabilities Found: {report['scan_metadata']['total_vulnerabilities']}")
        print(f"Risk Rating: {report['risk_rating']}")
        
    except Exception as e:
        print(f"[ERROR] {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
