#!/usr/bin/env python3
"""
SentinelScan Backend Server
Run: python server.py
Then open scanner.html in your browser
"""

import http.server
import json
import ssl
import socket
import urllib.request
import urllib.parse
import urllib.error
import threading
import re
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler

PORT = 5000

class ScanHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        print(f"[SERVER] {args[0]} {args[1]} {args[2]}")

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors()
        self.end_headers()

    def do_GET(self):
        if self.path == '/':
            self.serve_file('scanner.html', 'text/html')
        elif self.path.startswith('/scan?'):
            params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            url = params.get('url', [''])[0]
            if not url:
                self.json_error('No URL provided')
                return
            self.run_scan(url)
        else:
            self.send_response(404)
            self.end_headers()

    def serve_file(self, filename, content_type):
        try:
            with open(filename, 'rb') as f:
                content = f.read()
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self._cors()
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            self.send_response(404)
            self.end_headers()

    def json_error(self, msg):
        self.send_response(400)
        self.send_header('Content-Type', 'application/json')
        self._cors()
        self.end_headers()
        self.wfile.write(json.dumps({'error': msg}).encode())

    def _cors(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')

    def run_scan(self, url):
        if not url.startswith('http'):
            url = 'https://' + url

        findings = []
        findings += check_http_headers(url)
        findings += check_ssl(url)
        findings += check_hidden_paths(url)
        findings += check_cors(url)
        findings += check_server_info(url)

        result = {
            'url': url,
            'findings': findings,
            'counts': {
                'critical': sum(1 for f in findings if f['severity'] == 'critical'),
                'high':     sum(1 for f in findings if f['severity'] == 'high'),
                'medium':   sum(1 for f in findings if f['severity'] == 'medium'),
                'low':      sum(1 for f in findings if f['severity'] == 'low'),
            }
        }

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self._cors()
        self.end_headers()
        self.wfile.write(json.dumps(result).encode())


# ─────────────────────────────────────────────
# REAL SCAN FUNCTIONS
# ─────────────────────────────────────────────

def fetch_headers(url, timeout=8):
    """Fetch response headers from URL"""
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'SentinelScan/1.0'})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return dict(resp.headers), resp.status, None
    except Exception as e:
        return {}, 0, str(e)


def check_http_headers(url):
    findings = []
    headers, status, err = fetch_headers(url)
    if err and not headers:
        return [{'name': 'Could Not Reach Target', 'severity': 'low',
                 'category': 'Connectivity',
                 'desc': f'Server returned an error or is unreachable: {err}',
                 'cvss': '0.0', 'fix': 'Ensure the URL is correct and the server is running.'}]

    h = {k.lower(): v for k, v in headers.items()}

    if 'strict-transport-security' not in h:
        findings.append({
            'name': 'Missing HSTS Header',
            'severity': 'high',
            'category': 'HTTP Headers',
            'desc': 'Strict-Transport-Security header is absent. This allows SSL-stripping attacks.',
            'cvss': '7.4',
            'fix': 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'
        })

    if 'content-security-policy' not in h:
        findings.append({
            'name': 'Missing Content-Security-Policy',
            'severity': 'medium',
            'category': 'HTTP Headers',
            'desc': 'No CSP header found. Site is more vulnerable to XSS attacks.',
            'cvss': '6.1',
            'fix': "Add: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'"
        })

    if 'x-frame-options' not in h and 'frame-ancestors' not in h.get('content-security-policy', ''):
        findings.append({
            'name': 'Clickjacking Risk (Missing X-Frame-Options)',
            'severity': 'medium',
            'category': 'HTTP Headers',
            'desc': 'X-Frame-Options header missing. Site can be embedded in iframes for clickjacking.',
            'cvss': '5.4',
            'fix': 'Add: X-Frame-Options: DENY'
        })

    if 'x-content-type-options' not in h:
        findings.append({
            'name': 'Missing X-Content-Type-Options',
            'severity': 'low',
            'category': 'HTTP Headers',
            'desc': 'Browser may MIME-sniff responses away from the declared content-type.',
            'cvss': '3.1',
            'fix': 'Add: X-Content-Type-Options: nosniff'
        })

    if 'referrer-policy' not in h:
        findings.append({
            'name': 'Missing Referrer-Policy',
            'severity': 'low',
            'category': 'HTTP Headers',
            'desc': 'No Referrer-Policy set. URLs with sensitive tokens may leak to third parties.',
            'cvss': '2.5',
            'fix': 'Add: Referrer-Policy: strict-origin-when-cross-origin'
        })

    if 'permissions-policy' not in h and 'feature-policy' not in h:
        findings.append({
            'name': 'Missing Permissions-Policy',
            'severity': 'low',
            'category': 'HTTP Headers',
            'desc': 'No Permissions-Policy header. Camera, microphone, geolocation APIs are unrestricted.',
            'cvss': '2.1',
            'fix': 'Add: Permissions-Policy: camera=(), microphone=(), geolocation=()'
        })

    return findings


def check_ssl(url):
    findings = []
    if not url.startswith('https'):
        findings.append({
            'name': 'No HTTPS / Plaintext HTTP',
            'severity': 'critical',
            'category': 'SSL/TLS',
            'desc': 'Site is served over plain HTTP. All traffic is unencrypted and can be intercepted.',
            'cvss': '9.1',
            'fix': 'Install an SSL certificate and redirect all HTTP traffic to HTTPS. Use Let\'s Encrypt for free certs.'
        })
        return findings

    try:
        hostname = urllib.parse.urlparse(url).hostname
        ctx_bad = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_bad.check_hostname = False
        ctx_bad.verify_mode = ssl.CERT_NONE

        # Check for TLS 1.0 support
        try:
            ctx10 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx10.check_hostname = False
            ctx10.verify_mode = ssl.CERT_NONE
            ctx10.minimum_version = ssl.TLSVersion.TLSv1
            ctx10.maximum_version = ssl.TLSVersion.TLSv1
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with ctx10.wrap_socket(sock, server_hostname=hostname):
                    findings.append({
                        'name': 'TLS 1.0 Supported (Deprecated)',
                        'severity': 'high',
                        'category': 'SSL/TLS',
                        'desc': 'Server accepts TLS 1.0 connections. This protocol is deprecated and vulnerable to BEAST and POODLE attacks.',
                        'cvss': '7.5',
                        'fix': 'Disable TLS 1.0 and 1.1 in your server config. Only allow TLS 1.2 and TLS 1.3.'
                    })
        except:
            pass

        # Check certificate validity
        try:
            ctx_verify = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with ctx_verify.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    # Check expiry
                    import datetime
                    expire_str = cert.get('notAfter', '')
                    if expire_str:
                        expire = datetime.datetime.strptime(expire_str, '%b %d %H:%M:%S %Y %Z')
                        days_left = (expire - datetime.datetime.utcnow()).days
                        if days_left < 30:
                            findings.append({
                                'name': f'SSL Certificate Expiring Soon ({days_left} days)',
                                'severity': 'high' if days_left < 14 else 'medium',
                                'category': 'SSL/TLS',
                                'desc': f'SSL certificate expires in {days_left} days. Expired certificates cause browser warnings and break HTTPS.',
                                'cvss': '6.5',
                                'fix': 'Renew your SSL certificate immediately. Set up auto-renewal with Let\'s Encrypt / Certbot.'
                            })
        except ssl.SSLCertVerificationError:
            findings.append({
                'name': 'Invalid / Untrusted SSL Certificate',
                'severity': 'critical',
                'category': 'SSL/TLS',
                'desc': 'The SSL certificate is invalid, self-signed, or not trusted by browsers. Users will see security warnings.',
                'cvss': '8.1',
                'fix': 'Install a valid certificate from a trusted CA. Use Let\'s Encrypt for free trusted certificates.'
            })
        except:
            pass

    except Exception as e:
        pass

    return findings


def check_hidden_paths(url):
    findings = []
    base = url.rstrip('/')
    sensitive_paths = [
        ('/.git/HEAD',        'critical', '.git Directory Exposed',
         'The .git directory is publicly accessible. Source code, commit history, and hardcoded secrets can be extracted.',
         '9.8', 'Block /.git in your web server config: deny all access to this path.'),
        ('/.env',             'critical', '.env File Exposed',
         '.env file is publicly accessible. This likely contains database passwords, API keys, and secret tokens.',
         '9.9', 'Block access to .env files in your web server config immediately and rotate all exposed credentials.'),
        ('/admin',            'high',     'Admin Panel Exposed',
         'An admin panel is publicly reachable without IP restrictions.',
         '8.2', 'Restrict admin access by IP whitelist. Enable 2FA. Move to a non-standard path.'),
        ('/wp-admin',         'high',     'WordPress Admin Exposed',
         'WordPress admin panel is publicly accessible, a common brute-force target.',
         '7.5', 'Add IP restriction to /wp-admin. Use a security plugin like Wordfence. Enable 2FA.'),
        ('/phpinfo.php',      'high',     'PHP Info Page Exposed',
         'phpinfo() page reveals PHP version, server config, loaded modules and environment variables.',
         '7.2', 'Delete or restrict phpinfo.php immediately.'),
        ('/server-status',    'medium',   'Apache Server Status Exposed',
         'Apache mod_status page reveals server load, active connections and internal IPs.',
         '5.3', 'Disable mod_status or restrict to localhost only.'),
        ('/backup',           'medium',   'Backup Directory Accessible',
         'A /backup directory is accessible. May contain database dumps or old code.',
         '6.5', 'Remove public backup directories and store backups outside the web root.'),
        ('/config.php',       'critical', 'Config File Exposed',
         'config.php is publicly accessible and may contain database credentials.',
         '9.5', 'Move config files outside the web root or restrict access via web server config.'),
        ('/robots.txt',       'low',      'Robots.txt Reveals Hidden Paths',
         'robots.txt discloses paths that the site wants to hide from search engines — useful for attackers.',
         '2.5', 'Avoid listing sensitive paths in robots.txt. Security by obscurity is not real security.'),
    ]

    for path, severity, name, desc, cvss, fix in sensitive_paths:
        try:
            req = urllib.request.Request(
                base + path,
                headers={'User-Agent': 'SentinelScan/1.0'}
            )
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                if resp.status in (200, 301, 302, 403):
                    # 403 still means it exists
                    note = ' (Returns 403 — exists but access restricted)' if resp.status == 403 else ''
                    findings.append({
                        'name': name + note,
                        'severity': severity if resp.status != 403 else 'low',
                        'category': 'Exposed Paths',
                        'desc': desc,
                        'cvss': cvss,
                        'fix': fix
                    })
        except urllib.error.HTTPError as e:
            if e.code == 403:
                findings.append({
                    'name': name + ' (403 — path exists)',
                    'severity': 'low',
                    'category': 'Exposed Paths',
                    'desc': desc,
                    'cvss': '2.0',
                    'fix': fix
                })
        except:
            pass

    return findings


def check_cors(url):
    findings = []
    try:
        req = urllib.request.Request(
            url,
            headers={
                'User-Agent': 'SentinelScan/1.0',
                'Origin': 'https://evil-attacker.com'
            }
        )
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            acao = headers.get('access-control-allow-origin', '')
            acac = headers.get('access-control-allow-credentials', '')

            if acao == '*':
                findings.append({
                    'name': 'Wildcard CORS Policy',
                    'severity': 'medium',
                    'category': 'CORS',
                    'desc': 'Server returns Access-Control-Allow-Origin: * — any website can read responses from this server.',
                    'cvss': '6.5',
                    'fix': 'Replace wildcard with explicit trusted origins: Access-Control-Allow-Origin: https://yourdomain.com'
                })
            elif acao == 'https://evil-attacker.com':
                findings.append({
                    'name': 'CORS Reflects Arbitrary Origin',
                    'severity': 'critical',
                    'category': 'CORS',
                    'desc': 'Server blindly reflects the Origin header back. Any site can make authenticated cross-origin requests.',
                    'cvss': '9.1',
                    'fix': 'Validate Origin against a strict whitelist. Never reflect arbitrary origins.'
                })

            if acac.lower() == 'true' and acao in ('*', 'https://evil-attacker.com'):
                findings.append({
                    'name': 'CORS Allows Credentials with Unsafe Origin',
                    'severity': 'critical',
                    'category': 'CORS',
                    'desc': 'Credentials (cookies/auth) are allowed with an unsafe CORS origin. Attackers can steal authenticated session data.',
                    'cvss': '9.6',
                    'fix': 'Never combine Access-Control-Allow-Credentials: true with a wildcard or reflected origin.'
                })
    except:
        pass
    return findings


def check_server_info(url):
    findings = []
    headers, status, err = fetch_headers(url)
    if not headers:
        return findings

    h = {k.lower(): v for k, v in headers.items()}

    server = h.get('server', '')
    powered = h.get('x-powered-by', '')

    if server and server.lower() not in ('', 'unknown'):
        findings.append({
            'name': f'Server Version Disclosed: {server}',
            'severity': 'low',
            'category': 'Information Disclosure',
            'desc': f'Server header reveals: "{server}". Attackers can look up known CVEs for this exact version.',
            'cvss': '3.1',
            'fix': 'Hide server version. Nginx: server_tokens off; Apache: ServerTokens Prod'
        })

    if powered:
        findings.append({
            'name': f'Technology Stack Disclosed: {powered}',
            'severity': 'low',
            'category': 'Information Disclosure',
            'desc': f'X-Powered-By header reveals: "{powered}". Exposes backend technology to attackers.',
            'cvss': '2.8',
            'fix': 'Remove X-Powered-By header. In PHP: expose_php = Off in php.ini'
        })

    return findings


if __name__ == '__main__':
    print(f"""
╔══════════════════════════════════════════╗
║         SENTINELSCAN SERVER              ║
║  Real vulnerability scanner backend     ║
╠══════════════════════════════════════════╣
║  Running at: http://localhost:{PORT}        ║
║  Open scanner.html in your browser       ║
║  Press Ctrl+C to stop                   ║
╚══════════════════════════════════════════╝
""")
    server = HTTPServer(('localhost', PORT), ScanHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[SERVER] Stopped.")
        sys.exit(0)
