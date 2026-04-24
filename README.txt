SENTINELSCAN — Setup Instructions
===================================

REQUIREMENTS
------------
- Python 3 (already installed on most PCs)
- No extra packages needed — uses only Python built-in libraries

HOW TO RUN
----------
1. Put both files (server.py and scanner.html) in the same folder

2. Open a terminal / command prompt in that folder

3. Run:
      python server.py
   
   You should see:
      Running at: http://localhost:5000

4. Open scanner.html in Chrome or Edge (just double-click it)

5. The scanner will show "Server running — ready to scan"

6. Type any URL and click "Run Real Scan"

WHAT IT ACTUALLY CHECKS (REAL)
--------------------------------
- HTTP Security Headers (HSTS, CSP, X-Frame-Options, etc.)
- SSL/TLS configuration (TLS 1.0 support, cert expiry, invalid certs)
- Exposed sensitive paths (.git, .env, /admin, /phpinfo.php, etc.)
- CORS policy misconfigurations
- Server version disclosure

TO EXPORT PDF
-------------
After scan finishes → click "Export PDF Report" → in the print dialog → Save as PDF

LEGAL
-----
Only scan websites you own or have written permission to test.
