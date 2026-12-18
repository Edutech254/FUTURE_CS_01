Vulnerability Assessment Report: OWASP Juice Shop
Internship: Future Interns, Cyber Security (Task 1, FUTURE_CS_01)
Analyst: Edwin Mwongera (GitHub: Edutech254)
Date: 18 December 2026
Target: OWASP Juice Shop, run locally in Docker at http://localhost:3000
Tools: Nmap 7.80, OWASP ZAP 2.17.0
1. Objective

Perform a vulnerability assessment of a web application: discover what the target exposes, identify security weaknesses, rate their severity, and recommend fixes.

2. Scope and Authorization
Item	Detail
Target	OWASP Juice Shop (bkimminich/juice-shop Docker image)
Address	127.0.0.1:3000 (my own laptop only)
Authorization	Self-owned test environment. No third-party systems were scanned
Type	Non-destructive scanning: port and service scan, security header review, ZAP spider and automated scan

Juice Shop is an intentionally insecure application maintained by OWASP for security training, so scanning it is legal and safe.

Note on target choice: the first planned target, testphp.vulnweb.com, timed out from my network (Nmap reported all 1000 ports filtered and the browser returned ERR_CONNECTION_TIMED_OUT). I switched to a locally hosted target so the assessment does not depend on a third-party server being online.

Juice Shop running locally

3. Methodology
Service discovery (Nmap): confirm the open port and identify the service.
Header and method review (Nmap scripts): http-enum, http-headers, http-methods.
Automated web scan (ZAP): traditional spider plus AJAX spider (Juice Shop is a JavaScript single-page app), followed by ZAP's passive and active scan rules.
Analysis: merge results, remove duplicates, rate severity, write recommendations.

Commands used:

nmap -Pn -sT -sV -p 3000 -oN nmap_scan.txt 127.0.0.1
nmap -Pn -sT -sV -p 3000 --script http-enum,http-headers,http-methods -oN nmap_web.txt 127.0.0.1
4. Nmap Results

Port 3000/tcp is open. Nmap could not name the service (it labelled it ppp?), but the returned fingerprint is an HTTP response containing the page title OWASP Juice Shop, so the service is a web application.

Nmap service scan

Nmap HTTP scripts

Key observations from the response headers:

Header	Value	Assessment
Access-Control-Allow-Origin	*	Weak: any website can call the API from a browser
Access-Control-Allow-Methods	GET,HEAD,PUT,PATCH,POST,DELETE	Broad set of methods advertised
X-Content-Type-Options	nosniff	Good
X-Frame-Options	SAMEORIGIN	Good (clickjacking protection)
X-Recruiting	/#/jobs	Non-standard header that leaks internal information
Content-Security-Policy	not present	Missing
Transport	plain HTTP, no TLS	Traffic is unencrypted
5. ZAP Results

ZAP finished with 7 alerts: 0 High, 4 Medium, 0 Low, 3 Informational.

ZAP alerts tab

ZAP alert detail

6. Summary of Findings
ID	Finding	Source	Severity
V1	Content Security Policy (CSP) header not set	ZAP, Nmap	Medium
V2	CSP: failure to define directive with no fallback (2 instances)	ZAP	Medium
V3	Cross-domain misconfiguration (wildcard CORS)	ZAP, Nmap	Medium
V4	HTTP-only site (no HTTPS)	ZAP, Nmap	Medium
V5	Suspicious comments in client-side code (3 instances)	ZAP	Informational
V6	Information disclosure through the X-Recruiting header	Nmap	Informational
V7	Broad HTTP methods advertised (PUT, PATCH, DELETE)	Nmap	Informational
V8	Modern web application detected (affects scan coverage)	ZAP	Informational
V9	User-Agent fuzzer check	ZAP	Informational

Severity for V1 to V5, V8 and V9 follows ZAP's own risk rating. V6 and V7 come from my manual review of the Nmap output.

7. Detailed Findings
V1: Content Security Policy header not set (Medium)
Evidence: the HTTP response headers captured by Nmap contain no Content-Security-Policy, and ZAP raised the same alert.
Impact: CSP is the main browser-side defence against cross-site scripting (XSS) and data injection. Without it, any injected script runs with no restriction.
Recommendation: send a CSP header, for example Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self', and tighten it as the app allows. In Node/Express, the helmet package sets this.
V2: CSP directive without fallback (Medium)
Evidence: ZAP flagged 2 instances where a CSP is defined but a directive has no fallback to default-src.
Impact: an incomplete policy leaves gaps that attackers can use to load resources the policy was meant to block.
Recommendation: always define default-src as a fallback and review each directive against the CSP specification.
V3: Cross-domain misconfiguration, wildcard CORS (Medium)
Evidence: Access-Control-Allow-Origin: * in the Nmap output, and a ZAP cross-domain misconfiguration alert.
Impact: any website a user visits can read responses from this application's endpoints in their browser. This can leak data and makes cross-site attacks easier.
Recommendation: replace * with an explicit allow-list of trusted origins, and never combine permissive CORS with authenticated endpoints.
V4: HTTP-only site (Medium)
Evidence: the application is served on http://localhost:3000 with no HTTPS redirect, as shown by ZAP and Nmap.
Impact: in production, traffic could be read or altered by anyone on the network path, including login credentials and session tokens.
Recommendation: serve the application over HTTPS with a valid certificate (for example through a reverse proxy), redirect all HTTP traffic to HTTPS, and enable HSTS.
V5: Suspicious comments in client-side code (Informational)
Evidence: ZAP found 3 instances of comments in delivered JavaScript or HTML that contain keywords such as TODO, bug or admin.
Impact: developer comments can reveal internal logic, endpoints or unfinished security work.
Recommendation: strip comments from production builds with a minifier.
V6: Information disclosure through X-Recruiting header (Informational)
Evidence: every response includes X-Recruiting: /#/jobs.
Impact: custom headers reveal details about the application and its hidden routes. The impact here is low, but it shows how headers can leak internal information.
Recommendation: remove non-essential custom headers, and avoid exposing framework or internal details in responses.
V7: Broad HTTP methods advertised (Informational)
Evidence: the response to an OPTIONS request lists GET,HEAD,PUT,PATCH,POST,DELETE.
Impact: every method that is not strictly needed enlarges the attack surface, particularly the ones that change or delete data.
Recommendation: allow only the methods each endpoint needs, and require authentication and authorization for PUT, PATCH and DELETE.
V8 and V9: Scan context (Informational)

ZAP identified the target as a modern JavaScript web application, so the AJAX spider was needed to crawl it. The User-Agent fuzzer check is informational and does not indicate a vulnerability by itself.

8. Positive Observations
X-Content-Type-Options: nosniff is set, which prevents MIME-type sniffing.
X-Frame-Options: SAMEORIGIN is set, which gives basic clickjacking protection.
The scan found no High-risk issues in the areas ZAP can test automatically.
9. Limitations
This was an automated, mostly passive assessment. A clean High-risk result from ZAP does not mean the application is safe. Juice Shop is deliberately built with many vulnerabilities (for example injection, broken access control and exposed files) that automated scanners often miss in single-page apps and that need manual testing.
Findings are based on one scan session of a local instance and reflect its state at that time.
Severity ratings follow ZAP's ratings and my own review, and have not been verified with a CVSS calculation.
10. Priority Remediation Plan
High priority: enable HTTPS with HSTS (V4) and restrict CORS to a trusted allow-list (V3).
High priority: add a complete Content Security Policy with a default-src fallback (V1, V2).
Medium priority: remove unnecessary custom headers and restrict HTTP methods to what each endpoint needs (V6, V7).
Low priority: strip comments from production code (V5).
Ongoing: run authenticated and manual testing to cover what automated scans cannot, and rerun the scan after each fix to confirm it is resolved.
11. Conclusion

The assessment found 4 medium-risk and 5 informational issues, all related to missing or weak browser security controls and transport security rather than to flaws in application logic. Each can be fixed with standard configuration changes. Because automated scanning has known blind spots on JavaScript applications, the next step would be manual testing of authentication, access control and input handling.

12. References
OWASP Juice Shop: https://owasp.org/www-project-juice-shop/
OWASP ZAP: https://www.zaproxy.org/
OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/
Nmap: https://nmap.org/
