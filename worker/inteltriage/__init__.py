"""
inteltriage — domain / IP threat assessment (SOC Tier 3 checklist).

For each target the engine collects reputation (VirusTotal, AlienVault OTX,
AbuseIPDB, URLhaus, ThreatFox, Shodan InternetDB), campaign links, hidden-risk
heuristics (DGA, brand / VPS / CDN impersonation, risky TLD, dynamic DNS),
legitimacy data (RDAP/WHOIS, DNS, ASN, HTTP status) and running services, then
classifies it as Độc hại / Nghi ngờ / Rủi ro thấp / An toàn and writes the
results as JSON and as an Excel report with the analyst template columns.

Nothing here touches samples: it only queries public intel services and, when
the job allows it, sends one HTTP(S) GET to the target to see if it is active.
"""

VERSION = "1.0"
