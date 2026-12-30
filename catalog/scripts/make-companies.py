#!/usr/bin/env python3
"""Builds catalog/companies.json from AdGuard's companiesdb (CC BY-SA 4.0,
https://github.com/AdguardTeam/companiesdb): tracker domains, the company
behind each and what kind of tracker it is, for "who does each app talk
to". Run it to refresh: python3 -I catalog/scripts/make-companies.py"""
import json, os, urllib.request

BASE = "https://raw.githubusercontent.com/AdguardTeam/companiesdb/main/dist/"
# companiesdb categories, in words people use.
KINDS = {
    "advertising": "Advertising", "site_analytics": "Analytics", "social_media": "Social",
    "customer_interaction": "Customer chat", "audio_video_player": "Video", "comments": "Comments",
    "essential": "Essential", "misc": "Other", "hosting": "Hosting", "pornvertising": "Adult ads",
    "cdn": "Content delivery", "consent": "Consent", "extensions": "Extensions", "email": "Email",
    "telemetry": "Telemetry", "mobile_analytics": "App analytics", "unknown": "Other",
}

def get(name):
    with urllib.request.urlopen(BASE + name, timeout=60) as r:
        return json.load(r)

trackers, companies = get("trackers.json"), get("companies.json")["companies"]
categories = trackers["categories"]
out = {}
for domain, tracker_id in sorted(trackers["trackerDomains"].items()):
    t = trackers["trackers"].get(tracker_id)
    if not t:
        continue
    company = companies.get(t.get("companyId") or "", {}).get("name") or t["name"]
    kind = KINDS.get(categories.get(str(t.get("categoryId")), "unknown"), "Other")
    out[domain] = [company, kind]
path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "companies.json")
with open(path, "w") as f:
    json.dump({"source": "AdGuard companiesdb, CC BY-SA 4.0", "updated": trackers["timeUpdated"], "domains": out}, f,
              separators=(",", ":"), sort_keys=True)
print(len(out), "domains")
