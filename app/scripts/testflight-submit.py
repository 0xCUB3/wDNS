#!/usr/bin/env python3
"""After testflight.sh: gives a build's iOS and Mac uploads their test notes,
adds them to the external testers and asks for beta review. Safe to run again;
prints each one's state.   testflight-submit.py <build> <notes.txt>

Uses testflight.sh's key: WDNS_ASC_KEY, WDNS_ASC_KEY_ID, WDNS_ASC_ISSUER."""
import base64, json, os, subprocess, sys, time, urllib.error, urllib.request

BUNDLE = os.environ.get("WDNS_BUNDLE_ID", "skula.wDNS")
build, notes = sys.argv[1], open(sys.argv[2], encoding="utf-8").read().strip()


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token():
    now = int(time.time())
    parts = [{"alg": "ES256", "kid": os.environ["WDNS_ASC_KEY_ID"], "typ": "JWT"},
             {"iss": os.environ["WDNS_ASC_ISSUER"], "iat": now, "exp": now + 600, "aud": "appstoreconnect-v1"}]
    message = ".".join(b64(json.dumps(p).encode()) for p in parts)
    der = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", os.environ["WDNS_ASC_KEY"]], input=message.encode())
    # DER SEQUENCE { INTEGER r, INTEGER s } to the raw 64 bytes a JWT wants.
    r = der[4:4 + der[3]]
    s = der[6 + der[3]:]
    return message + "." + b64(b"".join(n.lstrip(b"\0").rjust(32, b"\0") for n in (r, s)))


TOKEN = token()


def call(method, path, body=None):
    request = urllib.request.Request("https://api.appstoreconnect.apple.com/v1" + path, method=method,
                                     data=body and json.dumps({"data": body}).encode(),
                                     headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request) as response:
            return json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        print(f"  {method} {path.split('?')[0]}: {error.code} {error.read().decode()[:300]}")
        return {}


def ref(kind, id):
    return {"data": {"type": kind, "id": id}}


app = call("GET", f"/apps?filter[bundleId]={BUNDLE}")["data"][0]["id"]
groups = [g["id"] for g in call("GET", f"/betaGroups?filter[app]={app}")["data"] if not g["attributes"]["isInternalGroup"]]
found = call("GET", f"/builds?filter[app]={app}&filter[version]={build}&include=preReleaseVersion,buildBetaDetail")
extra = {i["id"]: i["attributes"] for i in found.get("included", [])}
for b in found.get("data", []):
    id = b["id"]
    platform = extra[b["relationships"]["preReleaseVersion"]["data"]["id"]]["platform"]
    state = extra[b["relationships"]["buildBetaDetail"]["data"]["id"]]["externalBuildState"]
    print(platform, build, b["attributes"]["processingState"], state)
    if b["attributes"]["processingState"] != "VALID" or state in ("IN_BETA_TESTING", "IN_BETA_REVIEW", "WAITING_FOR_BETA_REVIEW"):
        continue
    if b["attributes"]["usesNonExemptEncryption"] is None:
        call("PATCH", f"/builds/{id}", {"type": "builds", "id": id, "attributes": {"usesNonExemptEncryption": False}})
    text = next((l for l in call("GET", f"/builds/{id}/betaBuildLocalizations")["data"] if l["attributes"]["locale"] == "en-US"), None)
    if text:
        call("PATCH", f"/betaBuildLocalizations/{text['id']}", {"type": "betaBuildLocalizations", "id": text["id"], "attributes": {"whatsNew": notes}})
    else:
        call("POST", "/betaBuildLocalizations", {"type": "betaBuildLocalizations", "attributes": {"locale": "en-US", "whatsNew": notes},
                                                 "relationships": {"build": ref("builds", id)}})
    for group in groups:
        call("POST", f"/betaGroups/{group}/relationships/builds", [{"type": "builds", "id": id}])
    call("POST", "/betaAppReviewSubmissions", {"type": "betaAppReviewSubmissions", "relationships": {"build": ref("builds", id)}})
