"""python3 -I server/pir/test_submissions.py

The App Store tests need the cryptography package (python3-cryptography)."""
import base64, contextlib, datetime, http.client, importlib.util, io, json, os, re, socket, tempfile, threading, time, unittest, urllib.error, urllib.request
from unittest import mock

spec = importlib.util.spec_from_file_location("submissions", os.path.join(os.path.dirname(os.path.abspath(__file__)), "submissions.py"))
s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def post(port, auth, body, jws=None):
    headers = {"Content-Type": "application/json"}
    if auth is not None: headers["Authorization"] = auth
    if jws is not None: headers["X-App-Store-JWS"] = jws
    req = urllib.request.Request(f"http://127.0.0.1:{port}/submit", data=json.dumps(body).encode(), method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, None


def quiet_collect(*args):
    with contextlib.redirect_stdout(io.StringIO()):
        s.collect(*args)


class Store(unittest.TestCase):
    def test_validates_and_caps(self):
        store = {"domains": {}, "lists": {}}
        ok, bad = s.add(store, {"domains": ["ads.example.com", "x", "1.2.3.4", "UPPER.com", "a b.com"],
                                "lists": ["https://example.com/l.txt", "http://example.com/l.txt", "https://u:p@e.com/", "https://e.com:8443/"]}, 10)
        self.assertEqual((ok, bad), (2, 7))
        self.assertEqual(store, {"domains": {"ads.example.com": 10}, "lists": {"https://example.com/l.txt": 10}})
        self.assertEqual(s.add(store, {"domains": ["d%d.com" % i for i in range(s.MAX_PER_REQUEST + 1)]}, 10), (0, 1))
        self.assertEqual(s.add(store, "junk", 10), (0, 0))

    def test_resend_renews_and_stale_expire(self):
        store = {"domains": {}, "lists": {}}
        s.add(store, {"domains": ["old.com", "kept.com"]}, 0)
        day = 86400
        s.add(store, {"domains": ["kept.com"]}, 20 * day)
        s.expire(store, (s.EXPIRE_DAYS + 1) * day)
        self.assertEqual(list(store["domains"]), ["kept.com"])

    def test_full_store_keeps_existing_entries(self):
        store = {"domains": {f"d{i}.com": 0 for i in range(s.MAX_DOMAINS)}, "lists": {}}
        self.assertEqual(s.add(store, {"domains": ["d1.com", "new.com"]}, 5), (1, 1))
        self.assertEqual(store["domains"]["d1.com"], 5)

    def test_list_id_matches_the_app(self):
        # app/Shared/Settings.swift CustomList.submittedID computes the same.
        self.assertEqual(s.list_id("https://example.com/list.txt"), "url-2903a3aa42833ffa")

    def test_validates_url_path_keys(self):
        store = {"domains": {}, "lists": {}}
        ok, bad = s.add(
            store,
            {
                "domains": [
                    "facebook.com/tr",
                    "youtube.com/youtubei/v1/player/ad_break",
                    "cdn.example.com/w_300,h_250/ad.png",
                    "example.com/a/b/c/d/e",        # >4 segments
                    "example.com/ads/",             # trailing slash
                    "example.com/a//b",             # empty segment
                    "example.com/a/../b",           # traversal
                    "example.com/ads?x=1",          # query
                    "example.com/ADS",              # uppercase
                    "example.com/a\"b",             # quote injection
                ]
            },
            10,
        )
        self.assertEqual((ok, bad), (3, 7))
        self.assertEqual(
            sorted(store["domains"]),
            ["cdn.example.com/w_300,h_250/ad.png", "facebook.com/tr", "youtube.com/youtubei/v1/player/ad_break"],
        )

    def test_rejects_newlines_and_malformed_urls(self):
        self.assertFalse(s.valid_domain("example.com\n"))
        self.assertFalse(s.valid_domain("example.com/ads\n"))
        for bad in ("https://example.com:abc/", "https://example.com:99999/", "https://[::1/", "https://example.com/\r\nX: 1"):
            self.assertFalse(s.valid_url(bad), bad)

    def test_load_handles_non_dict_json(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "store.json")
            for raw in ("[]", '"hi"', '{"domains": [], "lists": 123}'):
                with open(path, "w") as f:
                    f.write(raw)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(s.load(path), {"domains": {}, "lists": {}})


class Fetch(unittest.TestCase):
    def test_refuses_private_addresses_and_plain_http(self):
        for url in ["https://localhost/x", "https://127.0.0.1/x", "https://169.254.169.254/latest", "http://example.com/"]:
            with self.assertRaises(ValueError, msg=url):
                s.fetch(url)

    def test_redirect_without_location_raises(self):
        resp = mock.MagicMock(status=302)
        resp.getheader.return_value = None
        conn = mock.MagicMock()
        conn.getresponse.return_value = resp
        with mock.patch.object(s, "public_addresses", return_value=["93.184.216.34"]), \
             mock.patch.object(s, "PinnedHTTPS", return_value=conn):
            with self.assertRaisesRegex(ValueError, "without Location"):
                s.fetch("https://example.com/list.txt")

    def test_slow_drip_hits_total_deadline(self):
        resp = mock.MagicMock(status=200)
        resp.read.side_effect = [b"a", b"b", b""]
        conn = mock.MagicMock(sock=mock.MagicMock())
        conn.getresponse.return_value = resp
        # Start at t=0 (deadline=30), then jump past deadline on the second chunk read.
        with mock.patch.object(s, "public_addresses", return_value=["93.184.216.34"]), \
             mock.patch.object(s, "PinnedHTTPS", return_value=conn), \
             mock.patch.object(s.time, "monotonic", side_effect=[0.0, 1.0, 1.0, 2.0, 31.0]):
            with self.assertRaisesRegex(TimeoutError, "deadline"):
                s.fetch("https://example.com/slow.txt")
        conn.close.assert_called_once()

    def test_public_addresses_prefer_ipv4(self):
        infos = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1", 443, 0, 0)),
                 (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.16.0.1", 443)),
                 (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
                 (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:4700::1", 443, 0, 0))]
        with mock.patch.object(s.socket, "getaddrinfo", return_value=infos):
            self.assertEqual(s.public_addresses("example.com"), ["104.16.0.1", "2606:4700::1"])
            self.assertEqual(s.public_address("example.com"), "104.16.0.1")

    def test_collect_writes_domains_lists_and_keeps_last_good_copy(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store.json"); out = os.path.join(d, "out"); cache = os.path.join(d, "cache")
            os.makedirs(out)
            good = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/popupads.txt"
            gone = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/no-such-file"
            now = int(time.time())
            with open(store, "w") as f:
                json.dump({"domains": {"b.com": now, "a.com": now, "stale.com": 0}, "lists": {good: now, gone: now}}, f)
            os.makedirs(cache)
            with open(os.path.join(cache, s.list_id(gone) + ".txt"), "w") as f: f.write("0.0.0.0 cached.example\n")
            quiet_collect(store, out, cache)
            with open(os.path.join(out, "submitted.txt")) as f: self.assertEqual(f.read(), "a.com\nb.com\n")
            self.assertGreater(os.path.getsize(os.path.join(out, s.list_id(good) + ".txt")), 1000)
            with open(os.path.join(out, s.list_id(gone) + ".txt")) as f: self.assertEqual(f.read(), "0.0.0.0 cached.example\n")
            with open(store) as f: self.assertNotIn("stale.com", json.load(f)["domains"])

    def test_collect_caps_total_bytes_without_holding_bodies_and_writes_atomically(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store.json"); out = os.path.join(d, "out"); cache = os.path.join(d, "cache")
            os.makedirs(out); os.makedirs(cache)
            newest = "https://example.com/newest.txt"
            middle = "https://example.com/middle.txt"
            oldest = "https://example.com/oldest.txt"
            broken = "https://example.com/broken.txt"
            now = int(time.time())
            with open(store, "w") as f:
                json.dump({"domains": {}, "lists": {newest: now, middle: now - 10, oldest: now - 20, broken: now - 30}}, f)
            with open(os.path.join(cache, s.list_id(broken) + ".txt"), "wb") as f:
                f.write(b"keep")
            bodies = {newest: b"1" * 10, middle: b"2" * 8, oldest: b"3" * 5}

            def fake_fetch(url):
                if url == broken:
                    raise OSError("boom")
                return bodies[url]

            seen_results = []
            real_executor = s.concurrent.futures.ThreadPoolExecutor

            class RecordingExecutor(real_executor):
                def map(self, fn, *iterables, **kwargs):
                    res = list(super().map(fn, *iterables, **kwargs))
                    seen_results.extend(res)
                    return iter(res)

            replaced = []
            real_replace = os.replace

            def tracking_replace(src, dst):
                replaced.append((src, dst))
                return real_replace(src, dst)

            with mock.patch.object(s, "MAX_TOTAL_LIST_BYTES", 15), \
                 mock.patch.object(s, "fetch", side_effect=fake_fetch), \
                 mock.patch.object(s.concurrent.futures, "ThreadPoolExecutor", RecordingExecutor), \
                 mock.patch.object(s.os, "replace", side_effect=tracking_replace):
                quiet_collect(store, out, cache)

            self.assertEqual(len(seen_results), 4)
            for item in seen_results:
                self.assertEqual(len(item), 3)
                name, cached, size = item
                self.assertIsInstance(name, str)
                self.assertIsInstance(cached, str)
                self.assertIsInstance(size, int)
                self.assertFalse(any(isinstance(x, (bytes, bytearray)) for x in item))

            cache_replaced = {dst for src, dst in replaced if dst.startswith(cache + os.sep) and src.endswith(".tmp")}
            self.assertEqual(cache_replaced, {os.path.join(cache, s.list_id(u) + ".txt") for u in bodies})
            self.assertEqual(sorted(os.listdir(out)), sorted(["submitted.txt", s.list_id(newest) + ".txt", s.list_id(oldest) + ".txt"]))
            self.assertFalse(any(n.endswith(".tmp") for n in os.listdir(cache)))
            self.assertFalse(any(n.endswith(".tmp") for n in os.listdir(out)))
            with open(os.path.join(cache, s.list_id(broken) + ".txt"), "rb") as f:
                self.assertEqual(f.read(), b"keep")


    def test_logs_never_name_a_list_or_its_host(self):
        urls = ["https://secret.example/token123", "https://redirects.example/token123", "https://big.example/token123"]
        errors = {urls[0]: OSError("cannot connect to secret.example"), urls[1]: s.FetchError("HTTP 404")}

        def fake_fetch(url):
            if url in errors:
                raise errors[url]
            return b"x" * 100

        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store.json"); now = int(time.time())
            with open(store, "w") as f:
                json.dump({"domains": {"mine.example": now}, "lists": {u: now for u in urls}}, f)
            log = io.StringIO()
            with mock.patch.object(s, "fetch", side_effect=fake_fetch), mock.patch.object(s, "MAX_TOTAL_LIST_BYTES", 50), \
                 contextlib.redirect_stderr(log), contextlib.redirect_stdout(log):
                s.collect(store, d, os.path.join(d, "cache"))
        self.assertNotIn(".example", log.getvalue())
        self.assertNotIn("token123", log.getvalue())
        self.assertIn(f"{s.list_id(urls[0])}: OSError\n", log.getvalue())
        self.assertIn(f"{s.list_id(urls[1])}: HTTP 404\n", log.getvalue())
        self.assertIn(f"{s.list_id(urls[2])}: over the total size cap", log.getvalue())

    def test_failed_request_logs_no_address(self):
        log = io.StringIO()
        with contextlib.redirect_stderr(log):
            try:
                raise ConnectionResetError("203.0.113.9 reset")
            except ConnectionResetError:
                s.Server.handle_error(None, None, ("203.0.113.9", 4242))
        self.assertEqual(log.getvalue(), "request failed: ConnectionResetError\n")


class Publish(unittest.TestCase):
    CUSTOM = "url-0123456789abcdef"

    def build(self, d):
        lists = {
            "ads": ["ads.example", "shared.example", "tracker.example"],
            "url-paths": ["site.example/ads"],
            "referral": ["allowed.example"],
            "empty": [],
            self.CUSTOM: ["custom.example", "shared.example"],
            "submitted": ["ads.example", "nas.home.arpa", "user.example", "user.example/invite/4f9c2ab81d7e4f9c2ab81d7e"],
        }
        os.makedirs(os.path.join(d, "lists"))
        for id, keys in lists.items():
            with open(os.path.join(d, "lists", id + ".txt"), "w") as f:
                f.write("\n".join(keys) + "\n")
        with open(os.path.join(d, "manifest.json"), "w") as f:
            json.dump({"superset": 99, "verified_blooms": {"url-paths": {}}, "lists": [
                {"id": id, "keys": len(keys), **({"allowlist": True} if id == "referral" else {})} for id, keys in lists.items()]}, f)

    def published(self, d):
        with open(os.path.join(d, "public-superset.txt")) as f: keys = f.read().splitlines()
        with open(os.path.join(d, "public", "manifest.json")) as f: manifest = json.load(f)
        self.assertEqual((manifest["version"], manifest["superset"]), ("7", len(keys)))
        self.assertIn("url-paths", manifest["verified_blooms"])
        return keys, [l["id"] for l in manifest["lists"]]

    def test_additions_are_published_for_todays_apps_except_private_ones(self):
        with tempfile.TemporaryDirectory() as d:
            self.build(d)
            ids = s.publish(d, "7")
            self.assertEqual(ids, ["ads", "url-paths", "referral", "empty", self.CUSTOM])
            self.assertEqual(self.published(d), (
                ["ads.example", "custom.example", "shared.example", "site.example/ads", "tracker.example", "user.example"], ids))

    def test_no_addition_is_published_when_turned_off(self):
        with tempfile.TemporaryDirectory() as d:
            self.build(d)
            ids = s.publish(d, "7", additions=False)
            self.assertEqual(ids, ["ads", "url-paths", "referral", "empty"])
            self.assertEqual(self.published(d), (["ads.example", "shared.example", "site.example/ads", "tracker.example"], ids))

    def test_looks_private(self):
        for key in ("printer.local", "nas.home.arpa", "wiki.corp/page", "a.com/u/jo@mail.com", "a.com/u/jo%40mail.com",
                    "a.com/d/123e4567-e89b-12d3-a456-426614174000", "a.com/share/9f8e7d6c5b4a39281706f5e4"):
            self.assertTrue(s.looks_private(key), key)
        for key in ("ads.example.com", "local.com", "home.example", "a.com/@someone", "facebook.com/tr", "cdn.a.com/w_300,h_250/ad.png",
                    "youtube.com/youtubei/v1/player/ad_break", "a.com/pagead/js/adsbygoogle.js", "a.com/how-to-fix-your-iphone-in-2026",
                    "a.com/internationalizationsettings", "a.com/12345678901234567890"):
            self.assertFalse(s.looks_private(key), key)


class Pinned(unittest.TestCase):
    def test_tries_next_address_when_first_fails(self):
        tried = []

        def connect(addr, timeout):
            tried.append(addr[0])
            if addr[0] == "2001:db8::1":
                raise OSError("refused")
            return f"tcp:{addr[0]}"

        conn = s.PinnedHTTPS("example.com", ["2001:db8::1", "198.51.100.1"])
        with mock.patch.object(s.socket, "create_connection", side_effect=connect), \
             mock.patch.object(conn._context, "wrap_socket", side_effect=lambda sock, server_hostname: f"tls({sock})"):
            conn.connect()
        self.assertEqual(tried, ["2001:db8::1", "198.51.100.1"])
        self.assertEqual(conn.sock, "tls(tcp:198.51.100.1)")

    def test_raises_last_error_when_every_address_fails(self):
        conn = s.PinnedHTTPS("example.com", ["198.51.100.1", "198.51.100.2"])
        with mock.patch.object(s.socket, "create_connection", side_effect=[OSError("first"), OSError("second")]):
            with self.assertRaisesRegex(OSError, "second"):
                conn.connect()


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class FakeAppStore:
    """A root, intermediate and leaf made for a test, and transactions signed
    with them the way the App Store signs its own."""

    def __init__(self, leaf_oid="1.2.840.113635.100.6.11.1", inter_oid="1.2.840.113635.100.6.2.1",
                 leaf_ca=False, inter_ca=True, leaf_days=(-1, 30), curve=None):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        now = datetime.datetime.now(datetime.timezone.utc)
        day = datetime.timedelta(days=1)

        def cert(name, key, issuer, signer, ca, oid, days=(-1, 30)):
            subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
            b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject).public_key(key.public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(now + days[0] * day).not_valid_after(now + days[1] * day)
                 .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
            if oid:
                b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(oid), b"\x05\x00"), critical=False)
            return b.sign(signer, hashes.SHA256())

        root_key, inter_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
        self.key = ec.generate_private_key(curve or ec.SECP256R1())
        root = cert("Test Root", root_key, None, root_key, True, None)
        inter = cert("Test Intermediate", inter_key, root.subject, root_key, inter_ca, inter_oid)
        leaf = cert("Test Leaf", self.key, inter.subject, inter_key, leaf_ca, leaf_oid, leaf_days)
        self.root_pem = root.public_bytes(serialization.Encoding.PEM)
        self.x5c = [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for c in (leaf, inter, root)]

    def sign(self, signing_input):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
        r, s_ = utils.decode_dss_signature(self.key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
        size = (self.key.curve.key_size + 7) // 8
        return b64url(r.to_bytes(size, "big") + s_.to_bytes(size, "big"))

    def jws(self, header=None, **changes):
        """A yearly plan's transaction; a change to None removes the field."""
        payload = {"bundleId": "skula.wDNS", "productId": "skula.wDNS.plan.yearly", "environment": "Production",
                   "transactionId": "2000000000000002", "originalTransactionId": "2000000000000001",
                   "expiresDate": int((time.time() + 86400) * 1000), **changes}
        payload = {k: v for k, v in payload.items() if v is not None}
        header = {"alg": "ES256", "x5c": self.x5c, **(header or {})}
        signing_input = b64url(json.dumps(header).encode()) + "." + b64url(json.dumps(payload).encode())
        return signing_input + "." + self.sign(signing_input)


class StoreKitJWS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k = s.load_storekit()
        cls.store = FakeAppStore()

    def verify(self, jws, store=None, **options):
        return self.k.verify_storekit_transaction_jws(jws, **{
            "root_pem": (store or self.store).root_pem, "bundle_id": "skula.wDNS", "product_ids": s.PLAN_IDS, **options})

    def refuses(self, reason, jws, store=None, **options):
        with self.assertRaisesRegex(self.k.JWSError, reason):
            self.verify(jws, store, **options)

    def test_bundled_root_is_apples(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        with open(s.APPLE_ROOT, "rb") as f:
            root = x509.load_pem_x509_certificate(f.read())
        # https://www.apple.com/certificateauthority/
        self.assertEqual(root.fingerprint(hashes.SHA256()).hex(), "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179")
        self.assertEqual(root.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value, "Apple Root CA - G3")
        root.verify_directly_issued_by(root)

    def test_plan_ids_match_the_app(self):
        with open(os.path.join(s.HERE, "..", "..", "app", "Shared", "Plan.swift")) as f:
            self.assertEqual(set(re.findall(r'"(skula\.wDNS\.plan\.[a-z.]+)"', f.read())), set(s.PLAN_IDS))

    def test_accepts_every_plan_and_names_no_one(self):
        for product in s.PLAN_IDS:
            self.assertEqual(self.verify(self.store.jws(productId=product))["productId"], product)
        self.verify(self.store.jws(productId="skula.wDNS.plan.lifetime", expiresDate=None))
        first, renewed = self.verify(self.store.jws()), self.verify(self.store.jws(transactionId="2000000000000009"))
        other = self.verify(self.store.jws(originalTransactionId="2000000000000005"))
        self.assertEqual(first["subscriber"], renewed["subscriber"])
        self.assertNotEqual(first["subscriber"], other["subscriber"])
        self.assertEqual(set(first), {"subscriber", "productId", "environment"})
        self.assertNotIn("2000000000000001", json.dumps(first))
        # Another process has another salt.
        restarted = s.load_storekit().verify_storekit_transaction_jws(
            self.store.jws(), root_pem=self.store.root_pem, bundle_id="skula.wDNS", product_ids=s.PLAN_IDS)
        self.assertNotEqual(first["subscriber"], restarted["subscriber"])

    def test_refuses_tampering(self):
        h, p, sig = self.store.jws().split(".")
        payload = json.loads(base64.urlsafe_b64decode(p + "=="))
        payload["expiresDate"] += 10 ** 12
        self.refuses("bad signature", f"{h}.{b64url(json.dumps(payload).encode())}.{sig}")
        self.refuses("bad signature", f"{h}.{p}.{b64url(bytes(64))}")
        self.refuses("bad signature", f"{h}.{p}.{FakeAppStore().sign(h + '.' + p)}")
        self.refuses("signature length", f"{h}.{p}.{sig[:-4]}")

    def test_refuses_another_root_or_a_broken_chain(self):
        other = FakeAppStore()
        self.refuses("unknown root", other.jws())
        with open(s.APPLE_ROOT, "rb") as f:
            self.refuses("unknown root", self.store.jws(), root_pem=f.read())
        # The trusted root on a chain it didn't sign, and a leaf from elsewhere.
        self.refuses("bad signature", other.jws(header={"x5c": other.x5c[:2] + self.store.x5c[2:]}))
        self.refuses("bad signature", other.jws(header={"x5c": other.x5c[:1] + self.store.x5c[1:]}))
        for x5c in (None, [], self.store.x5c[:2], self.store.x5c + self.store.x5c[2:], [1, 2, 3], "abc"):
            self.refuses("3 certificates", self.store.jws(header={"x5c": x5c}))

    def test_needs_apples_app_store_markers(self):
        for options in ({"leaf_oid": None}, {"inter_oid": None}, {"leaf_oid": "1.2.840.113635.100.6.1.2"}):
            store = FakeAppStore(**options)
            self.refuses("not an App Store certificate", store.jws(), store)
            self.verify(store.jws(), store, check_apple_oids=False)  # nothing else is wrong with it

    def test_checks_constraints_dates_and_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        for reason, options in (("basic constraints", {"leaf_ca": True}), ("basic constraints", {"inter_ca": False}),
                                ("out of date", {"leaf_days": (-10, -1)}), ("out of date", {"leaf_days": (1, 10)}),
                                ("P-256", {"curve": ec.SECP384R1()})):
            store = FakeAppStore(**options)
            self.refuses(reason, store.jws(), store)

    def test_refuses_another_app_product_or_a_refund(self):
        self.refuses("another app", self.store.jws(bundleId="com.example.other"))
        self.refuses("another app", self.store.jws(bundleId=None))
        self.refuses("not a plan", self.store.jws(productId="skula.wDNS.tip"))
        self.refuses("not a plan", self.store.jws(productId=["skula.wDNS.plan.yearly"]))
        self.refuses("revoked", self.store.jws(revocationDate=int(time.time() * 1000)))
        self.refuses("originalTransactionId", self.store.jws(originalTransactionId=None))

    def test_expiry_has_a_day_of_leeway(self):
        now = time.time()
        ended = lambda seconds: self.store.jws(expiresDate=int((now - seconds) * 1000))
        self.verify(ended(86400 - 60), now=now)
        self.refuses("expired", ended(86400 + 60), now=now)
        self.refuses("expired", ended(60), now=now, leeway_sec=0)
        self.refuses("expiresDate", self.store.jws(expiresDate="tomorrow"))

    def test_sandbox_only_when_allowed(self):
        jws = self.store.jws(environment="Sandbox")
        self.refuses("environment", jws)
        self.assertEqual(self.verify(jws, allow_sandbox=True)["environment"], "Sandbox")
        for environment in ("Xcode", "LocalTesting", None):
            self.refuses("environment", self.store.jws(environment=environment), allow_sandbox=True)

    def test_refuses_malformed_tokens(self):
        h, p, sig = self.store.jws().split(".")
        for alg in ("none", "HS256", "ES384", None):
            self.refuses("ES256", self.store.jws(header={"alg": alg}))
        self.refuses("critical", self.store.jws(header={"crit": ["exp"]}))
        nested = b64url(b"[" * 5000 + b"]" * 5000)
        for jws in ("", "..", "a.b", "a.b.c.d", f"{h}.{p}", f"{h}=.{p}.{sig}", f"{h}.{p}.{sig}\n", "\u00e9.a.b", None, b"a.b.c",
                    f"{b64url(b'[]')}.{p}.{sig}", f"{b64url(b'{')}.{p}.{sig}", f"{nested}.{p}.{sig}", "a" * (self.k.MAX_JWS_BYTES + 1),
                    self.store.jws(header={"x5c": [base64.b64encode(b"junk").decode()] * 2 + self.store.x5c[2:]}),
                    self.store.jws(header={"x5c": ["!"] * 3})):
            self.refuses("", jws)


class Limit(unittest.TestCase):
    def test_counts_each_subscriber_and_forgets(self):
        limit = s.RateLimit(2, 60)
        self.assertEqual([limit.wait("a", 100), limit.wait("a", 110), limit.wait("a", 120), limit.wait("b", 120)], [0, 0, 40, 0])
        self.assertEqual(limit.wait("a", 160), 0)
        limit.wait("c", 500)
        self.assertEqual(list(limit.counts), ["c"])


class Endpoint(unittest.TestCase):
    def start(self):
        """A fresh server with its own store; returns (port, dir, store path)."""
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        d = tmp.name
        store = os.path.join(d, "store.json"); token = os.path.join(d, "token")
        with open(token, "w") as f: f.write("secret\n")
        port = free_port()
        threading.Thread(target=s.serve, args=(store, token, port), daemon=True).start()
        for _ in range(100):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).close()
                return port, d, store
            except OSError:
                time.sleep(0.05)
        self.fail("server did not start")

    def test_health(self):
        port, _, _ = self.start()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health") as r:
            self.assertEqual((r.status, json.load(r)), (200, {"ok": True}))
        with self.assertRaises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/nope")
        self.assertEqual(e.exception.code, 404)
        e.exception.close()

    def test_submit_needs_the_token_and_records(self):
        port, _, store = self.start()
        self.assertEqual(post(port, "Bearer wrong", {"domains": ["a.com"]})[0], 401)
        self.assertEqual(post(port, "Bearer secret", {"domains": ["a.com", "nope"]}), (200, {"accepted": 1, "refused": 1}))
        with open(store) as f: self.assertEqual(list(json.load(f)["domains"]), ["a.com"])

    def start_with_app_store(self, **env):
        store = FakeAppStore()
        root = tempfile.NamedTemporaryFile(suffix=".pem"); self.addCleanup(root.close)
        root.write(store.root_pem); root.flush()
        with mock.patch.object(s, "APPLE_ROOT", root.name), mock.patch.dict(os.environ, env):
            port, _, path = self.start()
        return port, store, path

    def test_transaction_is_enough_with_or_without_the_requirement(self):
        for require in ("0", "1"):
            port, store, path = self.start_with_app_store(WDNS_SUBMIT_REQUIRE_JWS=require)
            jws = store.jws()
            self.assertEqual(post(port, None, {"domains": ["a.com"]}, jws), (200, {"accepted": 1, "refused": 0}))
            self.assertEqual(post(port, "Bearer secret", {"domains": ["b.com"]}, jws)[0], 200)
            with open(path) as f: saved = f.read()
            self.assertEqual(sorted(json.loads(saved)["domains"]), ["a.com", "b.com"])
            self.assertNotIn("2000000000000001", saved)
            self.assertEqual(post(port, "Bearer secret", {"domains": ["c.com"]})[0], 401 if require == "1" else 200)
            self.assertEqual(post(port, None, {"domains": ["d.com"]})[0], 401)

    def test_bad_transaction_is_refused_even_with_the_token(self):
        log = io.StringIO()
        with contextlib.redirect_stderr(log), contextlib.redirect_stdout(log):
            port, store, path = self.start_with_app_store()
            good = store.jws()
            for bad in ("", "junk", good[:-8] + "AAAAAAAA", FakeAppStore().jws(), store.jws(bundleId="com.example.other"),
                        store.jws(productId="skula.wDNS.tip"), store.jws(revocationDate=1), store.jws(expiresDate=1)):
                self.assertEqual(post(port, "Bearer secret", {"domains": ["a.com"]}, bad)[0], 401)
        self.assertFalse(os.path.exists(path))
        self.assertEqual(log.getvalue(), "")

    def test_settings_for_sandbox_and_bundle_id(self):
        for allow, want in (("0", 401), ("1", 200)):
            port, store, _ = self.start_with_app_store(WDNS_SUBMIT_ALLOW_SANDBOX=allow, WDNS_SUBMIT_BUNDLE_ID="com.example.fork")
            self.assertEqual(post(port, None, {"domains": ["a.com"]}, store.jws(bundleId="com.example.fork", environment="Sandbox"))[0], want)
            self.assertEqual(post(port, None, {"domains": ["a.com"]}, store.jws())[0], 401)

    def test_limits_each_subscriber(self):
        with mock.patch.object(s, "SUBSCRIBER_REQUESTS", 2):
            port, store, _ = self.start_with_app_store()
        send = lambda **changes: post(port, None, {"domains": ["a.com"]}, store.jws(**changes))[0]
        # Renewals and new tokens for one subscription share its limit.
        self.assertEqual([send(), send(transactionId="7"), send(transactionId="8")], [200, 200, 429])
        self.assertEqual(send(originalTransactionId="other"), 200)
        self.assertEqual(post(port, "Bearer secret", {"domains": ["a.com"]})[0], 200)

    def test_without_the_verifier_only_the_token_works(self):
        with mock.patch.object(s, "load_storekit", side_effect=ImportError("cryptography")), contextlib.redirect_stderr(io.StringIO()):
            port, _, _ = self.start()
            self.assertEqual(post(port, "Bearer secret", {"domains": ["a.com"]})[0], 200)
            self.assertEqual(post(port, "Bearer secret", {"domains": ["a.com"]}, "a.b.c")[0], 503)
            with mock.patch.dict(os.environ, {"WDNS_SUBMIT_REQUIRE_JWS": "1"}), self.assertRaises(ImportError), \
                    tempfile.NamedTemporaryFile("w") as token:
                token.write("secret"); token.flush()
                s.serve(token.name + ".json", token.name, free_port())

    def test_a_mistyped_setting_stops_the_server(self):
        with mock.patch.dict(os.environ, {"WDNS_SUBMIT_REQUIRE_JWS": "true"}), self.assertRaisesRegex(ValueError, "0 or 1"):
            self.assertTrue(s.env_flag("WDNS_SUBMIT_REQUIRE_JWS", "0"))

    def test_malformed_content_length_is_400(self):
        port, _, _ = self.start()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/submit")
        conn.putheader("Authorization", "Bearer secret")
        conn.putheader("Content-Length", "twelve")
        conn.endheaders()
        r = conn.getresponse()
        self.assertEqual((r.status, json.load(r)), (400, {"error": "bad content-length"}))
        conn.close()
        self.assertEqual(post(port, "Bearer secret", {"domains": ["a.com"]})[0], 200)  # still serving

    def test_rejects_empty_token_file(self):
        with tempfile.TemporaryDirectory() as d:
            store = os.path.join(d, "store.json"); token = os.path.join(d, "token")
            with open(token, "w") as f:
                f.write("  \n")
            with self.assertRaisesRegex(ValueError, "empty token"):
                s.serve(store, token, free_port())

    def test_strict_http_validation_and_headers(self):
        port, _, _ = self.start()
        # Non-ASCII Authorization header must return 401 cleanly (no compare_digest TypeError).
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/submit")
        conn.putheader("Authorization", "Bearer " + "\u00e9")
        conn.putheader("Content-Length", "2")
        conn.endheaders()
        conn.send(b"{}")
        r = conn.getresponse()
        self.assertEqual(r.status, 401)
        self.assertEqual(r.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        r.read()
        conn.close()

        # Non-object JSON, zero/oversized/bad Content-Length, and deeply nested JSON.
        self.assertEqual(post(port, "Bearer secret", ["a.com"])[0], 400)
        self.assertEqual(post(port, "Bearer secret", "junk")[0], 400)
        for cl, want in (("0", 400), ("-1", 400), ("1_0", 400), (str(s.MAX_BODY_BYTES + 1), 413)):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.putrequest("POST", "/submit")
            conn.putheader("Authorization", "Bearer secret")
            conn.putheader("Content-Length", cl)
            conn.endheaders()
            r = conn.getresponse()
            self.assertEqual(r.status, want, cl)
            r.read()
            conn.close()
        nested = b"[" * 2000 + b"]" * 2000
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/submit")
        conn.putheader("Authorization", "Bearer secret")
        conn.putheader("Content-Length", str(len(nested)))
        conn.endheaders()
        conn.send(nested)
        r = conn.getresponse()
        self.assertEqual(r.status, 400)
        r.read()
        conn.close()

    def test_concurrency_cap_returns_429(self):
        with mock.patch.object(s, "MAX_CONCURRENT_SUBMITS", 1):
            port, _, _ = self.start()
            entered = threading.Event()
            release = threading.Event()
            orig_locked = s.locked_store

            @contextlib.contextmanager
            def slow_locked(path):
                entered.set()
                release.wait(timeout=5)
                with orig_locked(path) as st:
                    yield st

            with mock.patch.object(s, "locked_store", slow_locked):
                first = {}
                t = threading.Thread(target=lambda: first.setdefault("status", post(port, "Bearer secret", {"domains": ["a.com"]})[0]))
                t.start()
                self.assertTrue(entered.wait(timeout=2))
                try:
                    self.assertEqual(post(port, "Bearer secret", {"domains": ["b.com"]})[0], 429)
                finally:
                    release.set()
                    t.join(timeout=5)
                self.assertEqual(first["status"], 200)

    def test_concurrent_submit_and_collect_keep_every_entry(self):
        port, d, store = self.start()
        out = os.path.join(d, "out"); cache = os.path.join(d, "cache"); os.makedirs(out)
        domains = [f"c{i}.example.com" for i in range(200)]
        statuses = []

        def submit(batch):
            statuses.append(post(port, "Bearer secret", {"domains": batch})[0])

        workers = [threading.Thread(target=submit, args=(domains[i::8],)) for i in range(8)]
        for w in workers: w.start()
        for _ in range(20):
            quiet_collect(store, out, cache)
        for w in workers: w.join()
        self.assertEqual(statuses, [200] * 8)
        with open(store) as f: self.assertEqual(sorted(json.load(f)["domains"]), sorted(domains))
        quiet_collect(store, out, cache)
        with open(os.path.join(out, "submitted.txt")) as f: self.assertEqual(f.read().split(), sorted(domains))


if __name__ == "__main__":
    unittest.main()
