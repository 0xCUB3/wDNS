"""python3 -B server/deploy/test_autoscale.py

autoscale.py against a fake Hetzner, Cloudflare, Caddy, PIRService and SSH.
Nothing here leaves this machine."""
import contextlib, hashlib, http.server, importlib.util, io, json, multiprocessing, os, pathlib, re, shutil, subprocess, sys, tempfile, threading, unittest, urllib.parse
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("autoscale", HERE / "autoscale.py")
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)

PRIMARY = "10.0.0.2"
OWNERS = {"id": "owner", "name": "d.wdns.app", "type": "A", "content": "198.51.100.1", "comment": None}
ENV = f"""AUTOSCALE=on
AUTOSCALE_MAX_EUR=40
HCLOUD_TOKEN=hetzner-secret
HCLOUD_NETWORK=wdns
PRIVATE_IPV4={PRIMARY}
CF_API_TOKEN=cloudflare-secret
CF_ZONE_ID=zone
TEST_PROFILE_ID=abcdef
NTFY_TOPIC=topic
COMPOSE_FILE=compose.yaml:compose.pool.yaml
PIR_MAX=2
HOSTED_MAX=2
SCALE_OUT_AFTER=1
SCALE_IN_AFTER=2
SCALE_COOLDOWN=60
SCALE_DRAIN=120
"""


class Crash(BaseException):
    """The process dies here."""


def sha(data):
    return hashlib.sha256(data).hexdigest()


class World:
    """Everything outside the controller. Checks the rules that must hold at any moment as it goes."""

    def __init__(self, directory, env="", crash=None, fail=None, lost=None):
        self.root = pathlib.Path(directory) / "primary"
        self.disks = pathlib.Path(directory) / "servers"
        self.now = 1_800_000_000
        self.load = {"pir": 0.05, "hosted": 0.02}
        self.cpu = {"pir": 0.0, "hosted": 0.0}
        self.servers = {1: {"id": 1, "name": "wdns-1", "labels": {}, "status": "running", "created": "2026-01-01T00:00:00+00:00"}}
        self.records, self.next = [dict(OWNERS)], 100
        self.made, self.alerts, self.api_calls, self.calls = 0, [], [], 0
        self.crash, self.fail, self.always = crash or lost, fail, None
        self.lost = bool(lost)  # the servers go at the same moment
        self.upstreams, self.peers, self.broken = [], None, set()
        self.offer, self.published = None, None   # a release coming in while the controller works
        self.most = 1
        for d in ("bin/pool", "data/issuer-keys", "data/20270101", "pool", "hosted-certs", "hosted-data"):
            (self.root / d).mkdir(parents=True)
        for f in (HERE / "pool").iterdir():
            shutil.copy(f, self.root / "bin" / "pool")
        (self.root / ".env").write_text(ENV + env)
        (self.root / "data/issuer-keys/2027-01-01.pem").write_text("PRIVATE KEY one")
        (self.root / "data/20270101/superset.txt").write_text("ads.example.com\n")
        (self.root / "data/20270101/url-0.bin").write_text("db")
        (self.root / "data/20270101/url-0.params.txtpb").write_text("params")
        for f in ("fullchain.pem", "privkey.pem"):
            (self.root / "hosted-certs" / f).write_text(f)
        (self.root / "loadavg").write_text("0 0 0")
        self.config(self.root / "data" / "service-config.json", "20270101")
        self.reload(self.root / "data")
        home = self.root / "autoscale"
        home.mkdir()
        for f in ("ssh-key", "ssh-key.pub", "pool-secret"):
            (home / f).write_text(f)

    @staticmethod
    def config(path, version):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"tokens": ["app-secret"], "usecases": [{"fileStem": f"/data/{version}/url", "shardCount": 1, "name": "x", "versionCount": 1}]}))

    @staticmethod
    def reload(data):
        """What PIRService does on SIGHUP."""
        keys = sorted(p.name for p in (data / "issuer-keys").glob("*.pem"))
        (data / "service-config.json.keys").write_text("".join(f"{k}\n" for k in keys))
        marker = data / "service-config.json.reloaded"
        before = marker.stat().st_mtime_ns if marker.exists() else 0
        marker.write_text(sha((data / "service-config.json").read_bytes()))
        os.utime(marker, ns=(before + 10**9, before + 10**9))

    # ----- running it -----

    def scaler(self, **env):
        s = a.Autoscaler(self.root, environ=env, clock=lambda: self.now)
        s.request, s.run, s.sleep, s.check_dns, s.health = self.request, self.run, lambda _: None, self.check_dns, self.health
        s.loadavg, s.cores = self.root / "loadavg", 4
        write = s.write
        s.write = lambda path, *args, **kw: self.effect(f"write {path.name}", lambda: write(path, *args, **kw))
        return s

    def tick(self, count=1, **env):
        for _ in range(count):
            self.now += 60
            for pool in self.cpu:
                self.cpu[pool] += self.load[pool] * 4 * 60 * 1e6
            (self.root / "loadavg").write_text(f"0 0 {sum(self.load.values()) * 4}")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                try:
                    self.scaler(**env).tick()
                except Crash:
                    pass
                except OSError:  # main() logs it; the next run goes on
                    assert self.fail and self.fail[0] <= self.calls
            for secret in ("hetzner-secret", "cloudflare-secret", "pool-secret", "app-secret"):
                assert secret not in out.getvalue(), "a secret in the log"

    def until(self, done, most=200):
        for n in range(most):
            if done():
                return n
            self.tick()
        raise AssertionError(f"not there after {most} runs: {self.state()} {self.alerts}")

    def effect(self, what, act):
        """One thing done to the outside, where a test can stop the process or make it fail."""
        self.calls += 1
        n = self.calls
        if self.offer and n == self.offer[0]:
            self.config(self.root / "data/pool/service-config.json", "20270102")
        if self.offer and n == self.offer[1]:
            nodes = self.root / "data/pool/pir-nodes"
            self.published = not nodes.exists() or not nodes.read_text()
        if self.crash == (n, "before"):
            self.stop(what)
        if self.fail == (n, "before") or (self.always and "notify.sh" not in what and re.search(self.always, what)):
            raise (OSError if what.startswith("write") else a.Problem)(f"made to fail: {what}")
        result = act()
        if self.crash == (n, "after"):
            self.stop(what)
        if self.fail == (n, "after") and not what.startswith("write"):
            raise a.Problem(f"answer lost: {what}")
        self.check_release()
        return result

    def stop(self, what):
        for server in self.ours() if self.lost else []:
            del self.servers[server["id"]]
            self.load = {"pir": 0.05, "hosted": 0.02}  # and no other comes to clean up after it
        raise Crash(what)

    def check_release(self):
        """Once devices can see a release, every server that gets lookups has it."""
        synced = self.root / "data/pool/pir-synced"
        offered = self.root / "data/pool/service-config.json"
        if self.offer and self.published is False and synced.exists() and synced.read_text() == sha(offered.read_bytes()):
            self.published = True
        if self.published:
            for ip in self.upstreams:
                served = self.disk(ip) / "data/service-config.json"
                assert "20270102" in served.read_text(), "a lookup would reach the old database"

    # ----- the APIs -----

    def request(self, method, url, token, body=None):
        path = url.split("/v1", 1)[-1] if "/v1" in url else url.split("/v4", 1)[-1]
        assert token == ("hetzner-secret" if "/v1" in url else "cloudflare-secret")
        self.api_calls.append((method, path))
        return self.effect(f"{method} {path}", lambda: self.answer(method, path, body))

    def answer(self, method, path, body):
        status, reply = self.api(method, path, body)
        if status >= 400:
            raise a.ApiError(f"{method} {path}", status, reply["error"]["code"])
        return reply

    def ours(self):
        return [s for s in self.servers.values() if s["labels"].get("managed-by")]

    def api(self, method, path, body):
        url = urllib.parse.urlsplit(path)
        query = dict(urllib.parse.parse_qsl(url.query))
        parts = url.path.strip("/").split("/")
        missing = 404, {"error": {"code": "not_found"}}
        if parts[0] == "zones":
            if method == "GET":
                return 200, {"result": [r for r in self.records if r["name"] == query["name"]]}
            if method == "POST":
                assert any(s.get("public") == body["content"] for s in self.ours()), "DNS names a server that isn't there"
                assert body["ttl"] == 60 and body["proxied"] is False
                assert not [r for r in self.records if (r["name"], r["content"]) == (body["name"], body["content"])], "a second record"
                self.next += 1
                self.records.append({**body, "id": str(self.next)})
                return 200, {"result": {}}
            found = [r for r in self.records if r["id"] == parts[-1]]
            if not found:
                return missing
            assert found[0]["comment"], "deleted the owner's record"
            self.records.remove(found[0])
            return 200, {"result": {}}
        if parts[0] == "pricing":
            prices = [{"location": l, "price_monthly": {"gross": "0.60"}, "price_hourly": {"gross": "0.001"}} for l in ("fsn1", "nbg1", "hel1")]
            return 200, {"pricing": {"primary_ips": [{"type": "ipv4", "prices": prices}]}}
        if parts[0] == "server_types":
            price = {"cax21": "12.49", "cax11": "5.49"}[query["name"]]
            return 200, {"server_types": [{"prices": [{"location": l, "price_monthly": {"gross": price}, "price_hourly": {"gross": "0.02"}} for l in ("fsn1", "nbg1", "hel1")]}]}
        if parts[0] in ("firewalls", "ssh_keys", "networks"):
            return 200, {parts[0]: [{"id": 7}]}
        if parts[0] == "servers" and method == "POST":
            if any(s["name"] == body["name"] for s in self.servers.values()):
                return 409, {"error": {"code": "uniqueness_error"}}
            if body["location"] in self.broken:
                return 412, {"error": {"code": "resource_unavailable"}}
            assert "secret" not in body["user_data"], "a secret where anything on the server can read it"
            self.next += 1
            self.made += 1
            ip = f"10.0.0.{self.next}"
            self.servers[self.next] = {
                "id": self.next, "name": body["name"], "labels": body["labels"], "status": "running", "booted": self.now + 90, "public": f"203.0.113.{self.next}",
                "created": "2027-01-15T08:00:00+00:00", "private_net": [{"ip": ip}], "public_net": {"ipv4": {"ip": f"203.0.113.{self.next}"}}, "up": False}
            assert len(self.ours()) <= self.most, "more servers than allowed"
            (self.disk(ip) / "data").mkdir(parents=True)
            return 201, {"server": self.servers[self.next], "root_password": "hetzner-secret"}
        if len(parts) == 1:
            assert query["label_selector"] == f"managed-by=wdns-autoscale,primary={PRIMARY}"
            return 200, {"servers": self.ours(), "meta": {"pagination": {"next_page": None}}}
        server = self.servers.get(int(parts[1]))
        if not server:
            return missing
        if method == "DELETE":
            assert server["labels"].get("managed-by"), "deleted the primary"
            assert server["public"] not in [r["content"] for r in self.records], "DNS still names a deleted server"
            del self.servers[server["id"]]
            return 200, {}
        return 200, {"server": server}

    # ----- commands -----

    def disk(self, ip):
        return self.disks / ip

    def at(self, ip):
        server = next((s for s in self.ours() if s["private_net"][0]["ip"] == ip), None)
        if not server or server["booted"] > self.now or ip in self.broken:
            raise a.Problem(f"ssh 255: no route to {ip}")
        return server

    def health(self, address, pool):
        if address == PRIMARY:
            return {"sync_age": None}
        try:
            up = self.at(address)["up"]
        except a.Problem:
            raise OSError("unreachable") from None
        if not up:
            raise OSError("refused")
        return {"sync_age": 1}

    def check_dns(self, address, dns_host, profile):
        def act():
            if not any(s["up"] for s in self.ours() if s["public"] == address):
                raise a.Problem("DNS over TLS gave the wrong answer")
        self.effect("check dns", act)

    def run(self, args, timeout=60, cwd=None, stdin=None, env=None):
        words = " ".join(args)
        return self.effect(words, lambda: self.command(args, words, stdin, env)) or b""

    def command(self, args, words, stdin, env):
        if args[0].endswith("notify.sh"):
            assert env["NTFY_TOPIC"] == "topic"
            self.alerts.append(args[1])
        elif args[0] == "openssl":
            return b"Hostname d.wdns.app does match certificate" if args[1] == "x509" else b"PUBLIC KEY"
        elif args[0] == "docker":
            return self.docker(args, words)
        elif args[0] == "rsync":
            ends = [self.local(x) for x in args[1:] if "/" in x and not x.startswith(("-", "ssh "))]
            source, target = ends
            shutil.copytree(str(source), str(target), dirs_exist_ok=True)
        elif args[0] == "ssh":
            ip = args[-2].split("@")[1]
            return self.ssh(self.at(ip), self.disk(ip), args[-1])

    def local(self, path):
        remote = re.match(r"root@([\d.]+):/srv/wdns(.*)", path)
        if not remote:
            return path
        self.at(remote[1])
        return f"{self.disk(remote[1])}{remote[2]}"

    def docker(self, args, words):
        if "inspect" in args:
            return f"sha256:{args[-1]}".encode()
        if "cpu.stat" in words:
            return f"usage_usec {int(self.cpu[args[4]])}\nuser_usec 1".encode()
        if "HUP" in args:
            self.reload(self.root / "data")
            pool = self.root / "data/pool/pir.json"
            self.peers = json.loads(pool.read_text()) if pool.exists() else None
        elif "reload" in args:
            path = self.root / "pool/pir.caddy"
            wanted = re.findall(r"([\d.]+):8080", path.read_text()) if path.exists() else []
            for ip in wanted:
                if ip not in self.upstreams:
                    assert self.at(ip)["up"] and f"http://{ip}:8080" in self.peers["peers"], "a server that isn't ready got lookups"
            self.upstreams = wanted
        elif "run" in args:
            ip = re.search(r"http://([\d.]+):8080 --blocked", words)[1]
            assert "secret" not in words
            if not self.at(ip)["up"] or f"http://{ip}:8080" not in self.peers["peers"]:
                raise a.Problem("canary failed")
        else:
            raise AssertionError(words)

    def ssh(self, server, disk, command):
        if "compose up" in command or "docker compose up" in command:
            if server["labels"]["pool"] == "pir":
                served = json.loads((disk / "data/service-config.json").read_text())
                assert served["tokens"] == [], "the app's token on a server that doesn't need it"
                assert "PRIVATE" not in "".join(p.read_text() for p in (disk / "data/issuer-keys").iterdir()), "an issuer key left the primary"
                assert (disk / "data" / served["usecases"][-1]["fileStem"].split("/")[2] / "url-0.bin").exists()
            server["up"] = True
        elif "compose stop" in command:
            server["up"] = False
        elif "du -sk" in command:
            (disk / "data/evaluation-keys/live").mkdir(parents=True, exist_ok=True)
            (disk / "data/evaluation-keys/live/key").write_text("a live key")
            return b"4\n"
        elif "usage.log" in command:
            return b"2 1800000000\n\n--\n2027-01-14 lookups=5 devices=2\n"
        elif "loadavg" in command:
            return f"{self.load[server['labels']['pool']] * 4}\n4\n".encode()
        elif command == "docker load" or command.startswith("mkdir") or "test -f" in command:
            pass
        else:
            raise AssertionError(command)

    # ----- looking -----

    def state(self):
        path = self.root / "autoscale/state.json"
        return json.loads(path.read_text()) if path.exists() else {"nodes": []}

    def steps(self):
        return [n["step"] for n in self.state()["nodes"]]

    def assert_alone(self):
        assert not self.ours() and self.steps() == [], (self.ours(), self.state())
        assert self.records == [OWNERS] and self.upstreams == [], (self.records, self.upstreams)
        assert not (self.root / "pool/pir.caddy").exists() and not (self.root / "data/pool/pir.json").exists()


def in_parallel(one, points, what):
    """one(point) for each point, over a few processes. Fails with the first ones that did."""
    context, workers = multiprocessing.get_context("fork"), min(6, os.cpu_count())
    failed = context.SimpleQueue()

    def work(mine):
        bad = []
        for point in mine:
            try:
                one(point)
            except Exception as e:
                bad.append(f"{what} at {point}: {type(e).__name__} {str(e)[:500]}")
        failed.put(bad)
        os._exit(0)
    processes = [context.Process(target=work, args=(points[i::workers],)) for i in range(workers)]
    for p in processes:
        p.start()
    bad = [x for _ in processes for x in failed.get()]
    for p in processes:
        p.join()
    if bad:
        raise AssertionError(f"{len(bad)} of {len(points)} failed: " + "\n".join(bad[:3]))


class Case(unittest.TestCase):
    @contextlib.contextmanager
    def world(self, *args, **kw):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"PATH": f"{FAKE_BIN}:{os.environ['PATH']}"}), \
                mock.patch.object(a.shutil, "disk_usage", lambda _: mock.Mock(total=100 * 10**9, free=80 * 10**9)):
            yield World(d, *args, **kw)

    def lifecycle(self, w, pool):
        """Busy until a server has joined, then quiet until it has left."""
        w.tick()  # the first sample only starts the CPU counters
        w.load[pool] = 0.9
        for _ in range(2):
            w.tick()
            w.until(lambda: w.steps() == ["routed"] and w.ours())
        self.routed(w, pool)
        w.load[pool] = 0.05
        w.until(lambda: not w.steps() and not w.ours())
        w.tick(2)
        w.assert_alone()

    def routed(self, w, pool):
        server = w.ours()[0]
        if pool == "pir":
            self.assertEqual(w.upstreams, [server["private_net"][0]["ip"]])
            self.assertIn(server["name"], (w.root / "data/pool/pir-nodes").read_text())
        else:
            self.assertEqual({(r["name"], r["content"]) for r in w.records if r["comment"]},
                             {("d.wdns.app", server["public"]), ("*.d.wdns.app", server["public"])})


class Decisions(unittest.TestCase):
    def choose(self, **change):
        inputs = dict(fresh=True, busy=False, servers=1, least=1, most=3, over=3, out_after=3, under=0, in_after=12, waited=9999, cooldown=1800,
                      monthly=0, price=13, month=0, rest=6, cap=40)
        return a.decide(**{**inputs, **change})

    def test_out_and_in(self):
        self.assertEqual(self.choose(), a.OUT)
        self.assertEqual(self.choose(over=2), a.HOLD)
        self.assertEqual(self.choose(servers=2, over=0, under=12), a.IN)
        self.assertEqual(self.choose(servers=2, over=0, under=11), a.HOLD)

    def test_limits(self):
        self.assertEqual(self.choose(servers=3), a.HOLD)
        self.assertEqual(self.choose(over=0, under=99), a.HOLD, "the primary stays")
        self.assertEqual(self.choose(servers=1, least=0, over=0, under=99), a.HOLD, "even with a minimum of 0")
        self.assertEqual(self.choose(over=0, least=2), a.OUT, "the minimum doesn't wait for load")
        self.assertEqual(self.choose(servers=2, least=2, over=0, under=99), a.HOLD)

    def test_cap(self):
        self.assertEqual(self.choose(monthly=27), a.OUT)
        self.assertEqual(self.choose(monthly=28), a.HOLD)
        self.assertEqual(self.choose(month=35), a.HOLD, "servers already deleted this month count")
        self.assertEqual(self.choose(cap=0), a.HOLD)
        self.assertEqual(self.choose(least=2, cap=12), a.HOLD, "the cap comes before the minimum")

    def test_cooldown_and_stale(self):
        for change in ({"waited": 1799}, {"fresh": False}, {"busy": True}):
            self.assertEqual(self.choose(**change), a.HOLD)
            self.assertEqual(self.choose(servers=2, over=0, under=99, **change), a.HOLD)

    def test_flapping_load_never_acts(self):
        over = under = 0
        for pct in [70, 70, 50, 90, 90, 10] * 20 + [10] * 10 + [30]:
            over, under = a.next_over(over, True, pct, 60), a.next_under(under, True, pct, 25)
            self.assertEqual(self.choose(servers=2, over=over, under=under), a.HOLD)
        self.assertEqual((a.next_over(2, False, 0, 60), a.next_under(11, False, 0, 25)), (0, 0), "a missing sample starts over")

    def test_cost(self):
        node = {"created": 0, "hourly": 2, "monthly": 100}
        self.assertEqual(a.cost(node, 0, 1), 2, "a started hour is paid")
        self.assertEqual(a.cost(node, 0, 30 * 86400), 100, "a month's price at most")
        self.assertEqual(a.cost(node, 7200, 7201), 2)
        self.assertEqual(a.month_bounds(1_800_000_000), (1798761600, 1801440000))
        self.assertEqual(a.micro("12.4900001"), 12490001)


class Lifecycle(Case):
    def test_off_does_nothing(self):
        with self.world("AUTOSCALE=off\n") as w:
            w.load = {"pir": 0.99, "hosted": 0.9}
            w.tick(60)
            self.assertEqual((w.calls, w.api_calls, w.alerts), (0, [], []))
            self.assertFalse((w.root / "autoscale/state.json").exists())

    def test_low_load_stays_alone(self):
        with self.world() as w:
            w.load = {"pir": 0.3, "hosted": 0.1}
            w.tick(200)
            self.assertEqual((w.made, w.alerts, w.steps()), (0, [], []))
            w.assert_alone()

    def test_dry_run_only_reads(self):
        with self.world("AUTOSCALE=dry-run\n") as w:
            w.tick()
            w.load["pir"] = 0.9
            w.tick(60)
            self.assertEqual({m for m, _ in w.api_calls}, {"GET"})
            self.assertEqual(w.steps(), [])
            self.assertEqual(len(w.alerts), 1, "said once a day")
            self.assertIn("would add a cax21 (13.09 EUR", w.alerts[0])

    def test_one_of_each(self):
        for pool in a.POOLS:
            with self.subTest(pool), self.world() as w:
                self.lifecycle(w, pool)
                self.assertEqual(w.made, 1)
                self.assertGreater(w.state()["billed"]["micro"], 0)
                if pool == "pir":
                    self.assertTrue((w.root / "data/evaluation-keys/live/key").exists(), "live keys come home")

    def test_the_default_timing(self):
        with self.world("SCALE_OUT_AFTER=3\nSCALE_IN_AFTER=12\nSCALE_COOLDOWN=1800\nSCALE_DRAIN=900\n") as w:
            w.tick(10)
            w.load["pir"] = 0.9
            self.assertIn(w.until(lambda: w.ours()), range(11, 17), "15 minutes of load")
            w.until(lambda: w.steps() == ["routed"])
            w.load["pir"] = 0.05
            self.assertIn(w.until(lambda: not w.ours()), range(70, 90), "an hour of quiet and 15 minutes to drain")

    def test_flapping_makes_nothing(self):
        with self.world("SCALE_OUT_AFTER=3\n") as w:
            for n in range(60):
                w.load["pir"] = 0.9 if n % 3 else 0.1
                w.tick(5)
            self.assertEqual(w.made, 0)

    def test_nightly_load_doesnt_count(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.95
            nightly = w.root / "data/nightly-started"
            nightly.touch()
            os.utime(nightly, (w.now, w.now))
            w.tick(29)
            self.assertEqual(w.made, 0)

    def test_stale_metrics_hold(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.95
            w.always = "cpu.stat"
            w.tick(40)
            self.assertEqual(w.made, 0)

    def test_load_belongs_to_the_pool_that_makes_it(self):
        with self.world() as w:
            w.tick()
            w.load = {"pir": 0.05, "hosted": 0.7}
            w.until(lambda: w.ours())
            self.assertEqual(w.ours()[0]["labels"]["pool"], "hosted")

    def test_cap(self):
        with self.world("AUTOSCALE_MAX_EUR=13\n") as w:
            w.tick()
            w.load["pir"] = 0.9
            w.tick(60)
            self.assertEqual((w.made, len(w.alerts)), (0, 1))
            self.assertIn("would pass the cap of 13.00 EUR", w.alerts[0])
            w.load = {"pir": 0.02, "hosted": 0.9}
            w.until(lambda: w.steps() == ["routed"])  # 6.09 EUR fits
            w.load = {"pir": 0.95, "hosted": 0.5}
            w.tick(60)
            self.assertEqual(w.made, 1, "the cap is for both pools")

    def test_one_at_a_time(self):
        with self.world() as w:
            w.tick()
            w.load = {"pir": 0.8, "hosted": 0.7}
            w.until(lambda: w.ours())
            w.tick()
            self.assertEqual(len(w.state()["nodes"]), 1)
            w.most = 2
            w.until(lambda: w.steps() == ["routed", "routed"])

    def test_off_and_dry_run_with_servers(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.tick(30, AUTOSCALE="dry-run")
            self.assertEqual(w.steps(), ["routed"], "kept, and kept in step")
            for _ in range(20):
                w.tick(AUTOSCALE="off")
            w.assert_alone()
            calls = len(w.api_calls)
            w.tick(5, AUTOSCALE="off")
            self.assertEqual(len(w.api_calls), calls)
            # Turned off while one joins.
            w.until(lambda: w.steps() == ["boot"])
            w.tick(3, AUTOSCALE="off")
            w.assert_alone()

    def test_missing_settings_are_named_once(self):
        with self.world("TEST_PROFILE_ID=\n") as w:
            w.tick()
            w.load["hosted"] = 0.9
            w.tick(30)
            self.assertEqual((w.made, len(w.alerts)), (0, 1))
            self.assertIn("TEST_PROFILE_ID isn't set", w.alerts[0])
        with self.world("HCLOUD_TOKEN=\n") as w:
            w.tick(30)
            self.assertEqual(len(w.alerts), 1)
            self.assertIn("HCLOUD_TOKEN isn't set", w.alerts[0])

    def test_a_locked_run_leaves(self):
        import fcntl
        with self.world() as w:
            w.tick()
            before = w.calls
            with open(w.root / "autoscale/lock", "w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                w.tick(5)
            self.assertEqual(w.calls, before)

    def test_damaged_state_stops_everything(self):
        with self.world() as w:
            w.tick()
            (w.root / "autoscale/state.json").write_text("{")
            before = w.calls
            with self.assertRaisesRegex(a.Problem, "state.json is damaged"):
                w.tick()
            self.assertEqual(w.calls, before)


class Failures(Case):
    def test_a_server_that_cant_join_is_deleted(self):
        for pool, broken in [("pir", "rsync"), ("pir", "docker load"), ("pir", "compose run"), ("pir", "compose up"), ("pir", "test -f"),
                             ("hosted", "compose up"), ("hosted", "check dns"), ("hosted", "rsync")]:
            with self.subTest(pool=pool, broken=broken), self.world() as w:
                w.tick()
                w.load[pool] = 0.9
                w.always = broken
                w.until(lambda: any("could not join" in x for x in w.alerts))
                w.until(lambda: not w.steps())
                w.assert_alone()
                # And it waits longer each time.
                self.assertEqual(w.state()["pools"][pool]["failures"], 1)

    def test_no_room_in_a_location(self):
        with self.world() as w:
            w.broken = {"fsn1", "nbg1"}
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            self.assertEqual(w.made, 1)
        with self.world() as w:
            w.broken = {"fsn1", "nbg1", "hel1"}
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: any("no cax21 free" in x for x in w.alerts))
            w.assert_alone()

    def test_a_routed_server_that_dies_is_deleted(self):
        for pool in a.POOLS:
            with self.subTest(pool), self.world() as w:
                w.tick()
                w.load[pool] = 0.9
                w.until(lambda: w.steps() == ["routed"])
                w.load[pool] = 0.3
                w.broken.add(w.ours()[0]["private_net"][0]["ip"])
                w.tick(4)
                self.assertEqual(w.steps(), ["routed"])
                w.tick(3)
                w.assert_alone()

    def test_a_server_deleted_by_hand(self):
        with self.world() as w:
            w.tick()
            w.load["hosted"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["hosted"] = 0.3
            for s in w.ours():
                del w.servers[s["id"]]
            w.tick(2)
            w.assert_alone()

    def test_an_empty_list_from_hetzner_deletes_nothing(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["pir"] = 0.4
            with mock.patch.object(w, "ours", lambda: []), mock.patch.object(w, "at", lambda ip: {"up": True, "labels": {"pool": "pir"}}):
                w.tick(10)
            self.assertEqual((w.steps(), len(w.ours())), (["routed"], 1))

    def test_unknown_server_is_deleted(self):
        with self.world() as w:
            w.tick()
            w.load["hosted"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["hosted"] = 0.05
            (w.root / "autoscale/state.json").unlink()
            w.tick(8)
            w.assert_alone()

    def test_dns_outage_keeps_the_address(self):
        with self.world() as w:
            w.tick()
            w.load["hosted"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["hosted"] = 0.05
            w.always = "DELETE /zones"
            w.tick(60)
            self.assertEqual(len(w.ours()), 1, "DNS names it, so nobody else may get its address")
            w.always = None
            w.until(lambda: not w.steps())
            w.assert_alone()

    def test_no_room_for_the_keys(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["pir"] = 0.05
            with mock.patch.object(a.shutil, "disk_usage", lambda _: mock.Mock(total=100 * 10**9, free=15 * 10**9)):
                w.tick(40)
                self.assertEqual(len(w.ours()), 1)
                self.assertEqual(sum("no room" in x for x in w.alerts), 1)
                for _ in range(10):
                    w.tick(AUTOSCALE="off")  # what's asked for by hand happens
                self.assertIn("upload theirs again", w.alerts[-2])
            w.assert_alone()

    def every(self, pool, **kind):
        """The whole life of a server, with one thing going wrong at every point there is."""
        with self.world() as w:
            self.lifecycle(w, pool)
            calls = w.calls
        name, moments = next(iter(kind.items()))

        def one(point):
            with self.world(**{name: point}) as w:
                if name != "lost":
                    return self.lifecycle(w, pool)
                w.tick()
                w.load[pool] = 0.9
                w.until(lambda: w.calls >= point[0] or w.steps() == ["routed"])
                w.load[pool] = 0.05
                w.until(lambda: w.calls >= point[0])
                w.tick(20)
                w.assert_alone()
        in_parallel(one, [(n, moment) for n in range(1, calls + 1) for moment in moments], f"{pool} {name}")
        return calls

    def test_crash_everywhere_pir(self):
        self.assertGreater(self.every("pir", crash=("before", "after")), 100)

    def test_crash_everywhere_hosted(self):
        self.assertGreater(self.every("hosted", crash=("before", "after")), 80)

    def test_crash_and_lost_server_everywhere(self):
        """What the dead run was putting in place is no longer wanted."""
        for pool in a.POOLS:
            self.every(pool, lost=("before", "after"))

    def test_crash_while_a_second_server_comes_and_goes(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            files = w.root / "pool/pir.caddy", w.root / "data/pool/pir.json"
            before = [f.read_text() for f in files]
            for change, dies in (("route_pir", "caddy caddy reload"), ("update_primary_peers", "HUP")):
                s = w.scaler()
                s.state = s.load()
                s.state["nodes"].append({**s.state["nodes"][0], "name": "second", "private": "10.0.0.250"})
                run = s.run
                s.run = lambda args, **kw: self.stop() if dies in " ".join(args) else run(args, **kw)
                with self.assertRaises(Crash):
                    getattr(s, change)()
                self.assertTrue(any("10.0.0.250" in f.read_text() for f in files))
                s = w.scaler()
                s.state = s.load()
                s.state["nodes"].pop()
                getattr(s, change)()
                self.assertEqual([f.read_text() for f in files], before)

    def stop(self):
        raise Crash

    def test_failure_everywhere_pir(self):
        self.every("pir", fail=("before", "after"))

    def test_failure_everywhere_hosted(self):
        self.every("hosted", fail=("before", "after"))


class Releases(Case):
    def test_new_release_and_key_reach_the_servers(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["pir"] = 0.4
            self.assertEqual((w.root / "data/pool/pir-synced").read_text(), sha((w.root / "data/pool/service-config.json").read_bytes()))
            shutil.copytree(w.root / "data/20270101", w.root / "data/20270102")
            w.config(w.root / "data/pool/service-config.json", "20270102")
            (w.root / "data/issuer-keys/2027-01-08.pem.pending").write_text("PRIVATE KEY two")
            w.tick()
            disk = w.disk(w.upstreams[0]) / "data"
            self.assertIn("20270102", (disk / "service-config.json").read_text())
            self.assertEqual((disk / "issuer-keys/2027-01-08.pem").read_text(), "PUBLIC KEY")
            self.assertEqual((w.root / "data/pool/pir-synced").read_text(), sha((w.root / "data/pool/service-config.json").read_bytes()))
            self.assertTrue((w.root / "data/issuer-keys/2027-01-08.pem").exists(), "issues once every server has it")

    def test_a_server_that_cant_take_a_release_leaves(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["pir"] = 0.4
            w.always = "rsync"
            shutil.copytree(w.root / "data/20270101", w.root / "data/20270102")
            w.config(w.root / "data/pool/service-config.json", "20270102")
            w.tick(5)
            w.assert_alone()
            self.assertEqual((w.root / "data/pool/pir-nodes").read_text(), "", "release.sh stops waiting")

    def test_a_problem_here_doesnt_cost_the_servers(self):
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            w.load["pir"] = 0.4
            w.always = "image inspect"
            w.tick(20)
            self.assertEqual(w.steps(), ["routed"])

    def test_release_at_any_moment_of_a_join(self):
        """release.sh offers a config at one call and reads the list at that or a later one."""
        with self.world() as w:
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            calls = w.calls

        def one(offer):
            with self.world() as w:
                shutil.copytree(w.root / "data/20270101", w.root / "data/20270102")
                w.offer = offer
                w.tick()
                w.load["pir"] = 0.9
                w.until(lambda: w.steps() == ["routed"])
                w.tick(3)
                assert w.published and len(w.upstreams) == 1, (w.published, w.upstreams)
        in_parallel(one, [(n, n + later) for n in range(1, calls + 1) for later in (0, 1, 3, 10)], "release")


class RealParts(Case):
    def test_over_http(self):
        """The real request(): paths, tokens, error codes, against the same fake."""
        with self.world() as w:
            class Handler(http.server.BaseHTTPRequestHandler):
                def answer(self):
                    body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                    hetzner = self.path.startswith("/v1")
                    assert self.headers["Authorization"] == ("Bearer hetzner-secret" if hetzner else "Bearer cloudflare-secret")
                    status, reply = w.api(self.command, self.path[3:], json.loads(body) if body else None)
                    raw = json.dumps(reply).encode()
                    self.send_response(status)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                do_GET = do_POST = do_DELETE = answer
                def log_message(self, *args): pass
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_port}"
            with open(w.root / ".env", "a") as f:
                f.write(f"HCLOUD_API={base}/v1\nCF_API={base}/v4\n")
            w.request = a.request
            for pool in a.POOLS:
                w.now += 7200
                self.lifecycle(w, pool)
            with self.assertRaises(a.ApiError) as e:
                a.request("GET", f"{base}/v1/servers/999", "hetzner-secret")
            self.assertEqual((e.exception.status, e.exception.code), (404, "not_found"))
            server.shutdown()
            server.server_close()
            with self.assertRaisesRegex(a.Problem, "^GET /v1/servers: "):
                a.request("GET", f"http://127.0.0.1:1/v1/servers", "hetzner-secret")

    def test_the_shell_a_server_runs(self):
        """The scripts sent over SSH, in a real shell, with real rsync and a stand-in docker."""
        with self.world() as w:
            real_ssh, ran = w.ssh, []

            def ssh(server, disk, command):
                real_ssh(server, disk, command)
                if "compose" not in command:
                    return real_ssh(server, disk, command)
                script = command.replace("/srv/wdns", str(disk))
                env = {**os.environ, "NODE_DATA": str(disk / "data"), "PYTHON": sys.executable}
                done = subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True, timeout=30)
                ran.append(command)
                if done.returncode:
                    raise a.Problem(done.stderr)

            def rsync(args):
                source, target = [w.local(x) for x in args if "/" in x and not x.startswith(("-", "ssh "))]
                pathlib.Path(target).mkdir(parents=True, exist_ok=True)
                options = [x for x in args[1:] if x.startswith("--") and x != "--numeric-ids"]
                subprocess.run(["rsync", "-a", *options, source, target], check=True)

            command = w.command
            w.ssh = ssh
            w.command = lambda args, words, stdin, env: rsync(args) if args[0] == "rsync" else command(args, words, stdin, env)
            (w.root / "data/20270101/block-url.gz").write_text("not for a server")
            w.tick()
            w.load["pir"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            disk = w.disk(w.upstreams[0]) / "data"
            self.assertEqual(sorted(p.name for p in (disk / "20270101").iterdir()), ["url-0.bin", "url-0.params.txtpb"])
            shutil.copytree(w.root / "data/20270101", w.root / "data/20270102")
            w.config(w.root / "data/pool/service-config.json", "20270102")
            (w.root / "data/issuer-keys/2027-01-01.pem").rename(w.root / "data/issuer-keys/2027-01-09.pem")
            w.load["pir"] = 0.4
            w.tick()
            self.assertEqual(w.steps(), ["routed"], w.alerts)
            self.assertFalse((disk / "20270101").exists(), "old databases go")
            self.assertEqual([p.name for p in (disk / "issuer-keys").iterdir()], ["2027-01-09.pem"], "and old keys")
            w.load["pir"] = 0.02
            w.until(lambda: not w.steps())
            self.assertGreaterEqual(len(ran), 3)
            w.load["hosted"] = 0.9
            w.until(lambda: w.steps() == ["routed"])
            certs = w.disk(w.ours()[0]["private_net"][0]["ip"]) / "certs"
            self.assertEqual(oct((certs / "privkey.pem").stat().st_mode)[-3:], "640")
            w.load["hosted"] = 0.4
            before = len(ran)
            (w.root / "hosted-certs/fullchain.pem").write_text("renewed")
            w.tick()
            self.assertEqual((certs / "fullchain.pem").read_text(), "renewed")
            self.assertNotIn("--force-recreate", ran[before], "a new certificate doesn't restart anything")

    def test_dns_answers(self):
        # What wdns-hosted sent for check.wdns.app, through Caddy.
        answer = bytes.fromhex("00008180000100010000000005636865636b0477646e73036170700000010001c00c000100010000003c0004c0000235")
        self.assertEqual(a.first_address(answer), "192.0.2.53")
        self.assertEqual(a.http_address(b"HTTP/1.1 200 OK\r\nContent-Length: 48\r\n\r\n" + answer), "192.0.2.53")
        self.assertIsNone(a.http_address(b"HTTP/1.1 502 Bad Gateway\r\n\r\n" + answer))
        self.assertIsNone(a.first_address(a.dns_query("check.wdns.app")), "a question isn't an answer")
        self.assertIsNone(a.first_address(answer[:3] + b"\x85" + answer[4:]), "a refusal")

    def test_env_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d) / ".env"
            path.write_text("# A=1\nB=two words \nC='quoted'\n\nD=\nE=a=b\n")
            self.assertEqual(a.read_env(path), {"B": "two words", "C": "quoted", "D": "", "E": "a=b"})

    def test_cloud_init_is_yaml_without_secrets(self):
        with self.world() as w:
            for pool in a.POOLS:
                text = w.scaler().cloud_init(pool)
                self.assertTrue(text.startswith("#cloud-config\n{"))
                json.loads(text.split("\n", 1)[1])  # JSON is YAML
                self.assertIn(f"ufw allow from {PRIMARY} to any port 22 proto tcp", text)
                self.assertEqual("ufw allow 853/tcp" in text, pool == "hosted")


DOCKER = """#!/bin/sh
# docker as a server sees it: a SIGHUP makes PIRService load and confirm its files.
case "$*" in *"-s HUP pir"*)
    cd "$NODE_DATA" || exit 1
    ls issuer-keys | sort > service-config.json.keys
    shasum -a 256 < service-config.json | cut -d' ' -f1 | tr -d '\\n' > service-config.json.reloaded;;
esac
"""

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as FAKE_BIN:
        for name, text in (("docker", DOCKER), ("chown", "#!/bin/sh\n")):
            path = pathlib.Path(FAKE_BIN) / name
            path.write_text(text)
            path.chmod(0o755)
        unittest.main()
