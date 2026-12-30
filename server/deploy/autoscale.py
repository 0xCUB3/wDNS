#!/usr/bin/env python3
"""Adds servers when the URL filter or wDNS Everywhere is busy, and removes them.

Runs on the primary, the one server that's always there, from cron every
minute (cloud-init.yaml). Off by default. docs/scaling.md has the design and
the steps to turn it on.

    autoscale.py tick      one round: cron runs this
    autoscale.py status    what it has and what it last measured
    autoscale.py setup     makes the SSH key and the secrets the servers share,
                           and reports what's still missing in .env

Two pools, each the primary plus the servers this added:
    pir      PIRService. Caddy spreads lookups by a hash of User-Identifier.
             New servers listen on the private network only.
    hosted   wdns-hosted. Devices reach every server directly: this adds and
             removes A records for DNS_HOST and *.DNS_HOST.

AUTOSCALE in .env:
    off       no new servers; any there are drained and deleted. Without
              any, a run does nothing at all.
    dry-run   measures and notifies what it would do, and does nothing.
    on

A server is an entry in state.json with a step, saved before the step is
done, so a run that dies is picked up by the next one:
    create -> boot -> push -> check -> routed -> drain -> stop -> delete
Any failure on the way in goes to delete. Servers carry a label; one the
state doesn't know is deleted, and the primary, which has no label, never is.
"""
import base64, calendar, contextlib, datetime, decimal, fcntl, hashlib, json, math, os, pathlib, secrets, shutil, socket, ssl, struct, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

HOLD, OUT, IN = 0, 1, 2

# ---------- the rules, pure: numbers in, a decision out ----------


# gdp: law missing metrics start the count again: fresh or result == 0
# gdp: law a calm sample starts the count again: pct >= out_pct or result == 0
# gdp: law one sample counts once: over < 0 or result <= over + 1
def next_over(over: int, fresh: bool, pct: int, out_pct: int) -> int:
    """Samples in a row at or over the threshold for adding a server."""
    if not fresh:
        return 0
    if pct < out_pct:
        return 0
    return over + 1


# gdp: law missing metrics start the count again: fresh or result == 0
# gdp: law a busy sample starts the count again: pct < in_pct or result == 0
# gdp: law one sample counts once: under < 0 or result <= under + 1
def next_under(under: int, fresh: bool, pct: int, in_pct: int) -> int:
    """Samples in a row under the threshold for removing one."""
    if not fresh:
        return 0
    if pct >= in_pct:
        return 0
    return under + 1


# gdp: law no action on missing or stale metrics: fresh or result == 0
# gdp: law one action at a time: not busy or result == 0
# gdp: law no action in the cooldown: waited >= cooldown or result == 0
# gdp: law a full month of every server stays under the cap: result != 1 or monthly + price <= cap
# gdp: law this month's bill stays under the cap: result != 1 or month + rest <= cap
# gdp: law never more than the maximum: result != 1 or servers < most
# gdp: law never fewer than the minimum: result != 2 or servers > least
# gdp: law the primary stays: result != 2 or servers > 1
# gdp: law adding takes a run of busy samples: result != 1 or over >= out_after or servers < least
# gdp: law removing takes a run of quiet samples: result != 2 or under >= in_after
def decide(fresh: bool, busy: bool, servers: int, least: int, most: int, over: int, out_after: int, under: int, in_after: int, waited: int, cooldown: int, monthly: int, price: int, month: int, rest: int, cap: int) -> int:
    """HOLD, OUT or IN for a pool of `servers`, the primary included. Money is in millionths of a euro:
    `monthly` is a full month of every added server in both pools and `month` what they'll have cost by the end
    of this one; `price` and `rest` are the same for one more."""
    if not fresh:
        return 0
    if busy:
        return 0
    if waited < cooldown:
        return 0
    if servers < most and monthly + price <= cap and month + rest <= cap:
        if servers < least:
            return 1
        if over >= out_after:
            return 1
    if servers > least and servers > 1 and under >= in_after:
        return 2
    return 0


# ---------- settings ----------

POOLS = ("pir", "hosted")
TAG = "wdns-autoscale"
SAMPLE_SECONDS = 300
BOOT_SECONDS = 20 * 60        # from the decision to a server that answers SSH with Docker installed
JOIN_SECONDS = 60 * 60        # from the decision to routed
FAILING_TICKS = 5             # health checks in a row before a routed server is given up
PUSH_TRIES = 3
STOP_TRIES = 5
UNSURE = "?"
KEYS = "/srv/wdns/data/evaluation-keys/live"
USER = 10001                  # the images' user
MICRO = 1_000_000


def read_env(path):
    """.env as compose reads the simple form of it: NAME=value lines."""
    values = {}
    try:
        lines = pathlib.Path(path).read_text().splitlines()
    except FileNotFoundError:
        return values
    for line in lines:
        name, eq, value = line.partition("=")
        if eq and not name.lstrip().startswith("#"):
            value = value.strip()
            if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            values[name.strip()] = value
    return values


class Problem(Exception):
    """Something outside failed. The message is safe to log and send."""


class ApiError(Problem):
    def __init__(self, what, status, code=""):
        super().__init__(f"{what}: {status} {code}".strip())
        self.status, self.code = status, code


def request(method, url, token, body=None, timeout=30):
    """One JSON API call. Errors name the path and never the token or the body."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Content-Type", "application/json")
    what = f"{method} {urllib.parse.urlsplit(url).path}"
    try:
        with urllib.request.urlopen(req, timeout=timeout) as reply:
            raw = reply.read()
        return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        code = ""
        try:
            error = json.loads(e.read())
            code = error["error"]["code"] if "error" in error else str(error["errors"][0]["code"])
        except (ValueError, KeyError, IndexError, TypeError, OSError):
            pass
        raise ApiError(what, e.code, code) from None
    except (OSError, ValueError) as e:
        raise Problem(f"{what}: {type(e).__name__}") from None


def run(args, timeout=60, cwd=None, stdin=None, env=None):
    """A local command's output. Fails with the program's name and its last line of errors."""
    try:
        done = subprocess.run(args, stdin=stdin or subprocess.DEVNULL, capture_output=True, timeout=timeout, cwd=cwd, env=env)
    except subprocess.TimeoutExpired:
        raise Problem(f"{args[0]}: no end after {timeout} s") from None
    except OSError as e:
        raise Problem(f"{args[0]}: {e.strerror}") from None
    if done.returncode != 0:
        lines = done.stderr.decode(errors="replace").strip().splitlines()
        raise Problem(f"{args[0]} {done.returncode}: {lines[-1][:200] if lines else 'no message'}")
    return done.stdout


def sha(data):
    return hashlib.sha256(data).hexdigest()


def micro(text):
    """A price from the API as millionths of a euro, rounded up."""
    return int((decimal.Decimal(text) * MICRO).to_integral_value(rounding=decimal.ROUND_CEILING))


def month_bounds(now):
    """The first second of now's month and of the next (UTC, as Hetzner bills)."""
    t = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    first = datetime.datetime(t.year, t.month, 1, tzinfo=datetime.timezone.utc).timestamp()
    return int(first), int(first) + calendar.monthrange(t.year, t.month)[1] * 86400


def cost(node, start, end):
    """What a server costs between two times: started hours, and never more than a month's price."""
    seconds = max(0, end - max(start, node["created"]))
    return min(math.ceil(seconds / 3600) * node["hourly"], node["monthly"])


# ---------- the DNS check a new wDNS Everywhere server has to pass ----------


def dns_query(name):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">6H", 0, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)


def first_address(reply):
    """The A record at the end of a one-answer reply (check.wdns.app has one)."""
    if len(reply) < 16 or reply[3] & 0x0F or struct.unpack(">H", reply[6:8])[0] != 1:
        return None
    return socket.inet_ntoa(reply[-4:])


def http_address(reply):
    """The same of a whole HTTP response."""
    head, _, body = reply.partition(b"\r\n\r\n")
    return first_address(body) if head.startswith(b"HTTP/1.1 200") else None


def read_exactly(stream, count):
    data = b""
    while len(data) < count:
        chunk = stream.recv(count - len(data))
        if not chunk:
            raise Problem("the server closed the connection")
        data += chunk
    return data


def check_dns(address, dns_host, profile, dot_port=853, doh_port=443):
    """Asks one server, by address, what a device asks: over TLS and over HTTPS, with its certificate checked."""
    query = dns_query("check.wdns.app")
    try:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["dot"])
        with socket.create_connection((address, dot_port), timeout=10) as raw, \
                context.wrap_socket(raw, server_hostname=f"{profile}.{dns_host}") as tls:
            tls.sendall(struct.pack(">H", len(query)) + query)
            dot = read_exactly(tls, struct.unpack(">H", read_exactly(tls, 2))[0])
        context = ssl.create_default_context()
        path = f"/{profile}?dns=" + base64.urlsafe_b64encode(query).decode().rstrip("=")
        with socket.create_connection((address, doh_port), timeout=10) as raw, \
                context.wrap_socket(raw, server_hostname=dns_host) as tls:
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {dns_host}\r\nConnection: close\r\n\r\n".encode())
            doh = b""
            while chunk := tls.recv(4096):
                doh += chunk
    except OSError as e:
        raise Problem(f"DNS check: {getattr(e, 'verify_message', '') or type(e).__name__}") from None
    if first_address(dot) != "192.0.2.53":
        raise Problem("DNS over TLS gave the wrong answer")
    if http_address(doh) != "192.0.2.53":
        raise Problem("DNS over HTTPS gave the wrong answer")


def health(address, pool):
    """A server's own report, or an OSError."""
    path = "8080/internal/ready" if pool == "pir" else "8081/ready"
    with urllib.request.urlopen(f"http://{address}:{path}", timeout=5) as reply:
        body = reply.read()
    return json.loads(body) if pool == "hosted" else {}


# ---------- the controller ----------


class Autoscaler:
    def __init__(self, root="/srv/wdns", environ=None, clock=time.time):
        self.root = pathlib.Path(root)
        self.env = {**read_env(self.root / ".env"), **(os.environ if environ is None else environ)}
        self.clock = clock
        self.home = self.root / "autoscale"          # root only: the SSH key, state.json
        self.pool_dir = self.root / "data" / "pool"  # shared with the pir and ops containers
        self.templates = self.root / "bin" / "pool"
        self.state = None
        # Replaced in tests.
        self.request, self.run, self.sleep, self.check_dns, self.health = request, run, time.sleep, check_dns, health
        self.loadavg = pathlib.Path("/proc/loadavg")
        self.cores = os.cpu_count()

        self.mode = self.env.get("AUTOSCALE") or "off"
        if self.mode not in ("off", "dry-run", "on"):
            raise Problem("AUTOSCALE must be off, dry-run or on")
        self.out_pct, self.in_pct = self.number("SCALE_OUT_PCT", 60), self.number("SCALE_IN_PCT", 25)
        self.out_after, self.in_after = self.number("SCALE_OUT_AFTER", 3), self.number("SCALE_IN_AFTER", 12)
        self.cooldown, self.drain = self.number("SCALE_COOLDOWN", 1800), self.number("SCALE_DRAIN", 900)
        self.cap = micro(self.env.get("AUTOSCALE_MAX_EUR") or "0")
        self.least = {p: self.number(f"{p.upper()}_MIN", 1) for p in POOLS}
        self.most = {p: self.number(f"{p.upper()}_MAX", 1) for p in POOLS}
        self.type = {"pir": self.env.get("PIR_TYPE") or "cax21", "hosted": self.env.get("HOSTED_TYPE") or "cax11"}
        self.locations = (self.env.get("AUTOSCALE_LOCATIONS") or "fsn1,nbg1,hel1").replace(" ", "").split(",")
        self.private = self.env.get("PRIVATE_IPV4", "")
        self.dns_host = self.env.get("DNS_HOST") or "d.wdns.app"

    def number(self, name, default):
        try:
            return int(self.env.get(name) or default)
        except ValueError:
            raise Problem(f"{name} must be a whole number") from None

    def now(self):
        return int(self.clock())

    def log(self, message):
        print(datetime.datetime.fromtimestamp(self.now(), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), message, flush=True)

    def notify(self, message, once=None):
        """Logs and sends an alert. With `once`, at most daily under that name."""
        self.log(message)
        if once:
            if self.now() - self.state["told"].get(once, 0) < 86400:
                return
            self.state["told"] = {k: at for k, at in self.state["told"].items() if self.now() - at < 86400}
            self.state["told"][once] = self.now()
        try:
            self.run([str(self.root / "bin" / "notify.sh"), f"Autoscale: {message}"], env={**os.environ, "NTFY_TOPIC": self.env.get("NTFY_TOPIC", "")})
        except Problem as e:
            self.log(f"not sent: {e}")

    # ---------- state ----------

    def load(self):
        path = self.home / "state.json"
        if not path.exists():
            return {"nodes": [], "pools": {p: {"over": 0, "under": 0, "sampled": 0, "acted": 0, "failures": 0, "pct": None} for p in POOLS},
                    "billed": {"month": 0, "micro": 0}, "cpu": {}, "told": {},
                    # What was last put in place: hashes of pir.caddy and pir.json, and the addresses in DNS. None
                    # before the first time, and UNSURE while one changes, so a run that dies then does it again.
                    "caddy": None, "peers": None, "dns": None}
        # Broken state must stop everything: an empty one would orphan every server.
        return json.loads(path.read_text())

    def save(self):
        self.write(self.home / "state.json", json.dumps(self.state, indent=1).encode(), 0o600)

    def write(self, path, data, mode=0o644, owner=None, replace=True):
        """Writes a file in one step, durably. Without `replace`, one that's already there wins."""
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.unlink(missing_ok=True)
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.fchmod(f.fileno(), mode)
        if owner is not None and os.geteuid() == 0:
            os.chown(temporary, owner, owner)
        if replace:
            os.replace(temporary, path)
            return
        with contextlib.suppress(FileExistsError):
            os.link(temporary, path)
        temporary.unlink()

    def nodes(self, pool=None, *steps):
        return [n for n in self.state["nodes"] if (pool is None or n["pool"] == pool) and (not steps or n["step"] in steps)]

    def settled(self, what, value):
        self.state[what] = value
        self.save()

    def make_pool_dir(self):
        """data/pool, where release.sh, as USER, offers releases."""
        if not self.pool_dir.exists():
            self.pool_dir.mkdir(parents=True)
            if os.geteuid() == 0:
                os.chown(self.pool_dir, USER, USER)

    def step(self, node, step):
        node["step"], node["since"], node["tries"] = step, self.now(), 0
        self.save()

    # ---------- Hetzner ----------

    def hetzner(self, method, path, body=None):
        if not self.env.get("HCLOUD_TOKEN"):
            raise Problem("HCLOUD_TOKEN isn't set")
        return self.request(method, (self.env.get("HCLOUD_API") or "https://api.hetzner.cloud/v1") + path, self.env["HCLOUD_TOKEN"], body)

    def servers(self):
        """This primary's servers, by name."""
        selector = urllib.parse.quote(f"managed-by={TAG},primary={self.private}")
        found, page = {}, 1
        while page:
            reply = self.hetzner("GET", f"/servers?label_selector={selector}&per_page=50&page={page}")
            found.update({s["name"]: s for s in reply["servers"]})
            page = ((reply.get("meta") or {}).get("pagination") or {}).get("next_page")
        return found

    def price(self, pool):
        """The dearest of the allowed locations, by the month and by the hour, with a public IPv4 address."""
        name = self.type[pool]
        types = self.hetzner("GET", f"/server_types?name={urllib.parse.quote(name)}")["server_types"]
        addresses = self.hetzner("GET", "/pricing")["pricing"]["primary_ips"]
        try:
            ip = next(a for a in addresses if a["type"] == "ipv4")["prices"]
            monthly, hourly = [], []
            for location in self.locations:
                server = next(p for p in types[0]["prices"] if p["location"] == location)
                address = next(p for p in ip if p["location"] == location)
                monthly.append(micro(server["price_monthly"]["gross"]) + micro(address["price_monthly"]["gross"]))
                hourly.append(micro(server["price_hourly"]["gross"]) + micro(address["price_hourly"]["gross"]))
        except (StopIteration, KeyError, IndexError):
            raise Problem(f"no price for {name} in {', '.join(self.locations)}") from None
        return max(monthly), max(hourly)

    def named(self, kind, name, body):
        """The id of a firewall or SSH key by its name, making it if it's missing."""
        found = self.hetzner("GET", f"/{kind}?name={urllib.parse.quote(name)}")[kind]
        return found[0]["id"] if found else self.hetzner("POST", f"/{kind}", {"name": name, **body})[kind[:-1]]["id"]

    def firewall(self, pool):
        # With no rule for incoming traffic, Hetzner drops all of it. Its firewalls don't apply to private networks.
        ports = [] if pool == "pir" else [("tcp", "53"), ("udp", "53"), ("tcp", "80"), ("tcp", "443"), ("udp", "443"), ("tcp", "853")]
        rules = [{"direction": "in", "protocol": protocol, "port": port, "source_ips": ["0.0.0.0/0", "::/0"]} for protocol, port in ports]
        return self.named("firewalls", f"{TAG}-{pool}", {"rules": rules})

    def network(self):
        name = self.env.get("HCLOUD_NETWORK", "")
        if name.isdigit():
            return int(name)
        found = self.hetzner("GET", f"/networks?name={urllib.parse.quote(name)}")["networks"]
        if not found:
            raise Problem(f"no network named {name}")
        return found[0]["id"]

    def cloud_init(self, pool):
        """Docker, and a way in for the primary alone. No secrets: anything on the server can read this."""
        allow = ["ufw allow from %s to any port 22 proto tcp" % self.private]
        if pool == "hosted":
            allow += ["ufw allow 53", "ufw allow 80/tcp", "ufw allow 443", "ufw allow 853/tcp"]
        return "#cloud-config\n" + json.dumps({
            "package_update": True,
            "packages": ["docker.io", "docker-compose-v2", "rsync", "ufw", "unattended-upgrades"],
            "ssh_pwauth": False,
            "write_files": [
                {"path": "/etc/ssh/sshd_config.d/99-wdns.conf",
                 "content": "PermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nX11Forwarding no\n"},
                {"path": "/etc/sysctl.d/99-wdns.conf",
                 "content": "net.core.somaxconn = 4096\nnet.ipv4.tcp_max_syn_backlog = 4096\nnet.core.rmem_max = 7500000\nnet.core.wmem_max = 7500000\nnet.ipv4.ip_local_port_range = 10240 65535\n"},
            ],
            "runcmd": ["sysctl --system", "systemctl reload ssh || true", "ufw default deny incoming", "ufw default allow outgoing",
                       *allow, "ufw --force enable", "systemctl enable --now docker", "mkdir -p /srv/wdns/data", "touch /srv/wdns/ready"],
        }, indent=1)

    # ---------- the primary ----------

    def compose(self, *args, timeout=60):
        return self.run(["docker", "compose", *args], timeout=timeout, cwd=str(self.root))

    def pool_secret(self):
        return (self.home / "pool-secret").read_text().strip()

    def reload_primary_pir(self):
        """SIGHUP, then waits for PIRService to say it's done: it writes .reloaded at the end of every reload."""
        marker = self.root / "data" / "service-config.json.reloaded"
        before = marker.stat().st_mtime_ns if marker.exists() else 0
        self.compose("kill", "-s", "HUP", "pir")
        for _ in range(90):
            if marker.exists() and marker.stat().st_mtime_ns != before:
                return
            self.sleep(1)
        raise Problem("PIRService here didn't confirm a reload")

    def offered(self):
        """The config whose release passed the canary here (release.sh). The first time, the one served."""
        path = self.pool_dir / "service-config.json"
        if not path.exists():
            current = (self.root / "data" / "service-config.json").read_bytes()
            marker = self.root / "data" / "service-config.json.reloaded"
            if not marker.exists() or marker.read_text().strip() != sha(current):
                raise Problem("PIRService here isn't serving service-config.json yet")
            self.write(path, current, 0o600, USER, replace=False)  # release.sh may have just offered one
        return path.read_bytes()

    def issuer_keys(self):
        """Every key a token may name, and the one waiting to issue (rotate-issuer-key.sh)."""
        directory = self.root / "data" / "issuer-keys"
        return sorted([*directory.glob("*.pem"), *directory.glob("*.pem.pending")], key=lambda p: p.name)

    # ---------- a server ----------

    def ssh(self, node, command, stdin=None, timeout=60):
        return self.run(["ssh", *self.ssh_options(node), f"root@{node['private']}", command], stdin=stdin, timeout=timeout)

    def ssh_options(self, node):
        # Each server has its own known_hosts, filled on the first connection, over the private network.
        return ["-i", str(self.home / "ssh-key"), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15",
                "-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={self.home / 'known_hosts' / node['name']}"]

    def rsync(self, node, *args, timeout=900):
        shell = " ".join(["ssh", *self.ssh_options(node)])
        return self.run(["rsync", "-a", "--numeric-ids", "-e", shell, *args], timeout=timeout)

    def remote(self, node, path):
        return f"root@{node['private']}:{path}"

    def push_images(self, node, images, have):
        for image, id in images.items():
            if have.get(image) == id:
                continue
            with subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE) as save:
                self.ssh(node, "docker load", stdin=save.stdout, timeout=900)
            if save.returncode != 0:
                raise Problem(f"docker save {image} failed")

    def image_ids(self, *images):
        return {i: self.run(["docker", "image", "inspect", "--format", "{{.Id}}", i]).decode().strip() for i in images}

    def peers(self, node):
        """Where a PIR server finds keys: every other one that may have some, one that's leaving included."""
        others = [n for n in self.nodes("pir", "check", "routed", "drain", "stop") if n["name"] != node]
        return sorted(f"http://{n['private']}:8080" for n in others) + ([] if node is None else [f"http://{self.private}:8080"])

    def pool_file(self, node=None):
        primary = None if node is None else f"http://{self.private}:8080"
        return json.dumps({"secret": self.pool_secret(), "primary": primary, "peers": self.peers(node)}).encode()

    def want(self, pool, name):
        """What a server must have to be up to date. After a push, `have` in the state is this."""
        template = (self.templates / f"{pool}.yaml").read_bytes()
        if pool == "pir":
            return {"images": self.image_ids("wdns-pir"), "files": sha(template), "config": sha(self.offered()),
                    "keys": [p.name.replace(".pending", "") for p in self.issuer_keys()], "pool": sha(self.pool_file(name))}
        certs = b"".join((self.root / "hosted-certs" / f).read_bytes() for f in ("fullchain.pem", "privkey.pem"))
        return {"images": self.image_ids("wdns-hosted", "wdns-caddy"), "certs": sha(certs),
                "files": sha(template + (self.templates / "Caddyfile.hosted").read_bytes() + self.pool_secret().encode())}

    def push(self, node, want=None):
        """Brings a server up to date and waits until it serves that. Safe to repeat."""
        want = want or self.want(node["pool"], node["name"])
        have = node.get("have") or {}
        if have == want:
            return
        # Whatever happens next, it no longer has what the state says.
        node["have"] = None
        self.save()
        stage = self.home / "stage" / node["name"]
        shutil.rmtree(stage, ignore_errors=True)
        try:
            self.push_images(node, want["images"], have.get("images") or {})
            (self.push_pir if node["pool"] == "pir" else self.push_hosted)(node, want, have, stage)
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        node["have"] = want
        self.save()

    def push_pir(self, node, want, have, stage):
        offered = self.offered()
        if sha(offered) != want["config"]:
            raise Problem("a release came in between")
        config = json.loads(offered)
        databases = [pathlib.PurePosixPath(u["fileStem"]).parent.name for u in config["usecases"]]
        if have.get("config") != want["config"]:
            for database in databases:
                source = self.root / "data" / database
                self.ssh(node, f"mkdir -p /srv/wdns/data/{database}")
                self.rsync(node, "--include=url-*.bin", "--include=url-*.params.txtpb", "--exclude=*", f"{source}/", self.remote(node, f"/srv/wdns/data/{database}/"))
        # The app's token only matters where tokens are issued, which is here.
        served = json.dumps({**config, "tokens": []}).encode()
        self.write(stage / "data" / "service-config.json", served, 0o600)
        self.write(stage / "data" / "pool" / "pir.json", self.pool_file(node["name"]), 0o600)
        for key in self.issuer_keys():
            public = self.run(["openssl", "pkey", "-in", str(key), "-pubout"])
            self.write(stage / "data" / "issuer-keys" / key.name.replace(".pending", ""), public, 0o600)
        self.write(stage / "compose.yaml", (self.templates / "pir.yaml").read_bytes())
        self.write(stage / ".env", f"NODE_IPV4={node['private']}\nEVAL_KEYS_MAX_BYTES={self.env.get('EVAL_KEYS_MAX_BYTES') or 0}\n".encode())
        self.rsync(node, "--checksum", "--delete", f"{stage}/data/issuer-keys/", self.remote(node, "/srv/wdns/data/issuer-keys/"))
        self.rsync(node, "--checksum", f"{stage}/", self.remote(node, "/srv/wdns/"))
        keys = "".join(f"{k}\n" for k in want["keys"])
        keep = " ".join(f"! -name {d}" for d in databases)
        self.ssh(node, f"""set -e; cd /srv/wdns; chown -R {USER}:{USER} data; chmod 700 data/issuer-keys
rm -f data/service-config.json.keys data/service-config.json.reloaded
docker compose up -d --quiet-pull; docker compose kill -s HUP pir
for i in $(seq 120); do
  [ "$(cat data/service-config.json.reloaded 2>/dev/null)" = {sha(served)} ] && [ "$(sha256sum < data/service-config.json.keys | cut -d' ' -f1)" = {sha(keys.encode())} ] && break
  [ $i = 120 ] && {{ echo "PIRService doesn't serve the release" >&2; exit 1; }}
  sleep 1
done
find data -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' {keep} -exec rm -rf {{}} +""", timeout=300)

    def push_hosted(self, node, want, have, stage):
        self.write(stage / "data" / "cluster-secret", self.pool_secret().encode(), 0o600)
        for name in ("fullchain.pem", "privkey.pem"):
            self.write(stage / "certs" / name, (self.root / "hosted-certs" / name).read_bytes(), 0o600)
        self.write(stage / "compose.yaml", (self.templates / "hosted.yaml").read_bytes())
        self.write(stage / "Caddyfile", (self.templates / "Caddyfile.hosted").read_bytes())
        self.write(stage / ".env", f"NODE_IPV4={node['private']}\nPUBLIC_IPV4={node['public']}\nPRIMARY_IPV4={self.private}\nDNS_HOST={self.dns_host}\n".encode())
        self.rsync(node, "--checksum", f"{stage}/", self.remote(node, "/srv/wdns/"))
        # wdns-hosted reads the key as its owner, and Caddy, root without any capability, as its group.
        # Both take a new certificate without a restart; a new Caddyfile, mounted by itself, needs one.
        start = "up -d --force-recreate" if have.get("files") != want["files"] else "up -d"
        self.ssh(node, f"""set -e; cd /srv/wdns; chown -R {USER}:{USER} data; chown {USER}:0 certs/*; chmod 640 certs/*
docker compose {start} --quiet-pull; docker compose kill -s HUP hosted
for i in 1 2 3 4 5; do docker compose exec -T caddy caddy reload --force --config /etc/caddy/Caddyfile && exit; sleep 2; done; exit 1""", timeout=300)
        # Ready means it has the profiles and the lists.
        for _ in range(60):
            if self.healthy(node):
                return
            self.sleep(2)
        raise Problem("wdns-hosted didn't get the profiles")

    def healthy(self, node):
        try:
            reply = self.health(node["private"], node["pool"])
        except (OSError, ValueError):
            return False
        if node["pool"] == "pir" or (reply.get("sync_age") or 0) <= 300:
            return True
        try:
            self.health(self.private, "hosted")
            return False  # the primary is there, and this one doesn't follow it
        except (OSError, ValueError):
            return True   # it's the primary that's down: what this one has is the best there is

    def check(self, node):
        """What a device does, against this server alone."""
        if node["pool"] == "hosted":
            self.check_dns(node["public"], self.dns_host, self.env["TEST_PROFILE_ID"])
            return
        # The server spends the canary's tokens here, so the pool's secret has to be in place first.
        self.update_primary_peers()
        served = json.loads(self.offered())["usecases"][-1]["fileStem"]
        with open(self.root / "data" / pathlib.PurePosixPath(served).parent.name / "superset.txt") as f:
            known = f.readline().strip()
        self.compose("run", "--rm", "-T", "ops", "sh", "-c",
                     'url="$1"; shift; exec Canary "$url" "$(cat /data/dev-token)" "$WDNS_USECASE" --issuer http://pir:8080 "$@"', "canary",
                     f"http://{node['private']}:8080", "--blocked", "www.apple.com/url-filter-test", "--blocked", known, "--allowed", "example.com", timeout=180)

    # ---------- routing ----------

    def update_primary_peers(self):
        path = self.pool_dir / "pir.json"
        wanted = self.pool_file() if self.nodes("pir", "check", "routed", "drain", "stop") else None
        want = wanted and sha(wanted)
        if self.state["peers"] == want and path.exists() == bool(want):
            return
        self.settled("peers", UNSURE)
        if wanted:
            self.write(path, wanted, 0o600, USER)
        else:
            path.unlink(missing_ok=True)
        self.reload_primary_pir()
        self.settled("peers", want)

    def synced(self, node):
        return bool(node["have"]) and node["have"]["config"] == sha(self.offered())

    def route_pir(self):
        """Lists the servers for release.sh, then points Caddy at them."""
        routed = self.nodes("pir", "routed")
        self.list_nodes([n for n in self.nodes("pir") if n in routed or n.get("live")])
        # release.sh offers a release and then reads that list; this reads the offer after writing it. So a
        # server that joins during a release is in the list, or has the release before it gets a lookup.
        live = [n for n in routed if n.get("live") or self.synced(n)]
        self.route_caddy(live)
        self.list_nodes(routed)
        if routed and all(self.synced(n) for n in routed):
            synced, offered = self.pool_dir / "pir-synced", sha(self.offered()).encode()
            if not synced.exists() or synced.read_bytes() != offered:
                self.write(synced, offered, 0o644, USER)

    def list_nodes(self, nodes):
        path = self.pool_dir / "pir-nodes"
        listed = "".join(f"{n['name']} {n['private']}\n" for n in nodes).encode()
        if (path.read_bytes() if path.exists() else b"") != listed:
            self.write(path, listed, 0o644, USER)

    def route_caddy(self, live):
        path = self.root / "pool" / "pir.caddy"
        text = ("# Written by autoscale.py; imported by the Caddyfile's (pir_pool).\n"
                "to " + " ".join(f"{n['private']}:8080" for n in live) + "\n"
                "lb_policy header User-Identifier {\n\tfallback random\n}\nlb_try_duration 2s\n"
                "health_uri /internal/ready\nhealth_interval 10s\nhealth_timeout 5s\nhealth_fails 2\n").encode() if live else None
        want = text and sha(text)
        if self.state["caddy"] != want or path.exists() != bool(text):
            before = path.read_bytes() if path.exists() else None
            for node in live:
                node["live"] = True
            self.settled("caddy", UNSURE)
            if text:
                self.write(path, text)
            else:
                path.unlink(missing_ok=True)
            try:
                self.compose("exec", "-T", "caddy", "caddy", "reload", "--config", "/etc/caddy/Caddyfile")
            except Problem:
                # Caddy kept its old config; a restart must find the same one.
                if before is None:
                    path.unlink(missing_ok=True)
                else:
                    self.write(path, before)
                raise
        for node in self.nodes("pir"):
            node["live"] = node in live
        self.settled("caddy", want)

    def cloudflare(self, method, path, body=None):
        base = self.env.get("CF_API") or "https://api.cloudflare.com/client/v4"
        return self.request(method, f"{base}/zones/{self.env.get('CF_ZONE_ID', '')}/dns_records{path}", self.env.get("CF_API_TOKEN", ""), body)

    def route_dns(self, verify=False):
        """One A record per routed server for each name. Only records with our comment are ever touched."""
        wanted = sorted(n["public"] for n in self.nodes("hosted", "routed"))
        if wanted == self.state["dns"] and not (verify and wanted):
            return
        if not self.env.get("CF_API_TOKEN"):
            if wanted or self.state["dns"]:
                raise Problem("CF_API_TOKEN isn't set")
            return  # never was, so there's nothing in DNS
        if wanted != self.state["dns"]:
            self.settled("dns", UNSURE)
        for name in (self.dns_host, f"*.{self.dns_host}"):
            records = self.cloudflare("GET", f"?type=A&per_page=100&name={urllib.parse.quote(name)}")["result"]
            ours = {}
            for record in records:
                if (record.get("comment") or "").startswith(TAG):
                    ours.setdefault(record["content"], []).append(record["id"])
            taken = {r["content"] for r in records}
            for address in wanted:
                if address not in taken:
                    self.cloudflare("POST", "", {"type": "A", "name": name, "content": address, "ttl": 60, "proxied": False, "comment": TAG})
            for address, ids in ours.items():
                for id in ids[1 if address in wanted else 0:]:
                    try:
                        self.cloudflare("DELETE", f"/{id}")
                    except ApiError as e:
                        if e.status != 404:
                            raise
        if wanted != self.state["dns"]:
            self.settled("dns", wanted)

    def route(self, verify=False):
        self.route_pir()
        self.update_primary_peers()
        self.route_dns(verify)

    # ---------- the steps ----------

    def join(self, pool, price):
        stamp = datetime.datetime.fromtimestamp(self.now(), datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
        node = {"name": f"wdns-{pool}-{stamp}", "pool": pool, "id": None, "private": "", "public": "", "created": self.now(),
                "monthly": price[0], "hourly": price[1], "started": self.now(), "failing": 0, "have": None, "reason": ""}
        self.state["nodes"].append(node)
        self.step(node, "create")
        self.notify(f"{pool} is busy ({self.state['pools'][pool]['pct']}% load). Adding {node['name']}, {price[0] / MICRO:.2f} EUR a month.")
        return node

    def give_up(self, node, reason):
        """The way out for a server that failed: no draining, since nothing it does can be trusted."""
        worked = node["step"] in ("routed", "drain", "stop")
        node["reason"] = reason
        pool = self.state["pools"][node["pool"]]
        pool["acted"] = self.now()
        pool["failures"] += 1
        self.step(node, "delete")
        self.notify(f"{node['name']} {'stopped working' if worked else 'could not join'}: {reason}. Deleting it.")

    def advance(self, node):
        """Takes a server as far as it can go now. One that has to wait is looked at again next minute."""
        while node in self.state["nodes"]:
            step = node["step"]
            if step in ("create", "boot", "push", "check"):
                limit = BOOT_SECONDS if step in ("create", "boot") else JOIN_SECONDS
                if self.now() - node["started"] > limit:
                    self.give_up(node, node["reason"] or f"not past {step} after {limit // 60} minutes")
                    continue
            try:
                if not getattr(self, f"step_{step}")(node):
                    return
            except (Problem, OSError, ValueError, KeyError) as e:
                self.log(f"{node['name']} {step}: {e}")
                node["reason"] = str(e)
                node["tries"] += 1
                self.save()
                if step in ("push", "check") and node["tries"] >= PUSH_TRIES:
                    self.give_up(node, str(e))
                    continue
                if step == "stop" and node["tries"] >= STOP_TRIES:
                    self.notify(f"{node['name']} could not hand everything over: {e}. Deleting it anyway.")
                    self.step(node, "delete")
                    continue
                if step == "delete" and node["tries"] >= 5:
                    self.notify(f"{node['name']} can't be deleted and still costs money: {e}. Check the Hetzner console.", once=f"delete {node['name']}")
                return

    def step_create(self, node):
        found = self.servers().get(node["name"])
        if not found:
            key = (self.home / "ssh-key.pub").read_text().strip()
            body = {"name": node["name"], "server_type": self.type[node["pool"]], "image": self.env.get("AUTOSCALE_IMAGE") or "ubuntu-24.04",
                    "labels": {"managed-by": TAG, "primary": self.private, "pool": node["pool"]}, "networks": [self.network()],
                    "firewalls": [{"firewall": self.firewall(node["pool"])}], "ssh_keys": [self.named("ssh_keys", f"{TAG}-{sha(key.encode())[:8]}", {"public_key": key})],
                    "public_net": {"enable_ipv4": True, "enable_ipv6": False}, "user_data": self.cloud_init(node["pool"])}
            for location in self.locations:
                try:
                    found = self.hetzner("POST", "/servers", {**body, "location": location})["server"]
                    break
                except ApiError as e:
                    if e.code == "uniqueness_error":
                        return False  # made by a call whose answer was lost: the next run finds it
                    if e.code not in ("resource_unavailable", "placement_error", "unsupported_location_for_server_type"):
                        self.give_up(node, str(e))
                        return True
                    self.log(f"{node['name']}: {location}: {e.code}")
            if not found:
                self.give_up(node, f"no {self.type[node['pool']]} free in {', '.join(self.locations)}")
                return True
        node["id"] = found["id"]
        self.step(node, "boot")
        return True

    def step_boot(self, node):
        try:
            server = self.hetzner("GET", f"/servers/{node['id']}")["server"]
        except ApiError as e:
            if e.status == 404:
                self.give_up(node, "the server is gone")
                return True
            raise
        if server["status"] != "running" or not server["private_net"]:
            return False
        node["private"], node["public"] = server["private_net"][0]["ip"], server["public_net"]["ipv4"]["ip"]
        self.save()
        (self.home / "known_hosts").mkdir(exist_ok=True)
        try:
            self.ssh(node, "test -f /srv/wdns/ready", timeout=30)
        except Problem:
            return False  # still installing
        self.step(node, "push")
        return True

    def step_push(self, node):
        self.push(node)
        self.step(node, "check")
        return True

    def step_check(self, node):
        # A pir server's peers now include it, and a release may have come out since.
        self.push(node)
        self.check(node)
        pool = self.state["pools"][node["pool"]]
        pool["acted"], pool["failures"], pool["over"], pool["under"] = self.now(), 0, 0, 0
        node["reason"] = ""
        self.step(node, "routed")
        if node["pool"] == "pir":
            self.route_pir()
        else:
            self.route_dns()
        self.notify(f"{node['name']} passed its checks and takes traffic. {node['pool']} has {1 + len(self.nodes(node['pool'], 'routed'))} servers.")
        return False

    def step_routed(self, node):
        return False

    def step_drain(self, node):
        # Off Caddy or DNS before the wait starts. Devices keep an address for a minute, a connection for longer.
        if not node.get("unrouted"):
            self.route_dns() if node["pool"] == "hosted" else self.route_pir()
            node["unrouted"] = self.now()
            self.save()
        if self.now() - node["unrouted"] < self.drain:
            return False
        self.step(node, "stop")
        return True

    def room_for_keys(self, node):
        size = int(self.ssh(node, f"mkdir -p {KEYS} && du -sk {KEYS} | cut -f1", timeout=300)) * 1024
        disk = shutil.disk_usage(self.root / "data")
        return disk.free - size >= disk.total * 15 // 100

    def step_stop(self, node):
        if node["pool"] == "hosted":
            # Hands its counters to the primary (cluster.rs).
            self.ssh(node, "cd /srv/wdns && docker compose stop", timeout=90)
        else:
            # The keys devices can still use move here. Twice, the second time with nothing being added.
            room = self.room_for_keys(node)
            local = self.root / "data" / "evaluation-keys" / "live"
            local.mkdir(parents=True, exist_ok=True)
            for last in (False, True):
                if room:
                    self.rsync(node, "--update", self.remote(node, f"{KEYS}/"), f"{local}/", timeout=1800)
                if not last:
                    self.ssh(node, "cd /srv/wdns && docker compose stop", timeout=90)
            if not room:
                self.notify(f"no room here for the evaluation keys on {node['name']}. Its devices have to upload theirs again.")
            self.collect(node, last=True)
        self.step(node, "delete")
        return True

    def step_delete(self, node):
        if node["pool"] == "hosted":
            # Its address goes to another Hetzner customer next, so DNS has to forget it first.
            self.route_dns()
        else:
            try:
                self.route_pir()
                self.update_primary_peers()
            except (Problem, OSError) as e:
                # Caddy skips a server that doesn't answer. The next run tries again.
                self.log(f"routing without {node['name']}: {e}")
        if node["id"] is None:
            found = self.servers().get(node["name"])
            node["id"] = found and found["id"]
        if node["id"] is not None:
            try:
                server = self.hetzner("GET", f"/servers/{node['id']}")["server"]
                labels = server.get("labels") or {}
                if labels.get("managed-by") != TAG or labels.get("primary") != self.private or server["name"] != node["name"]:
                    raise Problem(f"server {node['id']} isn't one of ours")
                self.hetzner("DELETE", f"/servers/{node['id']}")
                self.hetzner("GET", f"/servers/{node['id']}")
                return False  # going; the next run checks that it's gone
            except ApiError as e:
                if e.status != 404:
                    raise
            self.bill(node)
        self.state["nodes"].remove(node)
        self.state["pools"][node["pool"]]["acted"] = self.now()
        self.save()
        (self.home / "known_hosts" / node["name"]).unlink(missing_ok=True)
        self.notify(f"{node['name']} is deleted. {node['pool']} has {1 + len(self.nodes(node['pool'], 'routed'))} servers.")
        return False

    # ---------- money ----------

    def bill(self, node):
        """Keeps what a deleted server cost this month."""
        start, _ = month_bounds(self.now())
        if self.state["billed"]["month"] != start:
            self.state["billed"] = {"month": start, "micro": 0}
        self.state["billed"]["micro"] += cost(node, start, self.now())

    def spending(self):
        """A full month of every server, and what this month will have cost by its end."""
        start, end = month_bounds(self.now())
        billed = self.state["billed"]["micro"] if self.state["billed"]["month"] == start else 0
        return sum(n["monthly"] for n in self.state["nodes"]), billed + sum(cost(n, start, end) for n in self.state["nodes"])

    # ---------- measuring ----------

    def container_cpu(self, service):
        text = self.compose("exec", "-T", service, "cat", "/sys/fs/cgroup/cpu.stat").decode()
        return int(dict(line.split() for line in text.splitlines())["usage_usec"])

    def measure_primary(self):
        """Percent of this server's cores each pool is answerable for, or None. The 15-minute load belongs to
        the pool whose container used more CPU since the last sample; the other gets what it used itself."""
        now = self.now()
        load = float(self.loadavg.read_text().split()[2]) * 100 / self.cores
        before = self.state["cpu"]
        used = {"at": now, "pir": self.container_cpu("pir"), "hosted": self.container_cpu("hosted")}
        self.state["cpu"] = used
        elapsed = now - before.get("at", 0)
        if not 0 < elapsed <= 3 * SAMPLE_SECONDS or any(used[p] < before[p] for p in POOLS):
            return None
        share = {p: (used[p] - before[p]) / (elapsed * 1e6 * self.cores) * 100 for p in POOLS}
        busiest = max(POOLS, key=lambda p: share[p])
        return {p: int(load if p == busiest else share[p]) for p in POOLS}

    def collect(self, node, last=False):
        """Copies a pir server's usage and eviction counts for nightly.sh and check.sh."""
        command = "cd /srv/wdns/data; cat evaluation-keys/evictions 2>/dev/null; echo; echo --; tail -3 usage.log 2>/dev/null"
        if last:
            command += "; cat usage.log.today 2>/dev/null"
        evictions, _, usage = self.ssh(node, f"{command}; true").decode().partition("--\n")
        directory = self.pool_dir / "nodes" / node["name"]
        self.write(directory / "usage.log", usage.encode(), 0o644, USER)
        self.write(directory / "evictions", evictions.strip().encode(), 0o644, USER)

    def measure_node(self, node):
        load, cores = self.ssh(node, "cut -d' ' -f3 /proc/loadavg; nproc").decode().split()
        if node["pool"] == "pir":
            self.collect(node)
        return int(float(load) * 100 / int(cores))

    def sample(self):
        """One measurement of both pools into their counts. False when it isn't time, or during the nightly build."""
        last = max(self.state["pools"][p]["sampled"] for p in POOLS)
        if self.now() - last < SAMPLE_SECONDS - 10:
            return False
        nightly = self.root / "data" / "nightly-started"
        if nightly.exists() and self.now() - nightly.stat().st_mtime < 1800:
            return False
        try:
            primary = self.measure_primary()
        except (Problem, OSError, ValueError, KeyError) as e:
            self.log(f"no measurement here: {e}")
            primary = None
        for name in POOLS:
            pool, values = self.state["pools"][name], []
            if primary:
                values.append(primary[name])
            for node in self.nodes(name, "routed"):
                try:
                    values.append(self.measure_node(node))
                except (Problem, ValueError) as e:
                    self.log(f"no measurement of {node['name']}: {e}")
            fresh = len(values) == 1 + len(self.nodes(name, "routed"))
            pct = sum(values) // len(values) if fresh else 0
            if self.now() - pool["sampled"] > 3 * SAMPLE_SECONDS:
                pool["over"] = pool["under"] = 0  # not in a row
            pool.update(over=next_over(pool["over"], fresh, pct, self.out_pct), under=next_under(pool["under"], fresh, pct, self.in_pct),
                        sampled=self.now(), pct=pct if fresh else None)
        self.save()
        return True

    # ---------- one run ----------

    def missing(self, pool):
        """What still keeps a pool from growing, in words, or nothing."""
        names = ["HCLOUD_TOKEN", "HCLOUD_NETWORK", "PRIVATE_IPV4", "AUTOSCALE_MAX_EUR"]
        names += ["CF_API_TOKEN", "CF_ZONE_ID", "TEST_PROFILE_ID"] if pool == "hosted" else []
        out = [f"{n} isn't set" for n in names if not self.env.get(n)]
        if "compose.pool.yaml" not in self.env.get("COMPOSE_FILE", ""):
            out.append("COMPOSE_FILE doesn't include compose.pool.yaml")
        if not (self.home / "ssh-key").exists() or not (self.home / "pool-secret").exists():
            out.append("autoscale.py setup hasn't run")
        if out:
            return out
        try:
            if pool == "pir":
                self.offered()
                self.health(self.private, "pir")
            else:
                self.health(self.private, "hosted")
                names = self.run(["openssl", "x509", "-in", str(self.root / "hosted-certs" / "fullchain.pem"), "-noout", "-checkhost", self.dns_host])
                if b"does match" not in names:
                    out.append(f"the certificate doesn't name {self.dns_host}: run setup-dot-cert.sh again")
        except (Problem, OSError, ValueError) as e:
            out.append(f"the primary isn't ready: {e}")
        return out

    def consider(self, trusted):
        """Decides for the busier pool first, and starts at most one action."""
        monthly, month = self.spending()
        _, month_end = month_bounds(self.now())
        busy = bool([n for n in self.state["nodes"] if n["step"] != "routed"])
        for name in sorted(POOLS, key=lambda p: -(self.state["pools"][p]["pct"] or 0)):
            pool = self.state["pools"][name]
            servers = 1 + len(self.nodes(name, "routed"))
            may_add = servers < self.most[name] and (pool["over"] >= self.out_after or servers < self.least[name])
            price, known = (0, 0), True
            if may_add:
                try:
                    price = self.price(name)
                except Problem as e:
                    known = False
                    self.log(f"no price: {e}")
            rest = cost({"created": self.now(), "monthly": price[0], "hourly": price[1]}, self.now(), month_end)
            fresh = pool["pct"] is not None and self.now() - pool["sampled"] < SAMPLE_SECONDS and trusted and (known or self.mode == "dry-run")
            choice = decide(fresh, busy, servers, self.least[name], self.most[name], pool["over"], self.out_after, pool["under"], self.in_after,
                            self.now() - pool["acted"], self.cooldown * 2 ** min(pool["failures"], 5), monthly, price[0], month, rest, self.cap)
            if may_add and choice == HOLD and fresh and known and not busy and (monthly + price[0] > self.cap or month + rest > self.cap):
                self.notify(f"{name} is busy ({pool['pct']}% load), and another server ({price[0] / MICRO:.2f} EUR a month) would pass the cap of {self.cap / MICRO:.2f} EUR.", once=f"cap {name}")
            if self.mode == "dry-run":
                self.would(name, choice, price)
            elif choice == OUT:
                missing = self.missing(name)
                if missing:
                    self.notify(f"{name} is busy ({pool['pct']}% load), but can't get a server: {'; '.join(missing)}.", once=f"missing {name}")
                    continue
                self.advance(self.join(name, price))
                return
            elif choice == IN:
                node = self.nodes(name, "routed")[-1]
                try:
                    if name == "pir" and not self.room_for_keys(node):
                        self.notify(f"pir is quiet, but {node['name']} stays: this server's disk has no room for its evaluation keys.", once=f"keys {node['name']}")
                        continue
                except (Problem, ValueError) as e:
                    self.log(f"{node['name']} stays for now: {e}")
                    continue
                self.leave(node, f"{name} is quiet ({pool['pct']}% load)")
                return

    def would(self, name, choice, price):
        """Dry run: says a decision when it's new, and pretends it was taken so the cooldown applies."""
        if choice == HOLD:
            return
        pool = self.state["pools"][name]
        pool.update(acted=self.now(), over=0, under=0)
        what = "remove a server" if choice == IN else f"add a {self.type[name]}" + (f" ({price[0] / MICRO:.2f} EUR a month)" if price[0] else "")
        self.notify(f"dry run: {name} is at {pool['pct']}% load. This would {what}.", once=f"would {name} {choice}")
        self.save()

    def leave(self, node, why):
        node["unrouted"] = None
        self.step(node, "drain")
        self.notify(f"{why}. Removing {node['name']}.")
        self.advance(node)

    def reconcile(self):
        """Compares the state with Hetzner's list. True when the list could be read."""
        try:
            servers = self.servers()
        except Problem as e:
            self.log(f"no server list: {e}")
            if not self.env.get("HCLOUD_TOKEN") or getattr(e, "status", 0) in (401, 403):
                self.notify(f"no access to Hetzner: {e}", once="token")
            return False
        known = {n["name"]: n for n in self.state["nodes"]}
        for name, server in servers.items():
            if name not in known:
                if self.mode == "dry-run":
                    self.notify(f"dry run: {name} isn't one this server knows. This would delete it.", once=f"unknown {name}")
                    continue
                pool = (server.get("labels") or {}).get("pool")
                pool = pool if pool in POOLS else "pir"
                try:
                    monthly, hourly = self.price(pool)
                except Problem as e:
                    self.log(f"{name} isn't one this server knows, and there's no price for it: {e}")
                    return False
                created = int(datetime.datetime.fromisoformat(server["created"].replace("Z", "+00:00")).timestamp())
                node = {"name": name, "pool": pool, "id": server["id"], "private": "", "public": "", "created": created,
                        "monthly": monthly, "hourly": hourly, "started": self.now(), "failing": 0, "have": None, "reason": "not in the state"}
                self.state["nodes"].append(node)
                self.step(node, "delete")
                self.notify(f"{name} isn't one this server knows. Deleting it.")
        for node in self.nodes(None, "routed", "drain", "stop"):
            if node["name"] not in servers:
                try:
                    self.hetzner("GET", f"/servers/{node['id']}")
                except ApiError as e:
                    if e.status == 404:
                        self.give_up(node, "Hetzner no longer has it")
                except Problem:
                    pass
        return True

    def maintain(self):
        """Keeps routed servers up to date and gives up on ones that stopped working."""
        for node in self.nodes(None, "routed"):
            node["failing"] = 0 if self.healthy(node) else node["failing"] + 1
            if node["failing"] >= FAILING_TICKS:
                self.give_up(node, f"no answer to {FAILING_TICKS} health checks")
                continue
            try:
                want = self.want(node["pool"], node["name"])
            except (Problem, OSError, ValueError) as e:
                self.notify(f"can't tell what the added servers need: {e}", once="want")  # not the server's fault
                continue
            try:
                self.push(node, want)
                node["tries"] = 0
            except (Problem, OSError) as e:
                self.log(f"{node['name']} isn't up to date: {e}")
                node["tries"] += 1
                if node["tries"] >= PUSH_TRIES:
                    self.give_up(node, f"it can't be updated: {e}")

    def promote_key(self):
        """A new issuer key issues once every server can check its tokens."""
        for path in (self.root / "data" / "issuer-keys").glob("*.pem.pending"):
            name = path.name.replace(".pending", "")
            if all(n.get("have") and name in n["have"]["keys"] for n in self.nodes("pir", "check", "routed", "drain", "stop")):
                path.rename(path.with_name(name))
                self.reload_primary_pir()
                self.log(f"{name} issues now")

    def tick(self):
        if self.mode == "off" and not (self.home / "state.json").exists():
            return
        self.home.mkdir(mode=0o700, exist_ok=True)
        with open(self.home / "lock", "w") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return  # the last run is still at it
            try:
                self.state = self.load()
            except ValueError:
                raise Problem("state.json is damaged; doing nothing. docs/scaling.md says how to recover") from None
            self.round()

    def round(self):
        heartbeat = self.pool_dir / "heartbeat"
        if self.mode == "off" and not self.state["nodes"]:
            if self.state["peers"] or self.state["caddy"] or self.state["dns"]:
                self.route()
            self.promote_key()
            heartbeat.unlink(missing_ok=True)
            return
        if self.mode == "dry-run" and not self.state["nodes"]:
            if self.sample():
                self.consider(trusted=True)
            return
        self.make_pool_dir()
        sampled = self.sample()
        # Every minute while there are servers; otherwise often enough to find one that shouldn't exist.
        trusted = self.reconcile() if self.state["nodes"] or sampled else False
        self.maintain()
        if self.mode != "on":
            for node in self.nodes(None, "create", "boot", "push", "check"):
                node["reason"] = f"AUTOSCALE={self.mode}"
                self.step(node, "delete")
        if self.mode == "off":
            if not self.nodes(None, "drain", "stop", "delete"):
                self.leave(self.nodes(None, "routed")[-1], "Autoscaling is off")
        for node in list(self.nodes(None, "create", "boot", "push", "check", "drain", "stop", "delete")):
            self.advance(node)
        try:
            self.route(verify=sampled)
            self.promote_key()
        except (Problem, OSError) as e:
            self.notify(f"routing isn't up to date: {e}", once="routing")
        if sampled and self.mode != "off":
            self.consider(trusted)
        for old in (self.pool_dir / "nodes").glob("*"):
            if self.now() - old.stat().st_mtime > 3 * 86400 and old.name not in {n["name"] for n in self.state["nodes"]}:
                shutil.rmtree(old, ignore_errors=True)
        self.save()
        self.write(heartbeat, b"", 0o644, USER)

    # ---------- by hand ----------

    def setup(self):
        self.home.mkdir(mode=0o700, exist_ok=True)
        if not (self.home / "ssh-key").exists():
            self.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", TAG, "-f", str(self.home / "ssh-key")])
        if not (self.home / "pool-secret").exists():
            self.write(self.home / "pool-secret", secrets.token_hex(32).encode(), 0o600)
        self.write(self.root / "hosted-data" / "cluster-secret", self.pool_secret().encode(), 0o600, USER)
        self.make_pool_dir()
        self.state = self.load()
        for pool in POOLS:
            missing = self.missing(pool)
            if not missing:
                try:
                    self.network()
                    monthly, _ = self.price(pool)
                    print(f"{pool}: ready. A {self.type[pool]} costs {monthly / MICRO:.2f} EUR a month; up to {self.most[pool]} servers, this one included")
                    continue
                except Problem as e:
                    missing = [str(e)]
            print(f"{pool}: not ready\n  " + "\n  ".join(missing))

    def status(self):
        self.state = self.load()
        monthly, month = self.spending()
        print(f"{self.mode}; added servers cost {monthly / MICRO:.2f} EUR a month, {month / MICRO:.2f} EUR this month, cap {self.cap / MICRO:.2f}")
        for name in POOLS:
            pool = self.state["pools"][name]
            load = "no measurement" if pool["pct"] is None else f"{pool['pct']}% load"
            print(f"{name}: {load}, busy for {pool['over']} samples, quiet for {pool['under']}")
            for node in self.nodes(name):
                print(f"  {node['name']} {node['step']} {node['private']} {node['public']} {node['reason']}".rstrip())


def main(args):
    if len(args) != 1 or args[0] not in ("tick", "status", "setup"):
        sys.exit(__doc__)
    os.umask(0o022)
    scaler = None
    try:
        scaler = Autoscaler(os.environ.get("WDNS_ROOT") or "/srv/wdns")
        getattr(scaler, args[0])()
    except (Problem, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        if scaler and args[0] == "tick":
            # At most daily, without the state, which may be what's broken.
            told = scaler.home / "told"
            if not told.exists() or time.time() - told.stat().st_mtime > 86400:
                scaler.state = {"told": {}}
                scaler.notify(str(e))
                told.touch()
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
