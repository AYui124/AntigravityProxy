import asyncio
from collections import defaultdict, deque
from ipaddress import ip_address

from antigravity_proxy.managed_proxy.types import ManagedProxyConfig, ProxyError


class Clock:
    def __init__(self):
        self.waits = defaultdict(asyncio.Queue)

    async def sleep(self, seconds):
        wake = asyncio.Event()
        await self.waits[seconds].put(wake)
        await wake.wait()

    async def tick(self, seconds=30):
        while True:
            wake = await self.waits[seconds].get()
            if not wake.is_set():
                wake.set()
                return


class Helper:
    interface = 17

    def __init__(self, events):
        self.events = events
        self.exit = asyncio.Event()
        self.ready = asyncio.Event()
        self.ready.set()

    async def wait_ready(self):
        await self.ready.wait()

    async def check_ready(self):
        if not self.ready.is_set() or self.exit.is_set():
            raise ProxyError("proxy_tun_failed")

    async def wait(self):
        await self.exit.wait()
        return 1

    async def terminate(self):
        self.events.append("terminated")
        self.exit.set()


class Platform:
    name = "linux"

    def __init__(self):
        self.events = []
        self.faults = {}
        self.processes = []
        self.preflight_started = asyncio.Event()
        self.preflight_release = asyncio.Event()
        self.preflight_release.set()
        self.dns_started = asyncio.Event()
        self.dns_release = asyncio.Event()
        self.dns_release.set()

    def check(self, step):
        if step in self.faults:
            raise ProxyError(self.faults[step])

    async def preflight(self):
        self.preflight_started.set()
        await self.preflight_release.wait()
        self.check("privilege")
        return "1.14.8"

    async def start(self, path, upstream_ips, claim, *, upstream_port, route_mutation):
        async with route_mutation():
            assert path.exists() and upstream_ips == (ip_address("192.0.2.44"),)
            process = Helper(self.events)
            self.processes.append(process)
            claim(process)

    async def dns_probe(self, hostname):
        self.events.append(("dns", hostname))
        self.dns_started.set()
        await self.dns_release.wait()
        self.check("dns")
        return (ip_address("203.0.113.8"),)

    async def route_probe(self, address, port):
        self.events.append(("route", str(address), port))
        self.check("route")

    async def stop(self):
        self.events.append("restored")
        self.check("stop")

    async def prove_no_route_ownership(self):
        self.check("native_routes")


class Network:
    def __init__(self, platform):
        self.platform = platform
        self.failures = deque()

    async def resolve(self, host, port):
        self.platform.events.append(("bootstrap", host))
        return (ip_address("192.0.2.44"),)

    async def request(self, url, *, target, proxy, timeout):
        self.platform.events.append(("https", str(target), proxy))
        if self.failures:
            raise self.failures.popleft()


def config(**values):
    return ManagedProxyConfig(
        **(
            {"enabled": True, "upstream_host": "mixed.example", "upstream_port": 1080}
            | values
        )
    )


class Keyring:
    def __init__(self):
        self.value = None

    def get_password(self, service, username):
        return self.value

    def set_password(self, service, username, password):
        self.value = password

    def delete_password(self, service, username):
        self.value = None


class Rig:
    def __init__(self, database, tmp_path):
        from antigravity_proxy.managed_proxy.credentials import CredentialStore
        from antigravity_proxy.managed_proxy.manager import ManagedTunnelManager
        from antigravity_proxy.managed_proxy.probes import TunnelProbes
        from antigravity_proxy.managed_proxy.runtime_files import PrivateRuntimeFiles
        from antigravity_proxy.managed_proxy.settings import ManagedProxySettingsService

        self.platform = Platform()
        self.network = Network(self.platform)
        self.keyring = Keyring()
        self.settings = ManagedProxySettingsService(
            database, CredentialStore(self.keyring)
        )
        self.clock = Clock()
        self.manager = ManagedTunnelManager(
            self.settings,
            self.platform,
            PrivateRuntimeFiles(tmp_path / "runtime"),
            probes=TunnelProbes(
                resolve=self.network.resolve, request=self.network.request
            ),
            sleep=self.clock.sleep,
        )

    async def phase(self, expected):
        async with asyncio.timeout(5):
            while (snapshot := await self.manager.status()).phase != expected:
                await asyncio.sleep(0.001)
        return snapshot

    async def enable(self, **values):
        return await self.manager.apply(config(**values), None, True)
