"""Check liveness and the unlocked Secret Service without using credentials."""

import subprocess
from contextlib import closing
from http.client import HTTPConnection, HTTPException

PORT = 8000
KEYRING_CHECK = ("/usr/local/bin/proxy-entrypoint", "--check")


def main() -> int:
    try:
        with closing(HTTPConnection("127.0.0.1", PORT, timeout=2)) as connection:
            connection.request("GET", "/health/live")
            with connection.getresponse() as response:
                if response.status != 200:
                    return 1
        result = subprocess.run(
            KEYRING_CHECK,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=4,
        )
    except (OSError, HTTPException, subprocess.TimeoutExpired):
        return 1
    return int(result.returncode != 0)


if __name__ == "__main__":
    raise SystemExit(main())
