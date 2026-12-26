import hashlib

import httpx
import pytest

from pwaudit.breach import BreachChecker

LEAKED = {"password": 1000, "Sunflower22": 40, "liverpool1": 900, "P@ssw0rd123!": 30}


class FakeService:
    """Stands in for Have I Been Pwned and records what was sent."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.fail = False

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.fail:
            raise httpx.ConnectError("offline")
        prefix = request.url.path.rsplit("/", 1)[1]
        lines = ["0" * 35 + ":0"]  # padding entry
        for password, count in LEAKED.items():
            digest = hashlib.sha1(password.encode()).hexdigest().upper()
            if digest.startswith(prefix):
                lines.append(f"{digest[5:]}:{count}")
        return httpx.Response(200, text="\r\n".join(lines))


@pytest.fixture
def service():
    return FakeService()


@pytest.fixture
def checker(service):
    return BreachChecker(transport=httpx.MockTransport(service))
