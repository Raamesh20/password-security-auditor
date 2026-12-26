import hashlib


def test_only_the_hash_prefix_is_sent(checker, service):
    assert checker.check("password").count == 1000
    digest = hashlib.sha1(b"password").hexdigest().upper()
    request = service.requests[0]
    assert str(request.url).endswith("/" + digest[:5])
    assert request.content == b""
    everything = str(request.url) + str(request.headers)
    assert digest[5:] not in everything.upper()


def test_padding_is_requested_and_ignored(checker, service):
    assert checker.check("not leaked at all").status == "not_found"
    assert service.requests[0].headers["Add-Padding"] == "true"


def test_failure_is_unknown_and_is_not_cached(checker, service):
    service.fail = True
    assert checker.check("password").status == "unknown"
    service.fail = False
    assert checker.check("password").status == "found"


def test_repeated_passwords_are_looked_up_once(checker, service):
    results = checker.check_many(["password"] * 20 + ["liverpool1"])
    assert results["password"].count == 1000 and results["liverpool1"].count == 900
    assert len(service.requests) == 2
