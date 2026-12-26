import json

import pytest

from pwaudit.audit import run_audit
from pwaudit.paths import Links, reach
from pwaudit.policy import Policy, evaluate
from pwaudit.report import audit_report, mask_username, policy_report
from pwaudit.risk import account_risk
from pwaudit.vault import parse_csv

CSV = """name,url,username,password
Mail,https://inboxmail.example,Maya@inboxmail.example,Sunflower22
Bank,https://bank.example,maya@inboxmail.example,Zq8#kd02mVx!Lw
Shop,https://shop.example,other,Sunflower22
Forum,https://forum.example,other,sunfl0wer!
Safe,https://safe.example,nobody,velvet-tractor-mosaic-plank
"""


def test_path_goes_from_shop_to_mail_to_bank():
    links = run_audit(parse_csv(CSV))["links"]
    steps = reach(
        2,
        Links(
            links["same"], links["similar"], {r["inbox"]: r["accounts"] for r in links["resets"]}
        ),
    )
    route = {s.account: (s.came_from, s.via) for s in steps}
    assert route[0] == (2, "same")
    assert route[1] == (0, "reset")
    assert route[3] == (2, "similar")
    assert 4 not in route


def test_fixing_the_inbox_cuts_the_path_to_the_bank():
    links = Links([[0, 2]], [[0, 2, 3]], {0: [1]})
    assert {s.account for s in reach(2, links.without({0}))} == {3}


def test_reach_handles_loops():
    assert {s.account for s in reach(0, Links([[0, 1]], [], {0: [1], 1: [0]}))} == {1}


def test_audit_result(checker):
    result = run_audit(parse_csv(CSV), checker)
    accounts = {a["name"]: a for a in result["accounts"]}
    assert accounts["Mail"]["breach"] == "found" and accounts["Mail"]["reused"]
    assert accounts["Safe"]["risk"] == 0
    assert result["plan"][0] == accounts["Mail"]["id"]
    assert accounts["Safe"]["id"] not in result["plan"]
    assert result["summary"]["leaked"] == 2


def test_result_and_report_never_contain_a_password(checker):
    result = run_audit(parse_csv(CSV), checker)
    output = json.dumps(result) + audit_report(result)
    for entry in parse_csv(CSV).entries:
        assert entry.password not in output


def test_failed_lookups_are_reported_not_hidden(checker, service):
    service.fail = True
    result = run_audit(parse_csv(CSV), checker)
    assert result["summary"]["breach_unknown"] == 5
    assert "were not checked" in audit_report(result)


def test_report_escapes_names():
    html = audit_report(run_audit(parse_csv("name,password\n<script>alert(1)</script>,abc")))
    assert "<script>" not in html


def test_strong_unique_password_has_no_risk():
    assert (
        account_risk(
            leaked=False, reused=False, similar=False, band="strong", reach=40, category="email"
        )
        == 0
    )


@pytest.mark.parametrize(
    ("name", "masked"),
    [
        ("maya@a.example", "m***@a.example"),
        ("maya", "m***"),
        ("", ""),
    ],
)
def test_mask_username(name, masked):
    assert mask_username(name) == masked


GOOD = Policy(
    min_length=15,
    composition_rules=False,
    expiry_days=0,
    blocklist=True,
    failed_attempt_limit=10,
    storage="argon2id",
)


def test_good_policy_passes_everything():
    assert evaluate(GOOD)["passed"] == 12


def test_shorter_passwords_are_fine_with_a_second_factor():
    def length_ok(policy):
        return next(f for f in evaluate(policy)["findings"] if f["id"] == "min_length")["passed"]

    assert not length_ok(Policy(min_length=8))
    assert length_ok(Policy(min_length=8, mfa_required=True))


def test_typical_old_policy_fails():
    result = evaluate(Policy(storage="md5"))
    failed = {f["id"] for f in result["findings"] if not f["passed"]}
    assert failed == {"min_length", "composition", "expiry", "blocklist", "rate_limit", "storage"}
    assert "&lt;Acme&gt;" in policy_report(result, "<Acme>")
