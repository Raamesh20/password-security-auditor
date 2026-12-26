import pytest

from pwaudit import vault
from pwaudit.categories import categorise
from pwaudit.similarity import base_form, same_groups, similar_groups, within_edits
from pwaudit.vault import Entry, VaultError, host_of, parse_csv


@pytest.mark.parametrize(
    "header",
    [
        "name,url,username,password,note",
        "url,username,password,httpRealm",
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password",
        "url,username,password,totp,extra,name,grouping,fav",
        "Title,URL,Username,Password,Notes,OTPAuth",
        "Account,Login Name,Password,Web Site,Comments",
    ],
)
def test_common_export_formats(header):
    values = {
        "password": "s3cret",
        "login_password": "s3cret",
        "username": "maya",
        "login_username": "maya",
        "login name": "maya",
        "url": "https://www.a.example/x",
        "login_uri": "https://www.a.example/x",
        "web site": "https://www.a.example/x",
    }
    row = ",".join(values.get(name.lower(), "") for name in header.split(","))
    entry = parse_csv(f"\ufeff{header}\r\n{row}\r\n").entries[0]
    assert (entry.host, entry.username, entry.password) == ("a.example", "maya", "s3cret")


def test_quotes_commas_and_spaces_in_passwords_survive():
    entry = parse_csv('name,password\nA," a,""b"" "\n').entries[0]
    assert entry.password == ' a,"b" '


def test_rows_without_passwords_are_counted():
    result = parse_csv("name,password\nnote,\nA,x\n\n")
    assert (len(result.entries), result.skipped) == (1, 1)


@pytest.mark.parametrize("text", ["", "a,b\n1,2", "name,password\n", "name,password\nA,"])
def test_bad_files_are_refused(text):
    with pytest.raises(VaultError):
        parse_csv(text)


def test_too_many_accounts(monkeypatch):
    monkeypatch.setattr(vault, "MAX_ENTRIES", 2)
    with pytest.raises(VaultError):
        parse_csv("name,password\n" + "a,b\n" * 3)


def test_password_is_hidden_from_repr():
    assert "s3cret" not in repr(Entry(0, "A", "a", "u", "s3cret"))


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://www.a.example/login?x=1", "a.example"),
        ("a.example", "a.example"),
        ("http://[bad", ""),
        ("", ""),
    ],
)
def test_host_of(url, host):
    assert host_of(url) == host


def test_base_form_removes_what_people_change():
    assert base_form("P@ssw0rd123!") == base_form("password") == "password"
    assert base_form("hunter2-shopnest", ["shopnest"]) == "hunter"


def test_within_edits():
    assert within_edits("kitten12", "kitten3")
    assert not within_edits("kitten12", "sitting12")


def entries(*passwords):
    return [Entry(i, f"Site {i}", f"s{i}.example", "u", p) for i, p in enumerate(passwords)]


def test_grouping():
    items = entries("Sunflower22", "Sunflower22", "sunfl0wer!", "Zq8#kd02mVx!")
    assert same_groups(items) == [[0, 1]]
    assert similar_groups(items) == [[0, 1, 2]]


def test_random_passwords_are_not_called_similar():
    from pwaudit.generator import generate_password

    assert similar_groups(entries(*(generate_password(14)[0] for _ in range(150)))) == []


@pytest.mark.parametrize(
    ("host", "category"),
    [
        ("mail.google.com", "email"),
        ("netflix.com", "other"),
        ("x.com", "social"),
        ("maybank2u.com.my", "money"),
        ("github.com", "work"),
        ("shopee.com.my", "shopping"),
    ],
)
def test_categories(host, category):
    assert categorise(Entry(0, "n", host, "u", "p")) == category
