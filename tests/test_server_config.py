"""--server-config: the DNS server's global query block list and ServerLevelPluginDll from the remote registry."""
import argparse

from test_adidnsaudit import claimed, run, zone

from adidnsaudit import _rrp as rrp
from adidnsaudit import cli


def audit_obj():
    a = cli.Audit("10.0.0.10", None, argparse.Namespace(sid="S-1-5-21-1-2-3", base="DC=corp,DC=local"), argparse.Namespace())
    return a


def checks(cfg):
    a, row = audit_obj(), {}
    a.server_findings(cfg, row)
    return {f.check: f for f in a.findings}, row


def test_default_settings_are_clean():
    f, row = checks({"enabled": None, "list": None, "plugin": None})
    assert f == {} and row["detail"] == "block list on: wpad, isatap; ServerLevelPluginDll: not set"


def test_plugin_dll_is_critical():
    f, row = checks({"enabled": 1, "list": ["wpad", "isatap"], "plugin": "\\\\evil\\share\\x.dll"})
    assert set(f) == {"adidns-server-plugin-dll"} and f["adidns-server-plugin-dll"].severity == "critical"
    assert "x.dll" in row["detail"]


def test_blocklist_disabled_and_incomplete():
    f, _ = checks({"enabled": 0, "list": ["wpad", "isatap"], "plugin": ""})
    assert set(f) == {"adidns-blocklist-disabled"} and f["adidns-blocklist-disabled"].severity == "high"
    f, row = checks({"enabled": 1, "list": ["isatap", "contoso-test"], "plugin": None})
    assert set(f) == {"adidns-blocklist-incomplete"} and f["adidns-blocklist-incomplete"].evidence["missing"] == ["wpad"]
    f, _ = checks({"enabled": None, "list": [], "plugin": None})
    assert f["adidns-blocklist-incomplete"].evidence["missing"] == ["wpad", "isatap"]
    f, _ = checks({"enabled": 1, "list": "WPAD, ISATAP", "plugin": None})
    assert f == {}


def test_registry_refused_leaves_a_row(monkeypatch):
    class Refused:
        def __init__(self, *a, **k):
            raise rrp.RegError(5, "OpenKey")

    class FakeSMB:
        def __init__(self, *a, **k):
            pass

        def negotiate(self, *a):
            pass

        def login(self, *a):
            pass

        def enable_signing(self):
            pass

        def close(self):
            pass
    monkeypatch.setattr(cli.smb, "SMB2", FakeSMB)
    monkeypatch.setattr(cli.rrp, "Registry", Refused)
    rows, by = run(monkeypatch, [zone("corp.local")] + claimed("corp.local"), server_config=True)
    srv = [r for r in rows if r["kind"] == "server"]
    assert len(srv) == 1 and "access denied" in srv[0]["detail"] and "administrator" in srv[0]["detail"]
    assert not any(k.startswith(("adidns-server", "adidns-blocklist")) for k in by)


def test_registry_values_read(monkeypatch):
    values = {"EnableGlobalQueryBlockList": 1, "GlobalQueryBlockList": ["isatap"], "ServerLevelPluginDll": None}

    class Reg:
        def __init__(self, c):
            pass

        def get(self, path, name, default=None):
            assert path == cli.DNS_PARAMS
            return values[name]

        def close(self):
            pass

    class FakeSMB:
        def __init__(self, *a, **k):
            pass

        negotiate = login = lambda self, *a: None

        def enable_signing(self):
            pass

        def close(self):
            pass
    monkeypatch.setattr(cli.smb, "SMB2", FakeSMB)
    monkeypatch.setattr(cli.rrp, "Registry", Reg)
    rows, by = run(monkeypatch, [zone("corp.local")] + claimed("corp.local"), server_config=True)
    assert "adidns-blocklist-incomplete" in by and [r for r in rows if r["kind"] == "server"][0]["detail"].startswith("block list on: isatap")
