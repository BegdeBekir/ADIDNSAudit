import argparse
import ipaddress
import struct

from fake_ldap import FakeDirectory, FakeEntry, sid_bytes

from adidnsaudit import _sd as SD
from adidnsaudit import cli

BASE = "DC=corp,DC=local"
DOM = "S-1-5-21-1-2-3"
ZROOT = "CN=MicrosoftDNS,DC=DomainDnsZones," + BASE
FROOT = "CN=MicrosoftDNS,DC=ForestDnsZones," + BASE
AU = "S-1-5-11"
HELPDESK = DOM + "-1107"
WS01 = DOM + "-1200"
DNSADMINS = DOM + "-1101"
CREATE_DNSNODE = "e0fa1e8c-9b45-11d0-afdd-00c04fd930c9"


def prop(pid, data):
    return struct.pack("<IIIII", len(data), 0, 0, 1, pid) + data + b"\x00"


def rec(t, data):
    return struct.pack("<HHBBHIIII", len(data), t, 5, 0xF0, 0, 1, 900, 0, 0) + data


def a(ip):
    return rec(1, ipaddress.IPv4Address(ip).packed)


def cname(name):
    labels = name.split(".")
    body = b"".join(bytes([len(x)]) + x.encode() for x in labels)
    return rec(5, bytes([len(body), len(labels)]) + body)


def zone_sd(extra=(), owner=DOM + "-512"):
    aces = [SD.Ace(0, 0, SD.GENERIC_ALL, DOM + "-512"), SD.Ace(0, 0, SD.GENERIC_ALL, DNSADMINS),
            SD.Ace(5, 0, SD.CREATE_CHILD, AU, CREATE_DNSNODE)] + list(extra)
    return SD.build(owner, aces)


def zone(name, update=2, sd=None, root=ZROOT):
    return FakeEntry("DC=%s,%s" % (name, root), objectClass=["top", "dnsZone"], name=name,
                     dNSProperty=[prop(1, struct.pack("<I", 1)), prop(2, bytes([update]))], nTSecurityDescriptor=sd or zone_sd())


def node(zname, name, records, owner=DOM + "-512", aces=(), root=ZROOT, tomb=False):
    kw = {"dNSTombstoned": "TRUE"} if tomb else {}
    return FakeEntry("DC=%s,DC=%s,%s" % (name, zname, root), objectClass=["top", "dnsNode"], name=name, dnsRecord=list(records),
                     nTSecurityDescriptor=SD.build(owner, [SD.Ace(0, 0, SD.GENERIC_ALL, DOM + "-512")] + list(aces)), **kw)


def principals():
    return [FakeEntry(BASE, objectClass=["top", "domain", "domainDNS"], objectSid=sid_bytes(DOM)),
            FakeEntry("CN=helpdesk,CN=Users," + BASE, objectClass=["top", "person", "user"], sAMAccountName="helpdesk",
                      objectSid=sid_bytes(HELPDESK)),
            FakeEntry("CN=WS01,CN=Computers," + BASE, objectClass=["top", "person", "user", "computer"], sAMAccountName="WS01$",
                      objectSid=sid_bytes(WS01)),
            FakeEntry("CN=DnsAdmins,CN=Users," + BASE, objectClass=["top", "group"], sAMAccountName="DnsAdmins",
                      objectSid=sid_bytes(DNSADMINS)),
            FakeEntry("CN=DnsUpdateProxy,CN=Users," + BASE, objectClass=["top", "group"], sAMAccountName="DnsUpdateProxy",
                      objectSid=sid_bytes(DOM + "-1102"))]


def run(monkeypatch, extra, **kw):
    d = FakeDirectory(principals() + list(extra))
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: d)
    args = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                              no_record_acl=False, skip_reverse=False, dangling=False, max_dangling=500, alive_timeout=0.3)
    args.__dict__.update(kw)
    rows, findings = cli.audit("10.0.0.10", args)
    by = {}
    for f in findings:
        by.setdefault(f.check, []).append(f)
    return rows, by


def claimed(zname, root=ZROOT):
    return [node(zname, "*", [rec(16, b"\x05block")], root=root), node(zname, "wpad", [a("127.0.0.1")], root=root)]


# -- parsers -----------------------------------------------------------------------------------------------------

def test_parse_records():
    assert cli.parse_record(a("10.1.2.3")) == ("A", "10.1.2.3")
    assert cli.parse_record(cname("web.corp.local")) == ("CNAME", "web.corp.local")
    assert cli.parse_record(rec(28, ipaddress.IPv6Address("fe80::1").packed)) == ("AAAA", "fe80::1")
    srv = struct.pack(">HHH", 0, 100, 389) + cname("dc1.corp.local")[24:]
    assert cli.parse_record(rec(33, srv)) == ("SRV", "0 100 389 dc1.corp.local")
    assert cli.parse_record(rec(16, b"\x02hi")) == ("TXT", "hi")
    assert cli.parse_record(b"short")[0] == "?"


def test_parse_props():
    p = cli.parse_props([prop(2, b"\x01"), prop(16, struct.pack("<I", 168)), b"bad"])
    assert p[2] == b"\x01" and struct.unpack("<I", p[16])[0] == 168


# -- zones -------------------------------------------------------------------------------------------------------

def test_default_zone_unclaimed_wildcard(monkeypatch):
    rows, by = run(monkeypatch, [zone("corp.local"), node("corp.local", "ws01", [a("10.0.0.5")], owner=WS01)])
    assert set(by) == {"adidns-user-records"}
    f = by["adidns-user-records"][0]
    assert f.evidence["unclaimed"] == ["*", "wpad"] and "Authenticated Users" in f.evidence["creators"]
    z = [r for r in rows if r["kind"] == "zone"][0]
    assert z["updates"] == "secure only" and z["records"] == 1


def test_claimed_zone_is_clean(monkeypatch):
    _, by = run(monkeypatch, [zone("corp.local")] + claimed("corp.local"))
    assert set(by) == {"adidns-wildcard"} and by["adidns-wildcard"][0].severity == "low"


def test_insecure_updates(monkeypatch):
    _, by = run(monkeypatch, [zone("legacy.corp.local", update=1)] + claimed("legacy.corp.local"))
    assert by["adidns-insecure-updates"][0].severity == "high"


def test_user_owned_wildcard(monkeypatch):
    _, by = run(monkeypatch, [zone("corp.local"), node("corp.local", "*", [a("10.0.0.66")], owner=HELPDESK),
                              node("corp.local", "wpad", [a("10.0.0.66")], aces=[SD.Ace(0, 0, SD.GENERIC_WRITE, AU)])])
    recs = {f.evidence["record"]: f for f in by["adidns-special-record-user"]}
    assert recs["*"].evidence["principals"] == ["helpdesk (owner)"] and recs["*"].evidence["data"] == ["A 10.0.0.66"]
    assert recs["wpad"].evidence["principals"] == ["Authenticated Users"]
    assert "adidns-user-records" not in by


def test_record_hijack_ignores_computers_and_admins(monkeypatch):
    nodes = [node("corp.local", "ws01", [a("10.0.0.5")], owner=WS01),
             node("corp.local", "printer01", [a("10.0.0.60")], owner=HELPDESK),
             node("corp.local", "app", [cname("web.corp.local")], aces=[SD.Ace(5, 0, SD.WRITE_PROP, DOM + "-513", cli.DNS_RECORD_ATTR)]),
             node("corp.local", "fs", [a("10.0.0.7")], owner=DNSADMINS),
             node("corp.local", "inh", [a("10.0.0.8")], aces=[SD.Ace(0, SD.INHERITED_ACE, SD.GENERIC_ALL, AU)]),
             node("corp.local", "gone", [rec(0, b"\x00" * 8)], owner=HELPDESK, tomb=True)]
    _, by = run(monkeypatch, [zone("corp.local")] + claimed("corp.local") + nodes)
    f = by["adidns-record-hijack"][0]
    assert set(f.evidence["records"]) == {"printer01", "app"}
    assert f.evidence["records"]["app"] == ["Domain Users"]


def test_no_record_acl(monkeypatch):
    _, by = run(monkeypatch, [zone("corp.local")] + claimed("corp.local") +
                [node("corp.local", "printer01", [a("10.0.0.60")], owner=HELPDESK)], no_record_acl=True)
    assert "adidns-record-hijack" not in by


def test_zone_control(monkeypatch):
    sd = zone_sd([SD.Ace(0, 0, SD.WRITE_DAC, HELPDESK)])
    _, by = run(monkeypatch, [zone("corp.local", sd=sd)] + claimed("corp.local"))
    assert by["adidns-zone-control"][0].evidence["principals"] == ["helpdesk"]
    _, by = run(monkeypatch, [zone("corp.local", sd=zone_sd(owner=HELPDESK))] + claimed("corp.local"))
    assert by["adidns-zone-control"][0].evidence["principals"] == ["helpdesk (owner)"]


def test_msdcs_and_forest_zone(monkeypatch):
    rows, by = run(monkeypatch, [zone("_msdcs.corp.local", root=FROOT), zone("corp.local")] + claimed("corp.local"))
    assert {r["name"]: r["scope"] for r in rows if r["kind"] == "zone"} == {"_msdcs.corp.local": "ForestDnsZones",
                                                                           "corp.local": "DomainDnsZones"}
    assert "adidns-user-records" not in by


def test_skip_reverse_and_roothints(monkeypatch):
    rows, _ = run(monkeypatch, [zone("RootDNSServers"), zone("0.10.in-addr.arpa")], skip_reverse=True)
    assert not [r for r in rows if r["kind"] == "zone"]


def test_dnsupdateproxy(monkeypatch):
    proxy = "CN=DnsUpdateProxy,CN=Users," + BASE
    dhcp = FakeEntry("CN=DHCP1,CN=Computers," + BASE, objectClass=["top", "user", "computer"], sAMAccountName="DHCP1$",
                     memberOf=proxy, objectSid=sid_bytes(DOM + "-1300"))
    d = principals()
    for e in d:
        if e.dn == proxy:
            e.attrs["member"] = [dhcp.dn.encode()]
    monkeypatch.setattr(cli.L, "connect", lambda *a, **k: FakeDirectory(d + [dhcp]))
    args = argparse.Namespace(user="alice", password="x", domain="CORP", hashes=None, ldaps=False, ldap_port=0, timeout=2,
                              no_record_acl=False, skip_reverse=False, dangling=False, max_dangling=500, alive_timeout=0.3)
    rows, findings = cli.audit("10.0.0.10", args)
    f = [x for x in findings if x.check == "adidns-dnsupdateproxy"][0]
    assert f.evidence["members"] == ["DHCP1$"] and f.severity == "medium"


def test_needs_account():
    assert cli.main(["10.0.0.10"]) == 2


# --- final pass: dangling records ----------------------------------------------------------------------------------------
def test_dangling_records(monkeypatch):
    import socket as _socket
    srv = _socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    monkeypatch.setattr(cli, "ALIVE_PORTS", (srv.getsockname()[1],))
    extra = [zone("corp.local"), node("corp.local", "ws01", [a("10.0.0.21")]), node("corp.local", "oldfs", [a("192.0.2.77")]),
             node("corp.local", "live", [a("127.0.0.1")]), node("corp.local", "_ldap._tcp", [a("192.0.2.78")])]
    try:
        rows, by = run(monkeypatch, extra, dangling=True)
    finally:
        srv.close()
    f = by["adidns-dangling"][0]
    assert f.evidence["records"] == ["oldfs.corp.local 192.0.2.77"]
    assert [r["name"] for r in rows if r["kind"] == "dangling record"] == ["oldfs.corp.local"]
    _, by = run(monkeypatch, extra)
    assert "adidns-dangling" not in by
