"""ADIDNSAudit — Active Directory-integrated DNS as an attack surface: zones that accept unauthenticated dynamic
updates, zones where every user may add records (wildcard / WPAD spoofing over LDAP), wildcard and WPAD records that
already exist and who owns them, host records that non-admin accounts can repoint, DnsUpdateProxy members (records
nobody owns), and principals that control the zones themselves.

Read-only LDAP over the DomainDnsZones, ForestDnsZones and legacy System partitions. With --server-config it also reads
the DNS server's own settings over the remote registry (global query block list, ServerLevelPluginDll)."""
from __future__ import annotations

import functools
import ipaddress
import socket
import struct
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from . import _ad as ad
from . import _core as core
from . import _ldap as L
from . import _rrp as rrp
from . import _sd as SD
from . import _smb as smb

DNS_TYPES = {0: "TOMBSTONE", 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV"}
DNS_PARAMS = r"SYSTEM\CurrentControlSet\Services\DNS\Parameters"
DEFAULT_BLOCKLIST = ["wpad", "isatap"]
ALLOW_UPDATE = {0: "none", 1: "non-secure and secure", 2: "secure only"}
SPECIAL = ("*", "wpad", "isatap")
WRITE_MASK = SD.GENERIC_ALL | SD.GENERIC_WRITE | SD.WRITE_DAC | SD.WRITE_OWNER | SD.WRITE_PROP
DNS_RECORD_ATTR = "e0fa1e69-9b45-11d0-afdd-00c04fd930c9"


def parse_props(values) -> dict:
    """dNSProperty values (MS-DNSP 2.3.2.1) -> {id: data bytes}."""
    out = {}
    for v in values:
        if len(v) < 20:
            continue
        ln, _, _, _, pid = struct.unpack_from("<IIIII", v, 0)
        out[pid] = bytes(v[20:20 + ln])
    return out


def parse_record(v: bytes) -> tuple[str, str]:
    """dnsRecord (MS-DNSP 2.3.2.2) -> (type name, data as text)."""
    if len(v) < 24:
        return "?", ""
    ln, t = struct.unpack_from("<HH", v, 0)
    data = v[24:24 + ln]
    name = DNS_TYPES.get(t, "TYPE%d" % t)
    try:
        if t == 1 and len(data) >= 4:
            return name, str(ipaddress.IPv4Address(data[:4]))
        if t == 28 and len(data) >= 16:
            return name, str(ipaddress.IPv6Address(data[:16]))
        if t in (2, 5, 12):
            return name, count_name(data)
        if t == 33 and len(data) >= 6:
            pri, weight, port = struct.unpack_from(">HHH", data, 0)
            return name, "%d %d %d %s" % (pri, weight, port, count_name(data[6:]))
        if t == 16 and data:
            return name, data[1:1 + data[0]].decode("utf-8", "replace")
    except (ValueError, IndexError, struct.error):
        pass
    return name, data.hex()


ALIVE_PORTS = (445, 135, 80, 443, 22, 3389)


def host_alive(ip: str, timeout: float) -> bool:
    """True when any common port connects or is actively refused (a RST means something answers at that address)."""
    for port in ALIVE_PORTS:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            return True
        except OSError:
            continue
    return False


def count_name(b: bytes) -> str:
    """DNS_COUNT_NAME: total length, label count, then length-prefixed labels."""
    if len(b) < 2:
        return ""
    labels, p = [], 2
    for _ in range(b[1]):
        if p >= len(b):
            break
        n = b[p]
        labels.append(b[p + 1:p + 1 + n].decode("utf-8", "replace"))
        p += 1 + n
    return ".".join(labels)


class Audit:
    def __init__(self, host, c, d: ad.Domain, args) -> None:
        self.a_records: list = []
        self.host, self.c, self.d, self.args = host, c, d, args
        self.rows: list[dict] = []
        self.findings: list[core.Finding] = []
        self.principals: dict = {}
        self.dns_admins = ""
        self.names: dict = {}

    def find(self, check, title, sev, detail, fix, ev=None):
        self.findings.append(core.Finding(self.host, 389, check, title, sev, detail, ev or {}, fix))

    def principal(self, sid: str) -> tuple[str, str]:
        """SID -> (display name, kind: user | computer | group | builtin)."""
        if sid in self.principals:
            return self.principals[sid]
        name, kind = SD.sid_name(sid, self.d.sid, self.names), "builtin"
        if sid.startswith(self.d.sid + "-"):
            try:
                r = self.c.search(self.d.base, "(objectSid=%s)" % sid, ["objectClass", "sAMAccountName"], page_size=0)
                if r:
                    cls = [x.lower() for x in r[0].all("objectClass")]
                    kind = "computer" if "computer" in cls else "group" if "group" in cls else "user"
                    name = r[0].get("sAMAccountName") or name
            except L.LDAPError:
                pass
        self.principals[sid] = (name, kind)
        return name, kind

    def trusted(self, sid: str) -> bool:
        return SD.is_privileged(sid, self.d.sid) or sid == self.dns_admins or sid in ("S-1-5-10", "S-1-3-0")

    def risky(self, sid: str) -> bool:
        """A principal that should not be able to change DNS data: broad groups and ordinary users / groups (not computers)."""
        if self.trusted(sid):
            return False
        if SD.is_broad(sid) or sid.endswith(("-513", "-515")):
            return True
        return self.principal(sid)[1] in ("user", "group")

    def run(self) -> None:
        try:
            g = ad.group_dn(self.c, self.d, "DnsAdmins")
            r = self.c.search(g, "(objectClass=*)", ["objectSid"], L.BASE, 0) if g else []
            self.dns_admins = L.sid_to_str(r[0].bytes("objectSid")) if r else ""
        except L.LDAPError:
            pass
        roots = [("DomainDnsZones", "CN=MicrosoftDNS,DC=DomainDnsZones," + self.d.base),
                 ("ForestDnsZones", "CN=MicrosoftDNS,DC=ForestDnsZones," + root_of(self.d)),
                 ("legacy (System)", "CN=MicrosoftDNS,CN=System," + self.d.base)]
        zones = []
        for scope, base in roots:
            try:
                for z in self.c.search(base, "(objectClass=dnsZone)", ["name", "dNSProperty", "nTSecurityDescriptor", "whenCreated"],
                                       L.ONELEVEL, sd_flags=0x5):
                    zones.append((scope, z))
            except L.LDAPError as e:
                core.debug("%s: %s" % (base, e))
        seen = set()
        for scope, z in zones:
            name = z.get("name") or z.dn.split(",")[0][3:]
            if name.lower() in seen or name in ("RootDNSServers", "..TrustAnchors") or name.lower().endswith(".in-addr.arpa") and \
                    self.args.skip_reverse:
                continue
            seen.add(name.lower())
            self.zone(scope, name, z)
        self.update_proxy()
        if self.args.dangling:
            self.dangling()
        if getattr(self.args, "server_config", False):
            self.server_config()

    # -- DNS server settings over the remote registry --------------------------------------------------------------
    def server_config(self) -> None:
        row = {"host": self.host, "kind": "server", "name": self.host, "scope": "registry", "updates": "", "records": "", "detail": ""}
        self.rows.append(row)
        cr = L.creds_from_args(self.args)
        try:
            c = smb.SMB2(self.host, 445, self.args.timeout)
            c.negotiate((0x0202, 0x0210, 0x0300, 0x0302, 0x0311))
            c.login(cr.user, cr.password, cr.domain, cr.nthash)
            c.enable_signing()
            reg = rrp.Registry(c)
        except (OSError, ConnectionError, ValueError, struct.error, smb.SMBError, rrp.rpc.RPCError, rrp.RegError) as e:
            row["detail"] = "remote registry: %s (usually needs an administrator)" % e
            return
        try:
            cfg = {"enabled": reg.get(DNS_PARAMS, "EnableGlobalQueryBlockList"), "list": reg.get(DNS_PARAMS, "GlobalQueryBlockList"),
                   "plugin": reg.get(DNS_PARAMS, "ServerLevelPluginDll")}
        except (OSError, ConnectionError, ValueError, struct.error, smb.SMBError, rrp.rpc.RPCError, rrp.RegError) as e:
            row["detail"] = "remote registry: %s (usually needs an administrator)" % e
            return
        finally:
            try:
                reg.close()
                c.close()
            except Exception:
                pass
        self.server_findings(cfg, row)

    def server_findings(self, cfg: dict, row: dict) -> None:
        enabled = cfg.get("enabled")
        blocked = cfg.get("list")
        if isinstance(blocked, str):
            blocked = [x for x in blocked.replace(",", " ").split() if x]
        effective = DEFAULT_BLOCKLIST if blocked is None else [x.lower() for x in blocked]
        plugin = cfg.get("plugin")
        row["detail"] = "block list %s: %s; ServerLevelPluginDll: %s" % (
            "off" if enabled == 0 else "on", ", ".join(effective) or "(empty)", plugin or "not set")
        if plugin:
            self.find("adidns-server-plugin-dll", "DNS server loads a plugin DLL: %s" % plugin, "critical",
                      "ServerLevelPluginDll is set to %s on %s. The DNS service (SYSTEM on a DC) loads this DLL at start — the "
                      "documented DnsAdmins-to-domain-admin path and a known persistence. Legitimate products almost never use it."
                      % (plugin, self.host),
                      "Confirm who set it (event 541 / registry audit); remove the value, restart DNS, and investigate the DLL.",
                      {"dll": plugin})
        if enabled == 0:
            self.find("adidns-blocklist-disabled", "DNS global query block list is disabled", "high",
                      "EnableGlobalQueryBlockList = 0 on %s: names such as wpad and isatap resolve from any record that exists, so a "
                      "record added by any user (or a dynamic update) hijacks proxy auto-discovery for the domain." % self.host,
                      "dnscmd /config /enableglobalqueryblocklist 1, and keep wpad / isatap on the list.", {"blocklist": effective})
        else:
            missing = [n for n in DEFAULT_BLOCKLIST if n not in effective]
            if missing:
                self.find("adidns-blocklist-incomplete", "DNS global query block list lacks %s" % ", ".join(missing), "medium",
                          "The block list on %s is %s: %s %s no longer blocked, so a wpad record added by a user or a dynamic "
                          "update is answered to every client looking for a proxy configuration." % (
                              self.host, ", ".join(effective) or "empty", " and ".join(missing), "is" if len(missing) == 1 else "are"),
                          "dnscmd /config /globalqueryblocklist wpad isatap (plus any names you add on purpose).",
                          {"blocklist": effective, "missing": missing})

    def dangling(self) -> None:
        """--dangling: A records whose name matches no computer account and whose address answers on no common port."""
        try:
            comps = self.c.search(self.d.base, "(objectCategory=computer)", ["sAMAccountName", "dNSHostName"])
        except L.LDAPError as e:
            core.debug("computers: %s" % e)
            return
        known = set()
        for e in comps:
            known.add(e.get("sAMAccountName").rstrip("$").lower())
            if e.get("dNSHostName"):
                known.add(e.get("dNSHostName").lower())
        cand = []
        for zone, n, ip in self.a_records:
            fq = ("%s.%s" % (n, zone)).lower() if n != "@" else zone.lower()
            if n.lower() in known or fq in known or n.startswith("_") or n == "@" or n.lower() in SPECIAL or "DnsZones" in n:
                continue
            cand.append((zone, n, ip))
        cand = cand[:self.args.max_dangling]
        if not cand:
            return
        with ThreadPoolExecutor(max_workers=32) as ex:
            alive = dict(zip(cand, ex.map(lambda c: host_alive(c[2], self.args.alive_timeout), cand)))
        dead = [c for c in cand if not alive[c]]
        for zone, n, ip in dead:
            self.rows.append({"host": self.host, "domain": self.d.dns, "kind": "dangling record", "name": "%s.%s" % (n, zone),
                              "scope": "", "updates": "", "records": 1, "detail": "A %s: no computer account, no answer on %s" % (
                                  ip, ",".join(str(p) for p in ALIVE_PORTS))})
        if dead:
            self.find("adidns-dangling", "%d DNS record(s) point to addresses where nothing answers" % len(dead), "low",
                      "These A records match no computer account and their address answered on none of %s: %s. Whoever gets one of "
                      "these addresses next (DHCP, a rogue host on the segment) receives the traffic and the authentication "
                      "attempts meant for that name." % (", ".join(str(p) for p in ALIVE_PORTS),
                                                        "; ".join("%s.%s -> %s" % (n, z, ip) for z, n, ip in dead[:20])),
                      "Delete stale records (enable scavenging on the zones) and keep records of decommissioned servers out of DNS.",
                      {"records": ["%s.%s %s" % (n, z, ip) for z, n, ip in dead]})

    def zone(self, scope: str, name: str, z) -> None:
        props = parse_props(z.raw("dNSProperty"))
        upd = props.get(2, b"\x00")[:1]
        mode = ALLOW_UPDATE.get(upd[0] if upd else 0, "?")
        creators, controllers = [], []
        raw = z.bytes("nTSecurityDescriptor")
        if raw:
            try:
                sd = SD.parse(raw)
                if sd.owner and self.risky(sd.owner):
                    controllers.append("%s (owner)" % self.principal(sd.owner)[0])
                for a in sd.dacl or []:
                    if not a.allow or a.inherit_only or self.trusted(a.sid):
                        continue
                    if a.mask & (SD.GENERIC_ALL | SD.WRITE_DAC | SD.WRITE_OWNER) or (a.mask & SD.WRITE_PROP and not a.object_type):
                        if self.risky(a.sid):
                            controllers.append(self.principal(a.sid)[0])
                    elif a.mask & SD.CREATE_CHILD and (not a.object_type or a.object_type == "e0fa1e8c-9b45-11d0-afdd-00c04fd930c9"):
                        if self.risky(a.sid) or SD.is_broad(a.sid):
                            creators.append(self.principal(a.sid)[0])
            except ValueError:
                pass
        nodes = self.nodes(z.dn)
        if not name.lower().endswith(".arpa") and not name.startswith("_msdcs"):
            for n, (recs, _, _) in nodes.items():
                for r in recs:
                    if r.startswith("A "):
                        self.a_records.append((name, n, r[2:].strip()))
        special = {n: recs for n, (recs, _, _) in nodes.items() if n.lower() in SPECIAL}
        self.rows.append({"host": self.host, "domain": self.d.dns, "kind": "zone", "name": name, "scope": scope, "updates": mode,
                          "records": len(nodes), "detail": "; ".join("%s -> %s" % (n, ", ".join(r)) for n, r in special.items()) or "",
                          "record_creators": sorted(set(creators))})
        if mode == "non-secure and secure":
            self.find("adidns-insecure-updates", "Zone %s accepts non-secure dynamic updates" % name, "high",
                      "Any host on the network, without credentials, can register or overwrite records in %s (%s) with a plain DNS "
                      "UPDATE: hijack names of servers, add WPAD or wildcard records, and catch the traffic." % (name, scope),
                      "Set dynamic updates to 'Secure only' on the zone.", {"zone": name, "scope": scope})
        if controllers:
            self.find("adidns-zone-control", "Non-admin principals control zone %s" % name, "high",
                      "%s can change the zone object itself (switch it to non-secure updates, change its ACL, delete it)." %
                      ", ".join(sorted(set(controllers))), "Restrict zone permissions to DnsAdmins and Domain Admins.",
                      {"zone": name, "principals": sorted(set(controllers))})
        if creators and not name.startswith("_msdcs"):
            missing = [s for s in ("*", "wpad") if s not in {n.lower() for n in nodes}]
            if missing:
                self.find("adidns-user-records", "Any user can add records to zone %s" % name, "medium",
                          "%s may create records in %s over LDAP (the default), and %s. A user who adds a wildcard record "
                          "receives every lookup for a name that does not exist — the names LLMNR / NBT-NS spoofing would "
                          "otherwise catch — for NTLM relay or capture; Windows DNS blocks wpad and isatap only while the "
                          "global query block list is intact." % (", ".join(sorted(set(creators))), name,
                                                                  " and ".join("no '%s' record exists yet" % m for m in missing)),
                          "Pre-create a harmless wildcard (e.g. a TXT record) and wpad record owned by admins, or remove "
                          "CreateChild for Authenticated Users on the zone if dynamic registration is not needed there.",
                          {"zone": name, "creators": sorted(set(creators)), "unclaimed": missing})
        for n, (recs, owner, writers) in nodes.items():
            if n.lower() in SPECIAL:
                risky = ([self.principal(owner)[0] + " (owner)"] if owner and self.risky(owner) else []) + writers
                if risky:
                    self.find("adidns-special-record-user", "'%s' record in %s created or writable by a non-admin" % (n, name), "high",
                              "%s.%s -> %s, controlled by %s. A wildcard or WPAD record owned by an ordinary account is what an "
                              "ADIDNS spoofing attack leaves behind (or an admin task done with the wrong account)." % (
                                  n, name, ", ".join(recs) or "(no data)", ", ".join(risky)),
                              "Check who created it and why; delete it or take ownership and remove the write access.",
                              {"zone": name, "record": n, "data": recs, "principals": risky})
                elif n == "*":
                    self.find("adidns-wildcard", "Wildcard record in zone %s" % name, "low",
                              "*.%s -> %s: every name that does not exist in the zone resolves there." % (name, ", ".join(recs)),
                              "Keep it only if it is intended (e.g. a TXT placeholder against ADIDNS spoofing).",
                              {"zone": name, "data": recs})
        hijack = [(n, recs, ([self.principal(owner)[0] + " (owner)"] if owner and self.risky(owner) else []) + writers)
                  for n, (recs, owner, writers) in nodes.items() if n.lower() not in SPECIAL]
        hijack = [h for h in hijack if h[2]]
        if hijack:
            self.find("adidns-record-hijack", "%d record(s) in %s can be changed by non-admin accounts" % (len(hijack), name), "medium",
                      "Their owner or ACL lets ordinary accounts repoint them (traffic to that name then goes wherever they "
                      "choose): %s." % "; ".join("%s -> %s by %s" % (n, ", ".join(r), ", ".join(w)) for n, r, w in hijack[:15]),
                      "Take ownership with an admin account and remove the extra write permissions.",
                      {"zone": name, "records": {n: w for n, _, w in hijack[:100]}})

    def nodes(self, zone_dn: str) -> dict:
        """name -> ([record text], owner SID, [risky writers])"""
        out = {}
        attrs = ["name", "dnsRecord", "dNSTombstoned"] + ([] if self.args.no_record_acl else ["nTSecurityDescriptor"])
        try:
            ents = self.c.search(zone_dn, "(objectClass=dnsNode)", attrs, L.ONELEVEL, sd_flags=None if self.args.no_record_acl else 0x5)
        except L.LDAPError as e:
            core.debug("%s: %s" % (zone_dn, e))
            return out
        for e in ents:
            if e.get("dNSTombstoned").upper() == "TRUE":
                continue
            n = e.get("name") or e.dn.split(",")[0][3:]
            recs = ["%s %s" % parse_record(v) for v in e.raw("dnsRecord")]
            recs = [r for r in recs if not r.startswith("TOMBSTONE")]
            owner, writers = "", []
            raw = b"" if self.args.no_record_acl else e.bytes("nTSecurityDescriptor")
            if raw:
                try:
                    sd = SD.parse(raw)
                    owner = sd.owner
                    for a in sd.dacl or []:
                        if a.allow and not a.inherit_only and not a.inherited and a.mask & WRITE_MASK and \
                                (not a.object_type or a.object_type == DNS_RECORD_ATTR or a.mask & ~SD.WRITE_PROP & WRITE_MASK) and \
                                self.risky(a.sid):
                            writers.append(self.principal(a.sid)[0])
                except ValueError:
                    pass
            out[n] = (recs, owner, sorted(set(writers)))
        return out

    def update_proxy(self) -> None:
        try:
            g = ad.group_dn(self.c, self.d, "DnsUpdateProxy")
            mem = ad.members(self.c, self.d, g, ["sAMAccountName"]) if g else []
        except L.LDAPError:
            return
        names = [m.get("sAMAccountName") for m in mem]
        self.rows.append({"host": self.host, "domain": self.d.dns, "kind": "group", "name": "DnsUpdateProxy",
                          "detail": ", ".join(names) or "(empty)", "members": names})
        if names:
            self.find("adidns-dnsupdateproxy", "DnsUpdateProxy has %d member(s)" % len(names), "medium",
                      "Records registered by members of DnsUpdateProxy (%s, usually DHCP servers registering for clients) get no "
                      "owner, so any authenticated user can take them over and repoint the name (DHCP DNS spoofing / DDSpoof)." %
                      ", ".join(names),
                      "Remove the DHCP servers from DnsUpdateProxy and configure dedicated DNS dynamic-update credentials on "
                      "the DHCP service instead.", {"members": names})


def root_of(d: ad.Domain) -> str:
    """Forest root naming context (for ForestDnsZones), from rootDSE when known."""
    root = d.root.get("rootDomainNamingContext") if d.root is not None else ""
    return root or d.base


def audit(host: str, args):
    try:
        c, d = ad.open_domain(host, args)
    except (OSError, L.LDAPError, ValueError, IndexError, ConnectionError) as e:
        core.debug("%s: %s" % (host, e))
        return None
    a = Audit(host, c, d, args)
    try:
        a.run()
    except (L.LDAPError, socket.error) as e:
        core.debug("%s: %s" % (host, e))
    finally:
        c.close()
    return a.rows, a.findings


async def run(args) -> int:
    if not args.user:
        core.info("adidnsaudit: an account is needed (-u / -p or -H)", False)
        return 2
    targets = core.build_targets(args, services=("ldap",), ports=(389,))
    hosts = list(dict.fromkeys(t.host for t in targets))[:1]
    report = core.Report("adidnsaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), 1, args.rate, False, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    if not any(res):
        core.info("adidnsaudit: could not bind to LDAP on %s — use --debug" % ", ".join(hosts), False)
        return 1
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("kind", "KIND"), ("name", "NAME"), ("scope", "SCOPE"), ("updates", "DYNAMIC UPDATES"), ("records", "RECORDS"),
           ("detail", "DETAIL")]


def parser():
    p = core.base_parser("adidnsaudit", "AD-integrated DNS: insecure dynamic updates, who can add records (wildcard / WPAD "
                         "spoofing), existing wildcard / WPAD records and their owners, hijackable records, DnsUpdateProxy.",
                         __version__, epilog="examples:\n  adidnsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                             "  adidnsaudit 10.0.0.10 -u alice -p 'Summer2026!' -d CORP --no-record-acl -o dns.json")
    ad.add_auth_args(p)
    g = p.add_argument_group("options")
    g.add_argument("--no-record-acl", action="store_true", help="do not read the ACL of every record (faster on very large zones)")
    g.add_argument("--skip-reverse", action="store_true", help="skip *.in-addr.arpa zones")
    g.add_argument("--dangling", action="store_true", help="active: TCP-probe the address of every A record that matches no computer "
                   "account, and report the ones where nothing answers")
    g.add_argument("--max-dangling", type=int, default=500, help="most records probed with --dangling (default %(default)s)")
    g.add_argument("--alive-timeout", type=float, default=1.0, help="connect timeout per port with --dangling (default %(default)s s)")
    g.add_argument("--server-config", action="store_true", help="read the DNS server's global query block list and ServerLevelPluginDll "
                   "over the remote registry (needs remote-registry access, usually an administrator)")
    p.set_defaults(timeout=15.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
