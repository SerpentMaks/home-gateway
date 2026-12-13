import hashlib
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gateway import build, install


def fixture(host, scheme="hy2"):
    return scheme + "://" + "fixture" + "@" + host


class Gateway(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.site = dict(build.read(build.ROOT/"config/example.json"),address="10.21.7.105",
                         router="10.21.7.101",interface="enx001122334455",hostname="lab-2")
        self.mods = build.render(self.site,self.d)
        self.parser = self.mods["panel/scripts/vpn-pilot-select.py"]
        self.ob = self.parser["build_outbound"](fixture("node.example.net", "hy2"))
        self.policy,self.core,self.dns,self.gateway = build.configure(self.mods,self.ob)
        self.editor = self.mods["panel/domain_editor.py"]

    def test_scoped_clients(self):
        clients = self.gateway["clients"]
        self.assertEqual(len(clients),98)
        self.assertNotIn(self.site["router"],clients)
        self.assertNotIn(self.site["address"],clients)
        central = self.mods["central.py"]
        rules = central["render"](self.gateway)
        self.assertIn("snat to "+self.site["address"],rules)
        self.assertIn("198.18.0.0/16 jump selected",rules)
        self.assertIn("policy drop",rules)
        self.assertIn("enx001122334455",rules)
        self.assertRaises(RuntimeError,central["render"],dict(self.gateway,clients=["10.21.7.1"]))
        self.assertRaises(ValueError,central["render"],dict(self.gateway,vpn_networks=["0.0.0.0/0"]))

    def test_reject_bad_config(self):
        for k,v in [("interface","eth0; id"),("hostname","a\nb"),("router","10.1.1.1"),
                    ("address",self.site["router"]),("tv","10.21.7.105"),("first",True),
                    ("last",255),("first",200),("password","no"),("interface","lo")]:
            with self.subTest(field=k):
                self.assertRaises(RuntimeError,build.settings,dict(self.site,**{k:v}))

    def test_consistency(self):
        self.editor["consistent"](self.policy,self.core,self.dns)
        self.assertIn(b"cache-size=0",self.dns)
        self.assertIn(b"server=127.0.0.1#19554",self.dns)
        self.assertNotIn(b"googlevideo.com",self.dns)
        self.assertNotIn(b"discord.com",self.dns)
        self.assertIn(b"server=/chatgpt.com/",self.dns)
        self.assertRaises(RuntimeError,self.editor["consistent"],self.policy,self.core,self.dns.replace(b"chatgpt.com",b"mistake.test"))
        self.assertIn("CAP_NET_BIND_SERVICE",(self.d/install.UNITS[0]).read_text())
        self.assertEqual(self.core["inbounds"][1]["settings"]["allowedNetwork"],"tcp,udp")

    def test_isolated_groups_and_importer(self):
        orig = sys.path[:]
        self.addCleanup(lambda: sys.path.__setitem__(slice(None),orig))
        sw = runpy.run_path(str(self.d/(install.SCRIPT+"switch-node.py")))
        v = sw["load_importer"]().build_outbound(fixture("other.example.net:443?security=tls", "vless"))
        new = sw["candidate"](self.core,v,"meta",self.policy)
        self.assertIn("domain:whatsapp.net",new["routing"]["rules"][1]["domain"])
        self.assertNotIn("domain:claude.ai",new["routing"]["rules"][1]["domain"])
        new = sw["candidate"](new,v,"default",self.policy)
        self.assertEqual(new["outbounds"][-1]["tag"],"ai-vpn")
        self.assertEqual(new["outbounds"][-1]["settings"],self.ob["settings"])
        self.assertRaises(self.parser["Unsupported"],self.parser["build_outbound"],fixture("node.example.net?insecure=1", "hy2"))
        self.assertRaises(RuntimeError,build.configure,self.mods,self.parser["build_outbound"](fixture("cdn.instagram.com", "hy2")))

    def test_zapret(self):
        z = self.mods[install.ZAP]
        self.assertEqual(z["POOL"],set(self.gateway["clients"]))
        self.assertIn("--lua-desync=multidisorder:pos=1,midsld",z["arguments"]("all"))
        self.assertIn("discord-hosts.txt",z["local_files"]())
        self.assertIn("ct status snat",z["nft_text"](self.gateway["clients"],"all"))
        self.assertRaises(RuntimeError,z["nft_text"],["10.21.7.90"],"all")
        self.assertRaises(RuntimeError,z["youtube_set"],"tv")

    def test_adblock_exceptions(self):
        ad = runpy.run_path(str(self.d/install.AD))
        blocked = ad["filter_domains"]({"tracker.example","a.youtube.com","chatgpt.com","tracker.chatgpt.com"},{"youtube.com","chatgpt.com"})
        self.assertEqual(blocked,["tracker.example"])
        self.assertRaises(RuntimeError,self.editor["check_new_domain"],"example.com",self.policy,self.core,ad)

    def test_components_share_one_policy(self):
        from types import SimpleNamespace
        files = [self.d/name for name in ("config.json","dnsmasq.conf","gateway.json","xray.json")]
        for path,obj in zip(files,[self.policy,self.dns,self.gateway,self.core]):
            path.write_bytes(obj if isinstance(obj,bytes) else json.dumps(obj).encode())
        ad = runpy.run_path(str(self.d/install.AD))
        with patch.dict(ad["protected"].__globals__, POLICY=files[0],CONFIG=files[1],GATEWAY=files[2],
                        SUB_URL=self.d/"absent",trusted=lambda p:None):
            protected,vpn = ad["protected"](set())
            self.assertTrue({"chatgpt.com","googlevideo.com"} <= protected)
            self.assertNotIn("googlevideo.com",vpn)
        zap = self.mods[install.ZAP]
        routes = [dict(gateway=self.site["router"],dev=self.site["interface"])]
        with patch.dict(zap["check_policy"].__globals__, PROTECTED=[files[2],files[1],files[3],files[0]],
                        trusted=lambda p:None,active=lambda x:True,run=lambda *args:SimpleNamespace(stdout=json.dumps(routes))):
            self.assertEqual(zap["check_policy"](),self.gateway["clients"])

    def test_rendered_templates(self):
        for p in self.d.rglob("*"):
            if p.is_file():
                self.assertNotIn(b"GW_",p.read_bytes(),p.name)
        self.assertNotIn('data-mode="tv"',(self.d/"panel/static/index.html").read_text("utf8"))
        self.assertIn("lab-2",(self.d/"panel/static/index.html").read_text("utf8"))

    @unittest.skipUnless(sys.platform=="linux","Linux account modules")
    def test_linux_bundles(self):
        panel = runpy.run_path(str(self.d/"installer.py"))
        mobile = runpy.run_path(str(self.d/"funnel-installer.py"))
        self.assertEqual(set(panel["bundle"]()),set(build.PANEL))
        self.assertEqual(set(mobile["bundle"]()),set(build.MOBILE))
        self.assertEqual(mobile["APP_HASH"],hashlib.sha256(panel["bundle"]()["static/app.js"]).hexdigest())
        self.assertIn("127.0.0.1",mobile["proxy_unit"](False))
        sub = runpy.run_path(str(self.d/install.SUB))
        self.assertRaises(RuntimeError,sub["valid_url"],"http://example.org")
        self.assertRaises(RuntimeError,sub["decode"],b"<html>not a catalogue</html>")
        self.assertIn("User=hp-vpn-feed",sub["UNIT"])

    def test_no_network_during_plan(self):
        with patch("subprocess.run",side_effect=AssertionError), patch("socket.getaddrinfo",side_effect=AssertionError):
            build.configure(self.mods,self.ob)

    def test_cleanup_order(self):
        c = self.mods["central.py"]
        state = self.d/"owned"
        state.mkdir()
        (state/"sysctl-owned").touch()
        (state/"nft-owned").touch()
        (state/"sysctl.json").write_text(json.dumps({key:"0" for key in c["VALUES"]}))
        seen = []
        def tables():
            return [] if "delete" in seen else ["table ip hp_vpn_central"]
        with patch.dict(c["cleanup"].__globals__,STATE=state,read_sys=lambda k:"0",tables=tables,
                        write_sys=lambda k,v:seen.append(k),run=lambda *args,**kw:seen.append(args[1])):
            c["cleanup"]()
            c["cleanup"]()
        self.assertEqual(seen,[*c["VALUES"],"delete"])


if __name__=="__main__":
    unittest.main()

