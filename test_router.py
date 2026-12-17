"""Offline regression checks for the optional helper. Never contacts Clash."""
import base64
import re
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
helper = runpy.run_path(str(ROOT/"router-check.py"))
env = helper["apply"].__globals__


class Checks(unittest.TestCase):
    def test_signals(self):
        check = helper["classify"]
        for service,code,body,expected in [
            ("Gemini",200,',2,1,200,"JPN',"通过"),
            ("Gemini",200,',2,1,200,"HKG',"受限"),
            ("Claude",200,"loc=US\n","通过"),
            ("ChatGPT Web",403,'{"error":"unsupported_country"}',"受限"),
            ("哔哩哔哩大陆",200,'{"code":-10403}',"受限"),
            ("YouTube Premium",200,"Premium is not available in your region","受限"),
            ("Netflix",200,"Just a moment...","未确认")]:
            self.assertEqual(check(service,code,body),expected)
        for service in helper["TARGETS"]:
            self.assertNotEqual(check(service,200,"OK"),"通过")

    def test_choice(self):
        results=[("A","受限",1),("B","通过",100),("C","通过",41),("D","未确认",5)]
        state=("cache",1,"Source2",tuple("ABCD"),"A")
        writes=[]
        def live(path,node=None):
            if node:
                writes.append((path,node))
            return {"now":"C"}
        with patch.dict(env,live=live,snapshot=lambda s:state):
            self.assertIsNone(helper["best"](results[:1]))
            with self.assertRaises(RuntimeError):
                helper["apply"]("Gemini",state,results[:1])
            with self.assertRaises(RuntimeError):
                helper["apply"]("Gemini",state[:-1]+("D",),results)
            self.assertEqual(writes,[])
            self.assertEqual(helper["apply"]("Gemini",state,results),"C")
            self.assertEqual(writes,[("/proxies/Gemini","C")])

    def test_macos_socket_and_cache(self):
        from tempfile import TemporaryDirectory
        import hashlib
        with TemporaryDirectory() as temp:
            home=Path(temp)
            cfg=home/"clash-verge.yaml"
            url="https://example.org/test"
            cfg.write_text("external-controller-unix: /tmp/verge-mihomo.sock\nproxy-providers:\n  Source2:\n    type: http\n    url: "+url+"\n",encoding="utf8")
            path=home/"proxies"/hashlib.md5(url.encode(),usedforsecurity=False).hexdigest()
            path.parent.mkdir()
            path.touch()
            def fake(endpoint,secret,route,node):
                self.assertEqual(endpoint,"/tmp/verge-mihomo.sock")
                return {"proxies":{"Gemini":{"type":"Selector","all":["[Source2] US"],"now":"[Source2] US"}}}
            with patch.dict(env,WIN=False,RUNTIME=cfg,DATA=home,api=fake),patch.object(Path,"is_socket",return_value=True):
                self.assertEqual(helper["snapshot"]("Gemini")[0],path)

    def test_bundle(self):
        html=(ROOT/"service-router-generator.html").read_text(encoding="utf8")
        packed=re.search(r'atob\("([A-Za-z0-9+/=]+)"\)',html)[1]
        self.assertEqual(base64.b64decode(packed).decode().splitlines(),
                         (ROOT/"router-check.py").read_text(encoding="utf8").splitlines())


if __name__=="__main__":
    unittest.main()
