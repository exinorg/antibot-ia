"""Test locali delle funzioni pure Python, senza rete e senza server."""

import sys
import types
import unittest
from pathlib import Path


# Stub minimi di Starlette: qui servono solo le funzioni pure del modulo.
starlette = types.ModuleType("starlette")
requests = types.ModuleType("starlette.requests")
responses = types.ModuleType("starlette.responses")
types_module = types.ModuleType("starlette.types")


class Request:  # pragma: no cover - stub
    pass


class Response:  # pragma: no cover - stub
    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs


requests.Request = Request
responses.JSONResponse = Response
responses.PlainTextResponse = Response
responses.RedirectResponse = Response
responses.Response = Response
types_module.ASGIApp = object
types_module.Receive = object
types_module.Scope = dict
types_module.Send = object
sys.modules.update(
    {
        "starlette": starlette,
        "starlette.requests": requests,
        "starlette.responses": responses,
        "starlette.types": types_module,
    }
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))

import antibot_ia as guard  # noqa: E402


BROWSER = {
    "user-agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "accept": "text/html,application/xhtml+xml",
    "accept-language": "it-IT,it;q=0.9",
    "accept-encoding": "gzip, br",
    "sec-fetch-mode": "navigate",
    "sec-fetch-site": "none",
    "sec-fetch-dest": "document",
    "sec-ch-ua": '"Chromium";v="131", "Google Chrome";v="131"',
    "sec-ch-ua-mobile": "?0",
}


class CanonicalPathTest(unittest.TestCase):
    def test_bypass_variants(self):
        self.assertEqual(guard.canonical_path("/%252eenv"), "/.env")
        self.assertEqual(guard.canonical_path("//wp-admin//"), "/wp-admin")
        self.assertEqual(guard.canonical_path("/a/../.env"), "/.env")
        self.assertEqual(guard.canonical_path(r"/x\..\.git\config"), "/.git/config")
        self.assertEqual(guard.canonical_path("/login;jsessionid=abc?next=/"), "/login")

    def test_traps_and_scanners(self):
        self.assertTrue(guard.HONEYPOT.search(guard.canonical_path("/x/.git/config")))
        self.assertTrue(guard.SCRIPT_UA.search("ffuf/2.1.0"))
        self.assertTrue(guard.AI_BOT_UA.search("Example AI-Crawler/1.0"))
        self.assertTrue(guard.SENSITIVE_PATH.search("/account/reset"))

    def test_override(self):
        self.assertTrue(guard.suspicious_override({"x-original-url": "/admin"}, "/"))
        self.assertTrue(guard.suspicious_override({"x-rewrite-url": "/.env"}, "/"))
        self.assertFalse(guard.suspicious_override({"x-original-url": "/"}, "/"))

    def test_fake_browser_consistency(self):
        self.assertFalse(guard.fake_browser(BROWSER))
        inconsistent = dict(
            BROWSER,
            **{
                "sec-fetch-mode": "inventato",
                "sec-ch-ua": '"Chromium";v="120"',
                "sec-ch-ua-mobile": "?1",
            },
        )
        self.assertTrue(guard.fake_browser(inconsistent))


# ---- prove aggiunte con l'unione del rafforzamento e delle difese facoltative ----------------
def trappola(path: str) -> bool:
    return bool(guard.HONEYPOT.search(guard.canonical_path(path)))


class TrappoleTest(unittest.TestCase):
    def test_percorsi_degli_scanner(self):
        for p in (
            "/.env", "/x/.env.local", "/.git/config", "/wp-login.php", "/blog/wp-login.php",
            "/wp-includes/wlwmanifest.xml", "/site/wp-includes/wlwmanifest.xml", "/wp-json/wp/v2/users",
            "/wp-content/plugins/x/readme.txt", "/wp-cron.php", "/backup.zip", "/site.zip", "/www.tar.gz",
            "/db.sql.gz", "/dump.sql", "/index.php.bak", "/phpmyadmin/", "/actuator/env", "/config.php",
        ):
            self.assertTrue(trappola(p), "deve essere una trappola: " + p)

    def test_file_veri_di_un_sito(self):
        for p in (
            "/", "/robots.txt", "/sitemap.xml", "/sitemap.xml.gz", "/sitemaps/sitemap-1.xml.gz",
            "/sitemap_index.xml.gz", "/wp-content/uploads/2019/foto.jpg", "/.well-known/security.txt",
            "/.github/workflows/prova.yml", "/environment", "/blog/2024/backup-dei-dati",
        ):
            self.assertFalse(trappola(p), "NON deve essere una trappola: " + p)

    def test_file_di_sviluppo(self):
        self.assertTrue(guard.DEV_FILE.search("/app.js.map"))
        self.assertTrue(guard.DEV_FILE.search("/src/App.tsx"))
        self.assertTrue(guard.DEV_FILE.search("/package.json"))
        self.assertFalse(guard.DEV_FILE.search("/video/seg-001.ts"))  # segmento video HLS


class BrowserVeriTest(unittest.TestCase):
    TABLET = "Mozilla/5.0 (Linux; Android 13; SM-X700) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    TELEFONO = (
        "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Mobile Safari/537.36"
    )
    QUASI = {"accept": "*/*", "sec-fetch-dest": "inventato", "sec-ch-ua": '"Chromium";v="120"', "sec-ch-ua-mobile": "?0"}

    def test_tablet_android_non_e_un_telefono_finto(self):
        self.assertFalse(guard.fake_browser(dict(BROWSER, **self.QUASI, **{"user-agent": self.TABLET})))
        self.assertTrue(guard.fake_browser(dict(BROWSER, **self.QUASI, **{"user-agent": self.TELEFONO})))
        self.assertFalse(guard.fake_browser(dict(BROWSER, **{"sec-ch-ua-mobile": "?0", "user-agent": self.TABLET})))

    def test_valori_veri_di_sec_fetch_dest(self):
        # intestazioni al limite: un valore vero (pagina in un frame) non deve fare la differenza, uno inventato sì
        al_limite = {k: v for k, v in dict(BROWSER, accept="*/*").items() if k != "accept-encoding"}
        self.assertFalse(guard.fake_browser(dict(al_limite, **{"sec-fetch-dest": "frame"})))
        self.assertTrue(guard.fake_browser(dict(al_limite, **{"sec-fetch-dest": "inventato"})))


class TelegramTest(unittest.TestCase):
    """Nessuna rete: _tg_post viene sostituito e i messaggi finiscono in una lista."""

    NOMI = ("TG_ON", "TG_SPIKE_ONLY", "TG_SPIKE", "TG_PAUSE", "TG_NAME", "TG_FULLIP", "BANS_FILE", "_tg_post")

    def setUp(self):
        self.prima = {n: getattr(guard, n) for n in self.NOMI}
        self.inviati: list[str] = []
        guard._tg_post = self.inviati.append
        guard.BANS_FILE = ""  # niente scritture su disco
        guard.TG_ON, guard.TG_FULLIP, guard.TG_NAME = True, False, "Sito di prova"
        guard._bans.clear()
        guard._tg.update(pending=[], last=0.0, timer=None)

    def tearDown(self):
        if guard._tg["timer"] is not None:
            guard._tg["timer"].cancel()
        guard._tg.update(pending=[], last=0.0, timer=None)
        guard._bans.clear()
        for n, v in self.prima.items():
            setattr(guard, n, v)

    def blocca(self, quanti: int, da: int = 0, why: str = "bot/programma: curl/8.5.0"):
        for i in range(quanti):
            guard.ban(f"203.0.113.{da + i + 1}", why, 600)

    def test_solo_ondate(self):
        guard.TG_SPIKE_ONLY, guard.TG_SPIKE, guard.TG_PAUSE = True, 5, 900
        self.blocca(3)
        guard.ban("203.0.113.90", "trappola /.env?chiave=<b>x</b>", 600)
        self.assertEqual(self.inviati, [])
        self.blocca(1, 10)
        self.assertEqual(len(self.inviati), 1)
        testo = self.inviati[0]
        self.assertIn("Sito di prova — ondata di blocchi", testo)
        self.assertIn("5 indirizzi bloccati negli ultimi 2 minuti", testo)
        self.assertIn("• 4× bot o programma automatico", testo)
        self.assertIn("• 1× trappola\n", testo)
        self.assertNotIn(".env", testo)  # il percorso scelto da chi attacca non entra nel messaggio
        self.assertNotIn("curl", testo)  # e nemmeno il suo user-agent
        self.assertIn("203.0.113.x", testo)
        self.assertNotRegex(testo, r"203\.0\.113\.\d")  # IP mascherati
        self.blocca(30, 20)
        self.assertEqual(len(self.inviati), 1)  # pausa: niente raffica di messaggi

    def test_blocco_rinnovato_non_fa_numero(self):
        guard.TG_SPIKE_ONLY, guard.TG_SPIKE, guard.TG_PAUSE = True, 3, 900
        for _ in range(10):
            guard.ban("203.0.113.1", "browser falso", 600)
        self.assertEqual(self.inviati, [])
        self.assertEqual(len(guard._tg["pending"]), 1)

    def test_modo_normale(self):
        guard.TG_SPIKE_ONLY, guard.TG_SPIKE = False, 20
        self.blocca(1)
        self.assertEqual(len(self.inviati), 1)
        self.assertIn("Sito di prova — 1 blocchi", self.inviati[0])
        self.blocca(60, 100)
        self.assertEqual(len(self.inviati), 1)  # mai più di un messaggio al minuto

    def test_spento_senza_token(self):
        guard.TG_ON, guard.TG_SPIKE_ONLY, guard.TG_SPIKE = False, True, 3
        self.blocca(10)
        self.assertEqual(self.inviati, [])

    def test_numeri_scritti_male(self):
        import os

        for valore in ("abc", "0", "", "inf", "nan"):
            os.environ["ANTIBOT_PROVA_NUMERO"] = valore
            self.assertEqual(guard._int_env("ANTIBOT_PROVA_NUMERO", 20), 20, valore)
        os.environ["ANTIBOT_PROVA_NUMERO"] = "7"
        self.assertEqual(guard._int_env("ANTIBOT_PROVA_NUMERO", 20), 7)
        del os.environ["ANTIBOT_PROVA_NUMERO"]


if __name__ == "__main__":
    unittest.main()
