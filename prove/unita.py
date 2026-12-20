"""Prove di unità delle funzioni interne di python/antibot_ia.py (niente rete, niente server).
    python prove/unita.py
"""
import hashlib
import os
import sys
import tempfile

# le variabili d'ambiente vanno impostate PRIMA di importare il modulo (le legge al caricamento)
_TMP = tempfile.mkdtemp(prefix="antibot-unita-")
os.environ["ANTIBOT"] = "0"
os.environ["ANTIBOT_SECRET"] = "segreto-di-prova"
os.environ["ANTIBOT_CHALLENGE"] = "1"
os.environ["ANTIBOT_CHALLENGE_POW"] = "2"
os.environ["ANTIBOT_BANS_FILE"] = os.path.join(_TMP, "bans.json")
os.environ["ANTIBOT_AI_BOTS_FILE"] = os.path.join(_TMP, "ai-bots.txt")

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))
import antibot_ia as a  # noqa: E402

_ok = 0


def t(nome, cond):
    global _ok
    if cond:
        _ok += 1
        print("ok   " + nome)
    else:
        print("NO   " + nome)
        sys.exit_code = 1
        globals()["_fail"] = True


UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36"

t("lasciapassare: firma valida accettata", a._ok_clear(a._issue_clear(UA), UA) is True)
_c = a._issue_clear(UA)
t("lasciapassare: firma manomessa respinta", a._ok_clear(_c[:-2] + "ZZ", UA) is False)
t("lasciapassare: legato allo user-agent", a._ok_clear(a._issue_clear(UA), UA + "-diverso") is False)
t("lasciapassare: scaduto respinto", a._ok_clear(f"{int(a.time.time()*1000)-1000}.x", UA) is False)
t("lasciapassare: vuoto respinto", a._ok_clear("", UA) is False)

_cc, _ss = a._make_chal()
t("sfida: firma del token verificata", a._hmaclib.compare_digest(_ss, a._hmac("chal|" + _cc)))
t("sfida: firma falsa respinta", not a._hmaclib.compare_digest("falsa", a._hmac("chal|" + _cc)))

_n = 0
while not hashlib.sha256(f"{_cc}.{_n}".encode()).hexdigest().startswith("00"):
    _n += 1
t("prova di lavoro (pow=2): un nonce valido è accettato", a._pow_ok(_cc, str(_n)) is True)

# lista IA pubblica da file (JSON e righe)
with open(os.environ["ANTIBOT_AI_BOTS_FILE"], "w", encoding="utf-8") as f:
    f.write('{"MegaCrawlerBot": {}, "FooScraper": {}}')
a._ai["at"] = 0.0
a._ai["mtime"] = 0.0
a._load_ai_bots()
t("lista IA pubblica da JSON", a._ai_bot("x MegaCrawlerBot/1") and a._ai_bot("FooScraper") and not a._ai_bot("Mozilla normale"))
t("caratteri speciali non rompono la regex", a._ai_names("A.B+C\n#nota\n(evil)\n") == ["A.B+C", "(evil)"])

# blocchi persistenti: salva e ricarica
a._bans.clear()
a._bans_io["saved"] = 0.0
a.ban("203.0.113.5", "prova", 60)
a._bans.clear()
a._bans_io["mtime"] = 0.0
a._load_bans(force=True)
t("blocchi persistenti: salvati e ricaricati", a._bans.get("203.0.113.5", 0) > a.time.time())

t("IP mascherato per gli avvisi", a._mask_ip("203.0.113.5") == "203.0.113.x")
t("browser vero non è falso", a.fake_browser({"user-agent": UA, "accept-language": "it", "accept": "text/html", "sec-fetch-mode": "navigate", "accept-encoding": "gzip", "sec-ch-ua": '"Chromium"'}) is False)
t("programma senza intestazioni è falso", a.fake_browser({"user-agent": UA}) is True)

import shutil  # noqa: E402
shutil.rmtree(_TMP, ignore_errors=True)
print(f"---- {_ok} prove ok")
sys.exit(1 if globals().get("_fail") else 0)
