"""Bot de Telegram: configuración y comandos de solo consulta (+ /ronda).

Solo responde al chat_id configurado; cualquier otro chat se ignora.
"""
import json, threading, time
import requests
from .core import cfg, save_cfg, db, log, notify, QUEUE

API = "https://api.telegram.org/bot{}/{}"


def _call(token, method, **params):
    return requests.post(API.format(token, method), data=params, timeout=20).json()


def check_token(token):
    j = _call(token, "getMe")
    if not j.get("ok"):
        raise ValueError(j.get("description", "token no válido"))
    return j["result"]["username"]


def detect_chat(token):
    """Último chat privado que escribió al bot (hay que mandarle /start antes)."""
    j = _call(token, "getUpdates")
    for u in reversed(j.get("result", [])):
        m = u.get("message") or u.get("edited_message") or {}
        ch = m.get("chat") or {}
        if ch.get("type") == "private":
            return str(ch["id"]), ch.get("first_name") or ch.get("username") or ""
    return None, None


def setup(token, chat_id=None):
    bot = check_token(token)
    name = ""
    if not chat_id:
        chat_id, name = detect_chat(token)
        if not chat_id:
            raise ValueError(f"Manda /start a @{bot} desde tu Telegram y vuelve a pulsar")
    save_cfg({"telegram": {"bot_token": token, "chat_id": str(chat_id)}})
    notify(f"✅ AutoHunter conectado a este chat. Escribe /ayuda para ver comandos.")
    return {"bot": bot, "chat_id": str(chat_id), "name": name}


def status():
    t = cfg().get("telegram") or {}
    return {"configured": bool(t.get("bot_token") and t.get("chat_id")),
            "token_hint": ("…" + t["bot_token"][-4:]) if t.get("bot_token") else "",
            "chat_id": t.get("chat_id") or "", "bot_running": _bot["running"]}


# ------------------------------------------------------------ comandos
SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _estado():
    con = db()
    n = lambda q, *a: con.execute(q, a).fetchone()[0]
    sev = dict(con.execute("select severity,count(*) from findings group by severity").fetchall())
    return (f"📊 AutoHunter\nprogramas inscritos: {n('select count(*) from programs where enrolled=1')}"
            f" / vistos {n('select count(*) from programs')}\n"
            f"hosts vivos: {n('select count(distinct host) from assets')} ({n('select count(*) from assets')} URLs)\n"
            f"hallazgos: " + (", ".join(f"{k} {v}" for k, v in sorted(sev.items(), key=lambda x: -SEV.get(x[0], 0))) or "0") +
            f"\ncola Claude: {len(list(QUEUE.glob('*')))}")


def _hallazgos():
    rows = db().execute("select id,severity,slug,rule,target from findings order by id desc limit 60").fetchall()
    rows = [r for r in rows if SEV.get(r[1], 0) >= 2][:10]
    if not rows:
        return "Sin hallazgos medium+ todavía."
    return "🧪 Últimos medium+\n" + "\n".join(f"#{r[0]} [{r[1]}] {r[2][:22]} {r[3]} → {r[4][:70]}" for r in rows)


def _quien(term):
    if not term:
        return "Uso: /quien grafana"
    from .stages import who_runs
    rows = who_runs(term)
    if not rows:
        return f"Nadie en el inventario corre «{term}»."
    out = [f"🔍 «{term}»: {len(rows)} URLs"]
    for r in rows[:25]:
        tech = [t for t in json.loads(r["tech"] or "[]") if term.lower() in t.lower()]
        out.append(f"{r['slug'][:22]} {r['url']} {' '.join(tech)[:40]}")
    return "\n".join(out)


def _ronda():
    from .actions import start_run
    return start_run()


HELP = ("Comandos:\n/estado – resumen\n/hallazgos – últimos medium+\n"
        "/quien <tecnología> – qué hosts en scope la corren\n/ronda – lanzar una ronda ahora\n/ayuda")


def handle(text):
    cmd, _, arg = (text or "").strip().partition(" ")
    cmd = cmd.split("@")[0].lower()
    return {"/estado": _estado, "/status": _estado, "/hallazgos": _hallazgos,
            "/ronda": _ronda, "/start": lambda: HELP, "/ayuda": lambda: HELP, "/help": lambda: HELP
            }.get(cmd, lambda: _quien(arg.strip()) if cmd in ("/quien", "/who") else HELP)()


_bot = {"running": False}


def _loop():
    offset = None
    while True:
        t = cfg().get("telegram") or {}
        if not t.get("bot_token") or not t.get("chat_id"):
            _bot["running"] = False
            time.sleep(15)
            continue
        _bot["running"] = True
        try:
            params = {"timeout": 40}
            if offset:
                params["offset"] = offset
            r = requests.post(API.format(t["bot_token"], "getUpdates"), data=params, timeout=50).json()
            for u in r.get("result", []):
                offset = u["update_id"] + 1
                m = u.get("message") or {}
                if str((m.get("chat") or {}).get("id")) != str(t["chat_id"]):
                    continue                      # solo el chat del operador
                try:
                    reply = handle(m.get("text", ""))
                except Exception as e:
                    reply = f"error: {e}"
                notify(reply)
        except Exception as e:
            log(f"telegram bot: {e}")
            time.sleep(10)


def start_bot():
    threading.Thread(target=_loop, daemon=True, name="telegram-bot").start()
