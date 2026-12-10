"""Siembra un entorno de demostración con datos 100 % ficticios para enseñar el panel sin escanear nada.

    python demo/seed_demo.py            # crea demo/home/ (config + data/)
    set AH_HOME=demo\\home && python dashboard.py 8765      (PowerShell: $env:AH_HOME="demo\\home")

Ningún dominio, IP o hallazgo corresponde a un objetivo real: todo usa nombres inventados y rangos de
documentación (RFC 5737). Ejecutarlo de nuevo borra y regenera demo/home/.
"""
import datetime as dt
import json
import os
import random
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = ROOT / "demo" / "home"
if HOME.exists():
    shutil.rmtree(HOME)
(HOME / "data").mkdir(parents=True)
os.environ["AH_HOME"] = str(HOME)
sys.path.insert(0, str(ROOT))

from ah import history  # noqa: E402
from ah.core import db, kv_set  # noqa: E402
from ah.findings import migrate  # noqa: E402

random.seed(7)
NOW = dt.datetime.now().replace(microsecond=0)


def ts(days=0, hours=0, minutes=0):
    return (NOW - dt.timedelta(days=days, hours=hours, minutes=minutes)).isoformat()


cfg = (ROOT / "config.example.yaml").read_text(encoding="utf-8")
(HOME / "config.yaml").write_text(cfg.replace("your_handle", "demo_hunter")
                                  .replace('"Tu Nombre"', '"Demo Auditor"').replace('"@tu_alias"', '"@demo"'),
                                  encoding="utf-8")

# ── programas ficticios ────────────────────────────────────────────────────────────────────────────────
PROGRAMS = [
    # slug, título, bounty máx, automation, rps, roots, hosts extra, tecnologías
    ("nimbus-cloud", "Nimbus Cloud", 15000, "limited", 3, ["nimbus-cloud.example"],
     ["api", "console", "auth", "status", "cdn", "staging-api"], ["Kubernetes", "Envoy", "Go", "React"]),
    ("orbita-bank", "Órbita Bank", 25000, "forbidden", 1, ["orbita-bank.example"],
     ["www", "app", "api", "openbanking", "id"], ["Java", "Spring", "Angular", "Akamai"]),
    ("quokka-travel", "Quokka Travel", 5000, "allowed", 3, ["quokka-travel.example"],
     ["www", "booking", "partners", "api", "legacy", "blog"], ["PHP:8.1", "Laravel", "Nginx:1.24", "jQuery:3.6"]),
    ("verdant-energy", "Verdant Energy", 3000, "limited", 2, ["verdant.example"],
     ["portal", "iot-api", "grafana", "docs"], ["Grafana:10.2", "Node.js", "Express", "Cloudflare"]),
    ("helix-health", "Helix Health", 20000, "forbidden", 1, ["helix-health.example"],
     ["www", "patients", "pro", "api"], ["Ruby on Rails", "Cloudflare", "React"]),
    ("lumen-media", "Lumen Media", 2000, "unknown", 1, ["lumen.example"],
     ["www", "player", "cms"], ["WordPress:6.4", "PHP:7.4", "Apache"]),
    ("h1-arcadia-games", "Arcadia Games (HackerOne)", 10000, "limited", 2, ["arcadia-games.example"],
     ["store", "api", "launcher"], ["Next.js", "Vercel", "GraphQL"]),
    ("int-fjord-logistics", "Fjord Logistics (Intigriti)", 6000, "limited", 2, ["fjord.example"],
     ["track", "api", "b2b"], ["ASP.NET", "IIS:10.0", "Azure Front Door"]),
    ("s0-ceres-agro", "Ceres Agro (Secur0)", 1500, "forbidden", 1, ["ceres-agro.example"],
     ["www", "shop"], ["Shopify"]),
]
POLICY_NOTES = {
    "limited": "Automatización 'gentle' permitida (máx. N rps) con el UA del programa.",
    "allowed": "Nada en contra de escáneres; rate-limit prudente.",
    "forbidden": "Prohíben herramientas automáticas: solo pasivo + 1 GET por host con el UA obligatorio.",
    "unknown": "Reglas ambiguas: pasivo hasta que Claude las lea.",
}

con = db()
migrate(con)
history.con().close()
ip_n = 10
for i, (slug, title, bounty, auto, rps, roots, subs, tech) in enumerate(PROGRAMS):
    d = HOME / "data" / "programs" / slug
    (d / "apk").mkdir(parents=True)
    scopes = [{"scope": f"*.{r}", "scope_type": "web-application", "asset_value": "HIGH"} for r in roots]
    if slug in ("nimbus-cloud", "orbita-bank"):
        scopes.append({"scope": f"https://play.google.com/store/apps/details?id=example.{slug.replace('-', '')}",
                       "scope_type": "mobile-application-android", "asset_value": "MEDIUM"})
    prog = {"slug": slug, "title": title, "bounty": True, "bounty_reward_max": bounty, "scopes": scopes,
            "out_of_scope": [f"status.{roots[0]}", "Third-party services"],
            "rules": f"Programa ficticio de demostración. {POLICY_NOTES[auto]} Pendiente: revisar el flujo OAuth a mano.",
            "last_update_at": ts(days=i)}
    (d / "program.json").write_text(json.dumps(prog, ensure_ascii=False, indent=1), encoding="utf-8")
    pol = {"source": "claude", "automation": auto, "passive_probe_ok": True, "max_rps": rps,
           "headers": {"X-Bug-Bounty": "demo_hunter"}, "user_agent": "", "forbidden_tests": ["sqli"] if auto == "limited" else [],
           "vpn_required": False, "nday_embargo_days": 30 if slug == "orbita-bank" else 0,
           "notes": POLICY_NOTES[auto]}
    (d / "policy.json").write_text(json.dumps(pol, ensure_ascii=False, indent=1), encoding="utf-8")
    con.execute("insert into programs(slug,title,last_update_at,first_seen,enrolled,policy_status,last_recon,last_active) "
                "values(?,?,?,?,?,?,?,?)", (slug, title, ts(days=i), ts(days=20 + i * 2), 1, "claude",
                                           ts(hours=3 + i * 5), ts(hours=6 + i * 7) if auto in ("limited", "allowed") else None))
    for s in subs:
        host = f"{s}.{roots[0]}"
        ip_n += 1
        t = random.sample(tech, k=min(3, len(tech)))
        status = random.choice([200, 200, 200, 301, 302, 401, 403])
        title_h = {"api": "API", "auth": "Sign in", "console": "Console", "status": "Status", "grafana": "Grafana"}.get(s, title)
        for path in ("/", "/login") if s in ("app", "console", "portal", "patients") else ("/",):
            con.execute("insert into assets values(?,?,?,?,?,?,?,?,?)",
                        (slug, f"https://{host}{path}", host, status, title_h, t[0].split(":")[0].lower(), json.dumps(t),
                         ts(days=15), ts(hours=2)))
    for kind, vals in {"api": [f"https://api.{roots[0]}/v2/users/{{id}}", f"https://api.{roots[0]}/v1/export"],
                       "file": [f"https://legacy.{roots[0]}/backup/db_2019.sql.gz"],
                       "js_endpoint": ["/internal/feature-flags", "/graphql"], "param_url": [f"https://www.{roots[0]}/redirect?url="]}.items():
        for v in vals:
            con.execute("insert into passive values(?,?,?,?,?)", (slug, kind, v, "wayback", ts(days=5)))
    (d / "passive.ok").write_text(json.dumps({"api": 2, "file": 1, "js_endpoint": 2, "param_url": 1}), encoding="utf-8")

# ── cliente propio (auditoría con autorización firmada) ─────────────────────────────────────────────────
cl = "cliente-acme"
(HOME / "data" / "programs" / cl).mkdir(parents=True)
client = {"slug": cl, "name": "Acme Corp", "contact": "Jane Doe · CTO",
          "scope": ["www.acme.example", "api.acme.example", "admin.acme.example", "android:example.acme.admin"],
          "out_of_scope": [], "valid_from": (NOW - dt.timedelta(days=10)).date().isoformat(),
          "valid_to": (NOW + dt.timedelta(days=80)).date().isoformat(), "mode": "activo", "max_rps": 2, "user_agent": "",
          "notes": "Demo. Sin DoS ni fuerza bruta. Pendiente: re-probar el captcha del formulario de demo.",
          "doc": {"name": "Firmado con DocuSeal", "source": "docuseal", "signer": "jane@acme.example",
                  "signed_at": ts(days=10), "audit": True},
          "signing": {"provider": "docuseal", "status": "firmado", "email": "jane@acme.example"}}
(HOME / "data" / "programs" / cl / "client.json").write_text(json.dumps(client, ensure_ascii=False, indent=1), encoding="utf-8")
(HOME / "data" / "programs" / cl / "policy.json").write_text(json.dumps(
    {"source": "client", "automation": "allowed", "passive_probe_ok": True, "max_rps": 2, "headers": {}, "user_agent": "",
     "forbidden_tests": [], "notes": "Cliente propio con autorización firmada y vigente."}, indent=1), encoding="utf-8")
(HOME / "data" / "programs" / cl / "program.json").write_text(json.dumps(
    {"slug": cl, "title": "Acme Corp", "scopes": [{"scope": s, "scope_type": "web-application"} for s in client["scope"][:3]],
     "rules": client["notes"]}, indent=1), encoding="utf-8")
con.execute("insert into programs(slug,title,first_seen,enrolled,policy_status,last_recon,last_active) values(?,?,?,?,?,?,?)",
            (cl, "Acme Corp", ts(days=10), 1, "client", ts(hours=1), ts(hours=1)))
for h, tech, srv in (("www.acme.example", ["Cloudflare", "React"], "cloudflare"),
                     ("api.acme.example", ["Nginx:1.22", "Node.js"], "nginx"),
                     ("admin.acme.example", ["Cloudflare", "Vue.js"], "cloudflare")):
    con.execute("insert into assets values(?,?,?,?,?,?,?,?,?)",
                (cl, f"https://{h}/", h, 200, "Acme", srv, json.dumps(tech), ts(days=9), ts(hours=1)))

# ── hallazgos ──────────────────────────────────────────────────────────────────────────────────────────
F = [
    ("quokka-travel", "nuclei", "git-config", "high", "https://legacy.quokka-travel.example/.git/config", "verificado",
     "Repositorio .git expuesto: se reconstruye el código fuente del portal antiguo."),
    ("nimbus-cloud", "nuclei", "graphql-introspection", "medium", "https://api.nimbus-cloud.example/graphql", "triado",
     "Introspección activa en producción; revisar mutaciones sin auth."),
    ("verdant-energy", "nday", "CVE-2024-1442", "medium", "https://grafana.verdant.example", "triado",
     "Grafana 10.2 en inventario: candidato n-day, falta comprobar el parche backport."),
    ("cliente-acme", "cdn-bypass", "origen-sin-cdn", "medium", "api.acme.example", "verificado",
     "api.acme.example responde sin Cloudflare con la misma app que www (bypass del WAF)."),
    ("orbita-bank", "apk-secret", "firebase", "low", "https://orbita-demo.firebaseio.example", "nuevo",
     "Proyecto Firebase en el APK: comprobar reglas de lectura (1 petición)."),
    ("nimbus-cloud", "takeover", "dangling-cname", "high", "staging-api.nimbus-cloud.example", "nuevo",
     "CNAME a un bucket inexistente: posible subdomain takeover (verificar sin reclamar)."),
    ("lumen-media", "nuclei", "wordpress-user-enum", "low", "https://www.lumen.example/wp-json/wp/v2/users", "informativo",
     "Enumeración de usuarios: el programa no la premia."),
    ("quokka-travel", "passive", "open-redirect", "medium", "https://www.quokka-travel.example/redirect?url=", "triado",
     "Parámetro url sin validar en la redirección (confirmado con 1 GET)."),
    ("helix-health", "kev-match", "CVE-2023-99999", "high", "https://www.helix-health.example", "descartado",
     "KEV por versión, pero el host no ejecuta ese producto: falso positivo."),
    ("h1-arcadia-games", "nuclei", "cors-misconfig", "medium", "https://api.arcadia-games.example", "nuevo",
     "ACAO refleja el Origin con credenciales."),
    ("int-fjord-logistics", "nuclei", "iis-shortname", "low", "https://track.fjord.example", "informativo",
     "Tilde enumeration IIS: no cualifica."),
    ("cliente-acme", "auditoria", "cabeceras-seguridad", "low", "https://admin.acme.example", "verificado",
     "Faltan CSP y HSTS en el panel de administración."),
    ("orbita-bank", "apk-code", "webview-js-interface", "medium", "example.orbitabank.apk :: WebViewBridge.java:88", "descartado",
     "Código de librería de terceros (propio=false): ruido."),
    ("nimbus-cloud", "repos", "gitleaks:generic-api-key", "medium", "github.com/nimbus-example/sdk :: tests/fixtures.py", "descartado",
     "Secreto en fixtures de test: placeholder."),
]
for k in range(26):                         # relleno para que la línea de tiempo tenga forma
    slug = random.choice([p[0] for p in PROGRAMS])
    rule = random.choice(["missing-csp", "tech-detect:nginx", "swagger-ui", "robots-disallow", "exposed-sourcemap",
                          "cookie-without-secure", "wayback-backup-file", "outdated-jquery", "phpinfo-files", "x-powered-by"])
    F.append((slug, random.choice(["nuclei", "passive", "nday", "wayback-file"]), rule,
              random.choice(["info", "info", "low", "low", "medium"]), f"https://h{k}.{slug}.example/",
              random.choice(["descartado", "informativo", "informativo", "nuevo"]), "Hallazgo de relleno para la demo."))
for n, (slug, src, rule, sev, target, status, note) in enumerate(F):
    first = ts(days=random.randint(0, 25), hours=random.randint(0, 23))
    score = {"high": 80, "medium": 55, "low": 30, "info": 10}[sev] + random.randint(-5, 10)
    con.execute("insert into findings(slug,source,rule,severity,target,detail,first_seen,notified,queued,status,score,notes,updated,"
                "seen_count,last_seen) values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (slug, src, rule, sev, target, json.dumps({"nota": note}, ensure_ascii=False), first, 1, 1, status, score,
                 note, ts(hours=n), random.randint(1, 6), ts(hours=random.randint(1, 30))))

# ── eventos, historial de escaneos, KV y log ───────────────────────────────────────────────────────────
EV = [("nimbus-cloud", "scope", "Scope ampliado: *.edge.nimbus-cloud.example", 3),
      ("quokka-travel", "nuevo", "Programa nuevo: Quokka Travel (bounty hasta 5.000 €)", 3),
      ("orbita-bank", "reglas", "Reglas cambiadas: ahora prohíben escáneres → política forbidden", 2),
      ("verdant-energy", "nday", "Plantilla nuclei nueva aplicable a Grafana 10.2 (2 hosts)", 2),
      ("cliente-acme", "cliente", "Autorización firmada por Jane Doe (DocuSeal)", 1)]
for i, (slug, kind, title, prio) in enumerate(EV):
    con.execute("insert into events(slug,kind,title,detail,prio,ts,seen) values(?,?,?,?,?,?,?)",
                (slug, kind, title, "", prio, ts(hours=2 + i * 9), 0 if i < 3 else 1))
for i, (slug, *_rest) in enumerate(PROGRAMS[:5] + [("cliente-acme",)]):
    for j in range(3):
        st = ts(days=j * 2, hours=i * 3 + 1)
        cur = con.execute("insert into scans(ambito,slug,started,ended,state,summary,findings_new) values(?,?,?,?,?,?,?)",
                          ("auto" if slug != "cliente-acme" else slug, slug, st,
                           (dt.datetime.fromisoformat(st) + dt.timedelta(minutes=random.randint(6, 48))).isoformat(),
                           "terminado", f"{random.randint(3, 40)} hosts · {random.randint(0, 4)} hallazgos nuevos",
                           random.randint(0, 4)))
        for ph in ("recon", "passive", "active"):
            con.execute("insert into scan_steps values(?,?,?,?,?,?,?)", (cur.lastrowid, ph, st, st, "done", "", "{}"))
con.commit()
kv_set(con, "kev_seen", [f"CVE-2025-{1000 + i}" for i in range(42)])
kv_set(con, "last_nday", NOW.date().isoformat())
log = [f"[{ts(hours=h)}] {m}" for h, m in ((9, "watch: 412 programas, 1 nuevo, 2 con cambios"), (8, "recon quokka-travel: 6 hosts, 9 URLs"),
                                          (7, "nuclei quokka-travel: 1 hallazgo nuevo"), (3, "nday: 17 plantillas nuevas, 2 coincidencias"),
                                          (1, "auditoría cliente-acme: 3 hosts, cdn-bypass verificado"))]
(HOME / "data" / "hunter.log").write_text("\n".join(log) + "\n", encoding="utf-8")
(HOME / "data" / "triage").mkdir()
(HOME / "data" / "triage" / f"{NOW:%Y%m%d}_triaje.md").write_text(
    "# Triaje (demo)\n\n- #1 `.git` expuesto en legacy.quokka-travel.example → **verificado**.\n"
    "- #8 open redirect en quokka-travel → triado, falta PoC de impacto.\n", encoding="utf-8")
print(f"Demo lista en {HOME}  ·  {len(PROGRAMS) + 1} programas · {len(F)} hallazgos")
print('Arranca el panel con:  $env:AH_HOME="demo\\home"; python dashboard.py 8765')
