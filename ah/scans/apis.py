"""Descubrimiento de APIs (nivel LIGERO): especificaciones OpenAPI/Swagger y GraphQL con introspección.

Pocas peticiones por host (≤ 7: las rutas de SPEC_PATHS + 1 POST de introspección a /graphql, que es una
consulta de SOLO LECTURA). Los endpoints van a `passive` (kind `api`) y la especificación a `api_spec`.
"""
import json

from . import Scan, register

SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/swagger/v1/swagger.json", "/api-docs")
MAX_HOSTS = 40
METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
INTROSPECTION = {"query": "query IntrospectionQuery { __schema { queryType { name } mutationType { name } "
                          "types { name kind fields { name } } } }"}


def parse_openapi(doc, base_url=""):
    """Swagger 2 / OpenAPI 3 → ['GET https://host/base/path', …]. [] si no es una especificación."""
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict) or not (doc.get("openapi") or doc.get("swagger")):
        return []
    prefix = ""
    if doc.get("swagger"):
        prefix = (doc.get("basePath") or "").rstrip("/")
    else:
        servers = doc.get("servers") or []
        if servers and isinstance(servers[0], dict):
            u = str(servers[0].get("url") or "")
            prefix = u.rstrip("/") if u.startswith("/") else ""
    out = []
    for path, ops in doc["paths"].items():
        if not isinstance(ops, dict):
            continue
        for m in ops:
            if m.lower() in METHODS:
                out.append(f"{m.upper()} {base_url.rstrip('/')}{prefix}{path}")
    return sorted(set(out))


def parse_graphql(doc):
    """Respuesta de introspección → {'query': [...campos], 'mutation': [...], 'types': n}. None si no lo es."""
    try:
        s = doc["data"]["__schema"]
    except (KeyError, TypeError):
        return None
    if not isinstance(s, dict):
        return None
    types = {t.get("name"): t for t in s.get("types") or [] if isinstance(t, dict)}

    def fields(root):
        name = (s.get(root) or {}).get("name") if isinstance(s.get(root), dict) else None
        return sorted(f.get("name") for f in (types.get(name, {}).get("fields") or []) if isinstance(f, dict) and f.get("name"))
    return {"query": fields("queryType"), "mutation": fields("mutationType"),
            "types": sum(1 for n in types if n and not n.startswith("__"))}


def _hosts(ctx):
    """Hosts web vivos, primero los que huelen a API."""
    assets = ctx.assets()
    def rank(h):
        blob = (h + " " + " ".join(assets[h]["tech"]) + " " + assets[h]["title"]).lower()
        return (not any(k in blob for k in ("api", "graphql", "swagger", "gateway", "backend")), h)
    return sorted(assets, key=rank)[:MAX_HOSTS], assets


def _base(h, asset):
    urls = sorted(asset.get("urls") or [], key=lambda u: not u.startswith("https://")) or [f"https://{h}"]
    return "/".join(urls[0].split("/", 3)[:3])


def _json(body):
    try:
        return json.loads((body or b"").decode("utf-8", "replace"))
    except ValueError:
        return None


def scan(ctx):
    from ..core import add_finding, db, emit, log
    from ..passive import _store
    con = db()
    hosts, assets = _hosts(ctx)
    specs, gql, endpoints = [], [], []
    for h in hosts:
        base = _base(h, assets[h])
        for p in SPEC_PATHS:
            r, body = ctx.fetch(base + p, limit=4 * 1024 * 1024)
            if r is None or r.status_code != 200:
                continue
            eps = parse_openapi(_json(body), base)
            if eps:
                specs.append(base + p)
                endpoints += eps
                add_finding(con, ctx.slug, "api-discovery", "spec-expuesta", "info", base + p,
                            json.dumps({"endpoints": len(eps), "muestra": eps[:15]}, ensure_ascii=False))
                break                              # con una especificación por host basta
        r = ctx.request("POST", base + "/graphql", json=INTROSPECTION, headers={"Content-Type": "application/json"})
        g = parse_graphql(_json(r.content[:4 * 1024 * 1024])) if r is not None and r.status_code == 200 else None
        if g:
            gql.append(base + "/graphql")
            endpoints += [f"GRAPHQL query {base}/graphql {f}" for f in g["query"][:200]]
            endpoints += [f"GRAPHQL mutation {base}/graphql {f}" for f in g["mutation"][:200]]
            add_finding(con, ctx.slug, "api-discovery", "graphql-introspection", "low", base + "/graphql",
                        json.dumps({"tipos": g["types"], "queries": g["query"][:30], "mutations": g["mutation"][:30]},
                                   ensure_ascii=False))
    _store(con, ctx.slug, "api_spec", specs + gql, "api-discovery")
    new = _store(con, ctx.slug, "api", endpoints, "api-discovery")
    if new and (specs or gql):
        emit(con, ctx.slug, "api_new", f"{len(new)} endpoints de API nuevos ({len(specs)} specs, {len(gql)} GraphQL)",
             "\n".join(new[:60]))
    log(f"api-discovery {ctx.slug}: {len(hosts)} hosts, {len(specs)} specs, {len(gql)} GraphQL, "
        f"{len(endpoints)} endpoints ({ctx.requests_made} peticiones)")
    return {"hosts": len(hosts), "specs": specs[:20], "graphql": gql[:20], "endpoints": len(endpoints),
            "nuevos": len(new), "peticiones": ctx.requests_made}


register(Scan("apis", "Descubrimiento de APIs", "ligero", "todos", scan, every_days=7, tags=("api-discovery",)))
