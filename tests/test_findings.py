"""Ciclo de vida de hallazgos: pistas de FP, puntuación, estados y borrador."""
import json
import pytest
from ah import findings as F
from ah.core import db, add_finding, pdir


def f(**kw):
    base = {"source": "nuclei", "rule": "x", "severity": "medium", "target": "https://a.com",
            "detail": "{}", "first_seen": "2020-01-01T00:00:00"}
    return {**base, **kw}


CTX = {"bounty": 0, "nq": ""}


@pytest.mark.parametrize("target,hint", [
    ("https://github.com/o/r :: tests/certs/server.key:1", True),
    ("https://github.com/o/r :: test/libcommon/x.cpp:78", True),
    ("https://github.com/o/r :: docs/setup.md:12", True),
    ("https://github.com/o/r :: src/prod/config.py:3", False),
])
def test_fp_ruta(target, hint):
    assert (F.fp_hint(f(source="gitleaks", target=target)) is not None) is hint


def test_score_ordena_bien():
    takeover = F.score(f(source="takeover-dns", severity="high"), CTX)[0]
    secreto_test = F.score(f(source="gitleaks", target="r :: tests/a.key:1"), CTX)[0]
    shodan = F.score(f(source="shodan-cve", severity="low"), CTX)[0]
    assert takeover > shodan >= secreto_test
    assert 0 <= secreto_test <= 100 and takeover <= 100


def test_bounty_y_no_cualificable():
    rico = F.score(f(), {"bounty": 10000, "nq": ""})[0]
    pobre = F.score(f(), {"bounty": 100, "nq": ""})[0]
    assert rico > pobre
    s, hint = F.score(f(source="shodan-cve", severity="low"), {"bounty": 0, "nq": "CVEs without exploitable PoC"})
    assert "no cualificable" in hint


def test_estados_y_borrador():
    slug = "prog-test-findings"
    (pdir(slug) / "program.json").write_text(json.dumps({"title": "Prog", "slug": slug}), encoding="utf-8")
    (pdir(slug) / "policy.json").write_text(json.dumps({"automation": "forbidden", "user_agent": "UA-X", "max_rps": 1}), encoding="utf-8")
    con = db()
    add_finding(con, slug, "nuclei", "exposed-panel", "high", "https://p.x.com/admin", json.dumps({"name": "panel"}))
    fid = con.execute("select id from findings where slug=?", (slug,)).fetchone()[0]
    assert F.recompute() >= 1
    assert "triado" in F.set_status([fid], "triado", "revisar el lunes")
    row = db().execute("select status,notes from findings where id=?", (fid,)).fetchone()
    assert row["status"] == "triado" and row["notes"] == "revisar el lunes"
    with pytest.raises(ValueError):
        F.set_status([fid], "borrado-del-todo")
    md, name = F.draft(fid)
    assert name.endswith(".md") and "UA-X" in md and "Checklist" in md and "https://p.x.com/admin" in md
