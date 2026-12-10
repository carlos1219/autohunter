"""Brief de caza: compacto, con lo que importa y sin salirse del tamaño."""
import json
from ah.core import db, pdir, add_finding
from ah import hunt


def test_brief_y_cola():
    slug = "prog-hunt-test"
    p = {"slug": slug, "title": "Hunt Co", "bounty_reward_min": 50, "bounty_reward_max": 5000, "reports_count": 3,
         "rules": "Do not use automated scanners. Use your own test accounts.",
         "scopes": [{"scope": "*.hunt.io", "scope_type": "wildcard"}], "out_of_scope": ["blog.hunt.io"],
         "qualifying_vulnerability": ["IDOR"], "non_qualifying_vulnerability": ["Clickjacking"]}
    (pdir(slug) / "program.json").write_text(json.dumps(p), encoding="utf-8")
    (pdir(slug) / "policy.json").write_text(json.dumps({"automation": "forbidden", "max_rps": 1, "user_agent": "UA-H"}), encoding="utf-8")
    con = db()
    con.execute("insert or ignore into assets(slug,url,host,status,title,server,tech,first_seen,last_seen) values(?,?,?,?,?,?,?,?,?)",
                (slug, "https://admin.hunt.io", "admin.hunt.io", 401, "Login", "nginx", '["Nginx:1.18.0"]', "x", "x"))
    con.commit()
    add_finding(con, slug, "nuclei", "panel", "high", "https://admin.hunt.io", "{}")
    b = hunt.brief(slug)
    for s in ("Hunt Co", "UA-H", "IDOR", "Clickjacking", "admin.hunt.io", "Nginx:1.18.0", "blog.hunt.io"):
        assert s in b
    assert len(hunt.brief(slug, max_chars=500)) <= 520
    q = hunt.queue(slug)
    job = json.loads(q.read_text(encoding="utf-8"))
    assert job["kind"] == "hunt" and job["write_plan_to"].endswith(f"{slug}_plan.md")
    assert hunt.plan(slug)["queued"] is True and hunt.plan(slug)["plan"] is None
