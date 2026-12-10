"""Los tests nunca tocan los datos reales: AH_HOME apunta a un directorio temporal."""
import os, sys, tempfile, pathlib

_TMP = tempfile.mkdtemp(prefix="ah_test_")
os.environ["AH_HOME"] = _TMP
os.environ["AH_NO_BOT"] = "1"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))


def program(scopes, oos=None, rules="", **kw):
    """Programa YWH mínimo con la forma de la API pública."""
    return {"slug": kw.pop("slug", "test-prog"), "title": "Test", "rules": rules,
            "scopes": [{"scope": s, "scope_type": t} for s, t in scopes],
            "out_of_scope": oos or [], **kw}
