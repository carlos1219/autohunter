"""El JavaScript del panel tiene que cargar: un error de sintaxis deja la página entera sin funcionar."""
import collections, re, shutil, subprocess
from pathlib import Path
import pytest

HTML = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"


def _js():
    return "\n".join(re.findall(r"<script>(.*?)</script>", HTML.read_text(encoding="utf-8"), re.S))


def test_sin_nombres_duplicados():
    """Dos `function x(` o `function x` + `const x=` con el mismo nombre rompen o pisan el panel en silencio."""
    js = _js()
    names = re.findall(r"^\s*(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(", js, re.M)
    names += re.findall(r"^(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=", js, re.M)
    dup = [n for n, c in collections.Counter(names).items() if c > 1]
    assert not dup, f"nombres declarados dos veces en el panel: {dup}"


@pytest.mark.skipif(not shutil.which("node"), reason="node no está instalado")
def test_sintaxis_con_node(tmp_path):
    f = tmp_path / "panel.js"
    f.write_text(_js(), encoding="utf-8")
    r = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
