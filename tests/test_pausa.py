"""Pausa de la ronda automática: el botón detiene la ronda programada y no deja que arranque sola; lo lanzado a
mano sigue permitido (ver tests/test_rounds.py)."""
import subprocess, sys, os, pathlib
from ah import actions


def test_pausar_y_reanudar(monkeypatch):
    llamadas = []
    monkeypatch.setattr(actions, "_kill_auto", lambda: llamadas.append(1))
    assert "pausa" in actions.set_global_pause(True)
    assert actions.paused() and llamadas == [1]
    assert "reanudada" in actions.set_global_pause(False)
    assert not actions.paused()


def test_run_no_hace_nada_en_pausa():
    actions.PAUSE.write_text("x", encoding="utf-8")
    try:
        root = pathlib.Path(__file__).resolve().parent.parent
        r = subprocess.run([sys.executable, str(root / "hunter.py"), "run"], cwd=root, env=dict(os.environ),
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and "en pausa" in (r.stdout + r.stderr)
        assert not (actions.DATA / "run.lock").exists()
    finally:
        actions.PAUSE.unlink(missing_ok=True)
