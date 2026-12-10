# YWH AutoHunter

Vigila YesWeHack y, cuando entra un programa (o cambia su scope/reglas), lanza el pipeline
respetando SUS reglas. Claude solo interviene sobre resúmenes pequeños → pocos tokens.

```
Programador de tareas (cada 2 h, sin LLM, coste 0)
  watch ── API pública YWH → diff en SQLite → Telegram "🆕 programa"
    │      heurística de reglas (solo puede PROHIBIR) + reglas a la cola de Claude
  recon ── subfinder (pasivo) → filtro scope/OOS → dnsx → httpx -td (versiones/tecnología)
  mobile ─ APK que dejes en data/programs/<slug>/apk/ → jadx (estático, sin ejecutar) → endpoints,
           secretos, Firebase, manifest; MobSF opcional. No descarga binarios de mirrors.
  repos ── repos GitHub en scope → osv-scanner (deps vulnerables) + gitleaks
  active ─ nuclei (sin dos/fuzz/intrusive/bruteforce, rate-limit y cabeceras del programa)
           ⚠ SOLO si Claude ha leído las reglas y dicen allowed/limited
  nday ─── diario: nuclei -ut y SOLO templates nuevos contra todo el inventario permitido
           + CISA KEV nuevos × tecnologías detectadas en todos los programas
  triage ─ hallazgos medium+ → data/llm_queue/triage_*.md (≤7k caracteres)

Tarea programada de Claude (CLAUDE_TASK.md)
  rules_*.json  → data/programs/<slug>/policy.json  (desbloquea el activo)
  triage_*.md   → descarta FPs, verifica ≤5 a mano, Telegram con los buenos
```

## Panel de control

Doble clic en **AutoHunter** (Escritorio) → arranca el servidor oculto si no está corriendo y abre el
panel en una ventana tipo app de Chrome. A mano: `python dashboard.py` → http://127.0.0.1:8765 (solo local, solo lectura). Pipeline en vivo, programas
con su política y scope, hallazgos, inventario "¿quién corre X?", cola/triaje de Claude y log.

Acciones desde el panel: **Lanzar ronda**, **+ Inscribir** (pestaña Programas → Todos),
**Pausar/Reanudar** un programa (ficha del programa) y **Ajustes** (Telegram y MobSF).
Las acciones exigen un token de sesión incrustado en la página y Host/Origin locales.

### Dossier por empresa

Ficha del programa → **⬇ Dossier** (todo) o **⬇ Novedades** (solo lo nuevo desde la última descarga),
o `python hunter.py export <slug> [--novedades]`. Se guarda también en `data/exports/`.
`dossier.html` se imprime a PDF desde el navegador.

### Telegram

Ajustes → pega el token de @BotFather, manda `/start` al bot y pulsa Conectar (detecta el chat).
Comandos: `/estado`, `/hallazgos`, `/quien <tecnología>`, `/ronda`, `/ayuda`. El bot solo
responde a tu chat y solo mientras el panel está abierto; los avisos del pipeline llegan siempre.

### Desarrollo

Tests y lint (los mismos que corre GitHub Actions en cada PR):

```
pip install -r requirements-dev.txt
ruff check . && pytest
```


`main` = lo que ejecuta la tarea programada (carpeta `YWH_AutoHunter`). Las ramas se trabajan en
el worktree `YWH_AutoHunter-dev`; `run_dev_panel.cmd` levanta el panel de esa rama en el puerto
8766 usando los datos reales (`AH_HOME`) y sin bot.

## Replicar n-days / bugs de open source

```
python hunter.py replicate CVE-2021-40438
```

dice qué programas tienen el producto afectado **en el rango vulnerable** (NVD), si está en KEV, si hay
template de nuclei y si el programa permite comprobarlo (también desde Inventario → Replicar CVE).
A diario, las versiones detectadas se cruzan con NVD (sin DoS) y retire.js revisa los JS archivados.

Cuando salga (o tu compañero encuentre) un bug en un proyecto OSS:

```
python hunter.py who-runs grafana
```

lista todos los hosts en scope, de todos los programas inscritos, que lo ejecutan (con la
versión si httpx la detecta). Para tener inventario de programas que ya existían:
`python hunter.py enroll <slug>`.

## Puesta en marcha

1. `config.yaml`: token y chat_id de Telegram (y api_key de MobSF si quieres APKs analizados).
2. `python hunter.py baseline` (hecho el 25/11/2026: 52 programas registrados sin escanear).
3. `powershell -ExecutionPolicy Bypass -File register_task.ps1`
4. Tarea programada de Claude cada 4 h con el contenido de `CLAUDE_TASK.md`.

## Límites deliberados

- Nada activo sin política escrita por Claude a partir de las reglas; ante duda → pasivo.
- Sin fuerza bruta, DoS, fuzzing intrusivo, ni pruebas fuera de scope/OOS.
- Nunca envía informes a YWH: los candidatos los valida y reporta el operador.
- Scopes con ruta (`host/app/*`) o tipo `other` raro van a revisión manual, no se escanean.
