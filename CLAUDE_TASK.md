# Tarea programada de Claude — YWH AutoHunter

Directorio: `%~dp0`.
**Si existe `data/PAUSED`, AutoHunter está en pausa: termina sin hacer nada.**
Objetivo: gastar pocos tokens. Lee SOLO `data/llm_queue/`. No abras `httpx.jsonl`, `nuclei.jsonl`,
`program.json` ni logs salvo que un caso concreto lo necesite. Si la cola está vacía, termina sin más.

## 1. `rules_<slug>.json` → política

Para ahorrar tokens procesa como mucho 10 por ejecución y empieza por `python hunter.py rules-digest 10`
(extracto de frases relevantes). Abre el `rules` completo de un programa solo si el extracto es ambiguo.
Escribe `write_policy_to` (JSON, exactamente estas claves):

```json
{"source":"claude","automation":"allowed|limited|forbidden|unknown","passive_probe_ok":true,
 "max_rps":2,"headers":{"Nombre":"valor"},"user_agent":"","forbidden_tests":[],
 "vpn_required":false,"nday_embargo_days":0,"notes":"1-3 líneas: lo que importa de las reglas"}
```

Criterios (cuando dudes, elige lo más restrictivo):
- `forbidden`: prohíben escáneres / herramientas automáticas, o exigen pedir permiso antes.
- `limited`: los permiten con límites (rate-limit, solo ciertos assets). Pon `max_rps` (≤5, por defecto 2).
- `allowed`: nada en contra y no hay rate-limit explícito → `max_rps` 3.
- `unknown`: no se puede saber. Equivale a pasivo.
- `passive_probe_ok=false` si incluso 1 petición automatizada por host está prohibida.
- `headers`/`user_agent`: sustituye el placeholder de usuario por el `researcher_handle` del job (YWH: `your_handle`). Ojo con la plataforma (`platform`): HackerOne suele pedir `X-HackerOne-Research`; Intigriti trae `user_agent_field` y `request_header_field` ya separados.
- `forbidden_tests`: tags de nuclei a excluir según reglas (p.ej. `sqli`, `xss`, `ssrf`, `takeover`, `fileupload`).
- `vpn_required=true` si exigen VPN de YWH.
- `login_out_of_scope: true` si el programa dice que lo que requiere login está fuera de scope o que no dan
  credenciales (lee también las frases de texto de `out_of_scope` y `non_qualifying`, no solo `rules`).
- `nday_embargo_days`: si dicen que CVEs recientes (<N días desde el parche) no cualifican, pon N.
Después borra el fichero `rules_<slug>.json`.

## 2. `triage_<ts>.md` → candidatos

Cada línea es un hallazgo `#id [sev · score N] slug fuente:regla -> objetivo | pista FP | detalle`,
ya ordenados por score. La "pista FP" es una sospecha automática, no una conclusión.
1. Descarta falsos positivos evidentes (secretos en tests/docs/ejemplos, placeholders, versiones de
   distro con backports, cosas de la lista de no cualificables, DoS). CVEs dentro del
   `nday_embargo_days` → estado `triado` con nota "esperar hasta <fecha>".
2. Para los que queden (máx. 5), verifica con UNA petición manual con `curl` usando la cabecera/UA
   de `data/programs/<slug>/policy.json`, solo si `automation != forbidden` o es una petición
   que un navegador haría igual. Nada destructivo, nada de fuerza bruta, nada fuera de scope.
3. **Marca el estado de CADA hallazgo revisado** (así no se vuelve a triar):
   `python hunter.py finding-status <id[,id,...]> <estado> "<nota corta>"`
   - `descartado`: falso positivo claro (di por qué en la nota).
   - `informativo`: real pero el programa no lo premia.
   - `triado`: plausible, falta verificación manual del operador.
   - `verificado`: confirmado con tu petición (incluye en la nota la evidencia mínima).
4. Escribe `data/triage/<ts>.md` con los `triado`/`verificado`: id, por qué parece real, impacto, siguiente paso.
5. Notifica: `python hunter.py notify "<resumen corto con los candidatos buenos>"`.
6. Borra el `triage_<ts>.md` de la cola.

## 3. `hunt_<slug>.json` → plan de caza manual

El operador lo pide desde el panel ("Preparar caza"). El campo `brief` ya resume reglas, premios, scope,
superficie interesante, endpoints de API/JS, parámetros y hallazgos abiertos: **no abras nada más**.
Escribe en `write_plan_to` un plan de **máximo 12 tareas atómicas**, ordenadas por valor/esfuerzo:

```
## T1 · <título corto>  — valor alto/medio/bajo · esfuerzo S/M/L
- Objetivo: <URL/endpoint exacto en scope>
- Hipótesis: <qué vulnerabilidad y por qué aquí (pista del brief)>
- Pasos manuales: <2-5 pasos concretos, peticiones de ejemplo>
- Necesita: <cuentas propias A/B, alias @yeswehack.ninja, app móvil...>
- Límites: <UA/cabeceras, rps, ventana horaria, qué NO tocar>
- Cualifica: <sí/no según "Premian"/"NO premian">
```

Prioriza lo que el programa premia (IDOR/BAC en APIs, auth, lógica de negocio, SSRF…) sobre lo que
excluye. **No ejecutes ninguna tarea**: solo planifica. Luego borra `hunt_<slug>.json`.

Nunca envíes informes a YesWeHack: eso lo hace el operador.
