# AutoHunter — Arquitectura y decisiones

> Qué es AutoHunter, cómo funciona por dentro y por qué se tomaron las decisiones de diseño.
> El plan de mejoras está en [ROADMAP.md](ROADMAP.md).

## 1. Qué es y para qué

Sistema personal de un cazador de bugs para **cazar bugs de forma continua**
en los programas públicos de YWH gastando pocos tokens de Claude:

1. Detecta programas **nuevos** o con **scope/reglas cambiadas** en cuanto aparecen.
2. Hace todo el **reconocimiento** que las reglas de cada programa permiten.
3. Busca **versiones vulnerables** (n-day), **secretos y dependencias vulnerables** en repos en
   scope y, cuando está permitido, lanza **nuclei** de forma suave.
4. Mantiene un **inventario de tecnologías** de todos los programas para **replicar n-days**:
   cuando sale (o un compañero encuentra) un fallo en un proyecto open source, se sabe al
   instante qué hosts en scope lo ejecutan.
5. Claude solo interviene sobre **resúmenes pequeños**: leer reglas → política, triar candidatos.

**Nunca** envía informes a YWH: valida y reporta el operador.

## 2. Principio rector: las reglas de cada programa mandan

Instrucción del operador: *"escanea tú las normas y haz según digan"*. Implementación:

| Capa | Qué puede hacer |
|---|---|
| Heurística local (regex sobre las reglas) | Solo **prohibir** y recoger UA/cabeceras obvias. Nunca habilita nada. |
| Política escrita por Claude (`policy.json`, `source=claude`) | Única que puede habilitar sondeo HTTP y escaneo activo. |
| Ante la duda | `forbidden` / `unknown` → pasivo. |

Valores de `automation`:
- `allowed` / `limited`: nuclei permitido con `max_rps` y exclusiones.
- `forbidden`: sin escáneres; solo DNS pasivo + sondeo HTTP ligero (1 GET/host) si `passive_probe_ok`.
- `unknown`: pasivo.

Otros campos: `headers`, `user_agent`, `forbidden_tests`, `vpn_required`, `nday_embargo_days`
(CVEs recientes que el programa no premia), `paused`, `notes`.

**Lectura típica de las reglas YWH:** la plantilla estándar *"Do not use automated scanners or tools
that generate large amount of network traffic"* se interpreta como `forbidden` para nuclei, pero
permite sondeo ligero con el UA obligatorio. Los programas que dicen *"use them the gentle way
(max N rps)"* se interpretan como `limited`.

## 3. Arquitectura actual (v1, monolito modular)

```
Programador de tareas Windows (cada 2 h)          Tarea programada de Claude (cada 4 h)
        │                                                   │
   hunter.py run ── run.lock ──┐                      lee data/llm_queue/
        │                      │                      rules_*.json → policy.json
   ah/stages.py                │                      triage_*.md → data/triage/
   watch → recon → mobile → repos → passive → active → nday → recon delta diario → queue_triage
        │            │                  │
   API pública YWH   WSL Ubuntu: subfinder, dnsx, httpx, nuclei, katana,
                     osv-scanner, gitleaks, apkeep (APK desde Google Play con cuenta secundaria)
        │
   data/ (SQLite hunter.db + programs/<slug>/{program,policy}.json, salidas)
        │
   dashboard.py (127.0.0.1:8765) ── panel HTML + acciones con token ── bot Telegram (opcional)
```

| Fichero | Responsabilidad |
|---|---|
| `hunter.py` | CLI y orquestación del ciclo (`run`, `baseline`, `enroll`, `recon`, `active`, `nday`, `who-runs`, `rules-digest`, `export`, `status`, `notify`). 6 programas en paralelo. |
| `ah/core.py` | Config (`AH_HOME`), SQLite, log, Telegram `notify`, ejecución en WSL, cabeceras. |
| `ah/scope.py` | Normaliza scope/OOS de YWH (wildcards, `(a\|b)`, URLs, Play Store, GitHub). Scopes con ruta → revisión manual. **Ante la duda: fuera.** |
| `ah/policy.py` | Heurística, carga/guardado de política, gate `active_allowed`, cola de reglas. |
| `ah/stages.py` | Etapas del pipeline, ingesta de nuclei, n-day (KEV + templates nuevos), `who_runs`, triaje. |
| `ah/actions.py` | Acciones del panel (ronda, inscribir, pausar, MobSF) con validación. |
| `ah/passive.py` | Recon pasivo (0 tráfico al objetivo): gau, clasificación de URLs, CNAME colgantes con dnspython, IPs internas, Shodan InternetDB filtrado, JS archivados + jsluice. Tabla `passive` en SQLite. |
| Novedades (`events`) | `core.emit()` registra cambios con prioridad (programa/scope nuevo, subdominio, URL, versión, endpoints, hallazgos). `recon(slug, delta=True)` corre a diario y solo sondea hosts nuevos (`passive.kind='probed_host'`). |
| `ah/mobile.py` | Análisis estático de APK puestos por el operador en `apk/` (jadx vía Java, sin ejecutar): manifest, endpoints en scope, secretos, Firebase. Nunca descarga binarios de mirrors. |
| `ah/hunt.py` | Modo Claude hunter: brief compacto por programa → cola `hunt_<slug>.json` → Claude escribe `data/hunt/<slug>_plan.md` (plan manual; nada se ejecuta solo). |
| `ah/nday.py` | Motor n-day: versiones→CVE (NVD con caché y rate-limit), DoS excluidos, KEV, retire.js sobre JS archivados, `replicate <CVE>` contra el inventario. Corre a diario dentro de `nday`. |
| `ah/findings.py` | Ciclo de vida de hallazgos: migración de columnas (`status`, `score`, `fp_hint`, `notes`), puntuación, pistas de FP, estados y borrador de informe YWH. |
| `ah/verify.py` | Menos FP: re-verificación de nuclei (`inestable`/`verificado`), silenciado aprendido de reglas, ruido por plantilla (`/api/noise`) y recurrencia (`seen_count`). |
| `ah/export.py` | Dossier por programa: ZIP con `dossier.md/.html`, CSV de activos y hallazgos, subdominios, triaje y `raw/`. Modo novedades (solo lo nuevo desde la última descarga). |
| `ah/telegram.py` | Configuración del bot y comandos (`/estado`, `/hallazgos`, `/quien`, `/ronda`). |
| `dashboard.py` + `dashboard/index.html` | Panel local: pipeline en vivo, programas, hallazgos, inventario, cola Claude, log, ajustes. |
| `AutoHunter.vbs` | Lanzador (acceso directo del Escritorio): servidor oculto + ventana app de Chrome. |
| `CLAUDE_TASK.md` | Instrucciones de la tarea programada de Claude (reglas → política, triaje). |

### Ahorro de tokens (diseño)
- El pipeline no usa LLM: herramientas deterministas + SQLite.
- `rules-digest` extrae solo las ~20 frases relevantes de las reglas, no el texto completo.
- El triaje recibe un resumen de ≤7.000 caracteres, nunca las salidas crudas.
- La tarea de Claude sale al instante si la cola está vacía; máximo 10 reglas por ejecución.

## 4. Seguridad y límites deliberados

- Todo objetivo pasa por `Scope.allows()` (incluye OOS) y por la política del programa.
- nuclei excluye `dos,fuzz,intrusive,bruteforce,default-login` + los `forbidden_tests` del programa.
- Rate-limit por programa (`max_rps`, techo global 5); UA/cabeceras obligatorias siempre.
- Sin fuerza bruta, DoS, explotación destructiva ni ingeniería social.
- Panel: solo `127.0.0.1`; acciones con token de sesión + Host/Origin locales (anti CSRF y DNS
  rebinding); slugs validados; MobSF solo URL local.
- `data/` y `config.yaml` **nunca** al repo (escaneos, políticas, secretos).

## 5. Entorno

- Windows 11 + WSL Ubuntu. Herramientas Go en `~/go/bin` de WSL (`install_wsl_tools.sh`).
- Python 3.11 en Windows (`requirements.txt`) + `retire` (npm global).
- Tarea de Windows cada 2 h (`register_task.ps1`) y tarea programada de Claude cada 4 h para la cola LLM.
- Flujo git: `main` estable · `dev` integración · una rama `feat/<x>` por mejora → PR a `dev` → CI → `main`.
  `run_dev_panel.cmd` levanta el panel de una rama en el puerto 8766.

## 6. Módulos

| Módulo / mejora | Qué hace |
|---|---|
| `ah/passive.py` | Recon pasivo sin tráfico al objetivo: gau, CNAME colgantes con dnspython, Shodan InternetDB, JS archivados + jsluice. Filtra catálogos `.xlsx`, descarta CNAME no reclamables y agrupa los CVEs de Shodan por IP. |
| Novedades (`events`) | Recon delta diario (solo sondea hosts nuevos) + pestaña Novedades con prioridad. |
| `ah/findings.py` | Score 0–100, pistas de falso positivo, 8 estados con notas, borrador de informe YWH. |
| `ah/nday.py` | Versiones → CVE (NVD, sin DoS, marca KEV, avisa de backports), retire.js, `replicate <CVE>`. |
| `ah/hunt.py` | Brief de caza → plan manual de Claude (`data/hunt/<slug>_plan.md`). |
| `ah/mobile.py` | Descarga **desde Google Play** con apkeep; credenciales en `~/.config/apkeep/apkeep.ini` de WSL, creadas con `setup_google_play.ps1` (**hecho el 27/11** con una cuenta secundaria; a apkeep se le pasa la ruta absoluta del ini y un fallo se reintenta al día siguiente, no a la semana). Análisis en 2 fases: rápida (manifest, strings DEX/bundle RN) y jadx completo con 14 reglas de código inseguro. Nunca mirrors de terceros. |
| Scope | Lee el texto libre de OOS (`login_out_of_scope`, caso Buildexample) y aplica especificidad: lo explícito gana a un comodín OOS general (Pagoid, Maison Luxe). |
| Freno 429 | Canario cada 60 s mientras corre nuclei: ante 429 o desafío de Cloudflare para, divide el rps y avisa. |
| Panel | Dossier ZIP por empresa, Preparar caza, Replicar CVE, Ajustes (Telegram, MobSF, Google Play), **Pausar/Reanudar AutoHunter**. Sin ventanas de consola (CREATE_NO_WINDOW; la tarea programada usa pythonw oculto). |

### Clientes propios
Pestaña **Clientes** del panel (`ah/clients.py`): empresas que el operador audita fuera de las plataformas.
- Se guardan como un programa más (`data/programs/cliente-<nombre>/`: `program.json`, `client.json`,
  `autorizacion.pdf`, `policy.json` con `source=client`), así todo el pipeline les sirve igual.
- Scope: dominios, `*.comodines`, IPs y `android:paquete` (o la URL de Google Play); fuera de scope aparte.
- **Gate de autorización:** sin PDF firmado y dentro de fechas → solo recon pasivo. `ligero` (httpx) y
  `activo` (nuclei, 1–5 rps) solo si además se marcan. Se comprueba en cada uso: al vencer, se para solo.
- `policy.probe_allowed()` sustituye a las comprobaciones sueltas de `source=="claude"` para el sondeo.

### Plataformas
Pestaña **Plataformas** (`ah/platforms.py`): HackerOne (Hacker API v1, usuario + token, Basic auth) e
Intigriti (Researcher API v1, Bearer). Bugcrowd: sin API pública para investigadores → no se sincroniza.
- Capa anti-corrupción: cada programa se traduce al modelo de YWH (`h1-<handle>`, `int-<empresa>-<handle>`),
  con lo no elegible / "Out Of Scope" en `out_of_scope`; CIDR y activos no web nunca se barren.
- Credenciales solo en `config.yaml` (`platforms.<nombre>`); el panel muestra únicamente los 4 últimos caracteres.
- **La 1ª sincronización es línea base**: registra sin inscribir. Los no inscritos solo se refrescan del
  listado (sin pedir detalle). Errores de una plataforma quedan en `platform_err:<nombre>` y no tumban la ronda.
- La cola de reglas para Claude lleva `platform` y `researcher_handle` (H1: `X-HackerOne-Research`).
- **Sin probar contra las APIs reales** (no hay tokens todavía): endpoints según la documentación pública;
  verificar con el botón *Probar* al conectar.

### Ficha en vivo
- `ah/progress.py`: cada ronda escribe `data/programs/<slug>/progress.json` (fases recon → sondeo → móvil → pasivo
  → activo) y nuclei vuelca `-stats -sj` a `nuclei_stats.jsonl`. `/api/progress/<slug>` lo sirve al panel.
- La ficha (página completa) muestra arriba el escaneo en vivo (fase, herramienta, % y peticiones de nuclei),
  4 cifras, "lo que hay que mirar" (hallazgos abiertos, pendientes de las notas, hosts sin CDN, APK por subir) y
  la superficie por host; todo lo técnico va plegado. *Detener* para solo esa empresa (`actions.stop_run`).

### Escaneos extra por nivel
- `ah/scans/`: registro de escaneos con nivel y guardián de política (`scans.allowed`). La ronda (`work(slug)`) los corre tras
  el pasivo en la fase `extra`; cada 7 días o forzados con *Escanear* de esa empresa. Resultado en `scans.json` → ficha.
- `cdn` (ligero, todos): hosts de la marca que no van detrás de la CDN dominante (caso Acme `.dev`/`.es`), 1 GET por host;
  si responden como su gemelo protegido → hallazgo `cdn-bypass`.
- `apis` (ligero, todos): OpenAPI/Swagger y GraphQL (introspección de solo lectura), pocas peticiones por host.
- `auditoria` (activo, **solo clientes** con modo activo y firma vigente; plataformas solo con `extra_scans` en su política):
  katana, nuclei -dast, ffuf (lista pequeña en `ah/scans/wordlists/`), TLS/cabeceras, CORS, open redirect, naabu top 100.
- Faltan en WSL `ffuf` y `naabu` (este necesita `sudo apt-get install -y libpcap-dev`): ya están en `install_wsl_tools.sh`;
  mientras falten, la auditoría se salta esos pasos y lo anota en `faltan_herramientas`.

### Menos falsos positivos
Problema: de ~460 hallazgos, 0 reportables (versiones, plantillas de nuclei frágiles, WAF/Cloudflare). `ah/verify.py`:
- **Re-verificación de nuclei**: tras ingerir una ronda (`stages.active`), cada hallazgo *nuevo* se repite con
  SOLO su plantilla (`-id`) contra SOLO su URL, mismo techo de rps, UA/cabeceras y `-etags` del programa, y solo si
  `pol.active_allowed()` sigue siendo cierto (se relee la política antes de cada uno: una pausa a mitad para).
  Se reproduce → `verificado` (nota automática); no → **`inestable`** (cerrado: no sale en abiertos ni en "Lo que
  hay que mirar"). Error de la herramienta → no se toca el estado. Plantilla/URL inválida o fuera de scope → se
  salta sin tráfico. Máximo `fp.reverify_max` (10) por programa y ronda; nunca tras un freno 429/challenge.
- **Silenciado aprendido**: si una (source, rule) se ha marcado `descartado` ≥ `fp.silence_after` (3) veces en
  ≥ `fp.silence_min_programs` (2) programas, sus nuevos entran como **`silenciado`** con nota y sin novedad de
  prioridad. Desde el panel se silencia/reactiva una regla a mano (kv `fp_rules`); **lo manual manda** sobre lo
  aprendido. Silenciar cierra sus `nuevo`; reactivar devuelve sus `silenciado` a `nuevo`.
- **Ruido por plantilla**: `/api/noise` (total, programas, pendientes, descartados, inestables, verificados,
  recurrentes, % ruido) → tabla en la pestaña Hallazgos con botón Silenciar/Reactivar (acción `noise_rule`).
- **Nuevo vs recurrente**: columnas `seen_count`/`last_seen` (y `reverified`). `core.add_finding` sube
  `seen_count` cuando un hallazgo existente vuelve a salir en un escaneo posterior (≥10 min; las líneas repetidas
  de la misma ingesta no cuentan). El panel marca *nuevo* / *recurrente ×N* / *✓ re-verificado* / *no se reproduce*.
- `inestable` y `silenciado` están en `findings.CLOSED` (cuentan como cerrados en todo el panel y en el triaje).

### Rondas por ámbito
- `ah/rounds.py`: `hunter.py run [ámbito]` con `auto` (tarea programada y botón del inicio: todas las plataformas,
  **sin clientes**), `pf:<plataforma>` (botón dentro de cada plataforma / Mis empresas) o `<slug>` (botón
  *Escanear* de cada empresa). Watch, cola móvil, n-day y recon delta se limitan al ámbito.
- Cerrojo por ámbito (`data/run.<ámbito>.lock`): YWH y una empresa pueden ir a la vez; dos rondas que comparten
  programas no. Los clientes entran en la ronda automática solo con `clients.auto_round: true`.

### Informe de auditoría en PDF
- `ah/report.py`: botón **Generar informe** en la ficha de la empresa → `GET /api/client-report/<slug>?t=<token>` descarga
  `Auditoría de seguridad — <Empresa>.pdf`, con la estructura obligatoria de la plantilla de informe del auditor
  (portada, resumen, alcance + autorización DocuSeal/PDF + límites, tabla `# | Hallazgo | Severidad | Estado`, detalle
  Alta → Media → Baja, bien protegido, recomendaciones, anexo de activos).
- Solo lo que está en los datos: `verificado`/`reportado`/`aceptado` = Confirmado; abiertos sin verificar = **Pendiente**;
  `descartado`/`duplicado`/`inestable` fuera. Las notas del hallazgo salen como "Verificación manual"; los secretos, enmascarados.
- "Lo que está bien protegido" solo con evidencia: hosts tras CDN en la huella HTTP, nuclei completado sin altas, sin CNAME
  colgantes, sin secretos en JS, TLS 1.2/1.3 si httpx guardó `tls`. Sin dato, no se afirma.
- Textos por fuente/regla en `report.TEMPLATES` (nuclei por familia, apk-*, cdn-bypass, kev-match, n-day…) con reserva genérica.
- Cada informe deja `data/programs/<slug>/reports/informe_<fecha>.{pdf,json}`; con una instantánea previa añade
  "Cambios desde el informe anterior" (nuevos / corregidos o ya no presentes / siguen, y hosts).
- La preocupación del cliente se lee de `client.json["concern"]`; si falta, el informe lo marca como pendiente de completar.

### Firma de autorizaciones con DocuSeal
- `ah/authdoc.py` genera la carta de cada cliente (reportlab) desde `client.json`; con `tags=True` lleva los campos
  de DocuSeal: email, teléfono, casilla de aceptación, firma y fecha del propietario + firma del auditor.
- La edición gratuita de DocuSeal **no** permite `/submissions/pdf` ni `/templates/pdf` (Pro). Flujo: *Carta DocuSeal* descarga la carta con marcas y `ref` (huella de las condiciones) → se sube en DocuSeal como plantilla → `ah/signing.py` *Enviar a firmar* busca la plantilla con esa ref (`GET /api/templates?q=`) y envía (`POST /api/submissions`, orden propietario → auditor). El panel NO se
  expone: la ronda (y el botón *Comprobar firma*) consulta DocuSeal y, al completarse, descarga el PDF firmado y el
  certificado de auditoría (`autorizacion_auditoria.pdf`). Solo vale si firma el email al que se envió y marcó *Acepto*.
- Cambiar alcance, fechas, modo, rps o contacto de un cliente **invalida la firma** (hay que firmar otra vez).
- Infra: DocuSeal en Docker (127.0.0.1:3000) + túnel de Cloudflare para que el cliente abra el enlace.

### Panel por plataforma
- Inicio = pestaña **Plataformas**: una tarjeta por plataforma (YesWeHack, Secur0, HackerOne, Intigriti,
  Bugcrowd) con inscritos, hallazgos abiertos, novedades y hosts. Al pulsar una se abre el panel de siempre
  filtrado a esa plataforma (`?pf=` en overview/programs/findings/inventory/events; función SQL `pf(slug)`).
- **Mis empresas**: pestaña propia con la lista de clientes + el mismo panel filtrado a `cliente-*`.
- **Secur0** (`s0-*`): sin API pública → programas a mano desde Programas (*+ Añadir programa*), con reglas
  pegadas que van a la cola de Claude. Hasta entonces, pasivo. Para editar, guardar con el mismo nombre.

### Lecciones aprendidas
- Leer SIEMPRE el texto libre de `out_of_scope` y `non_qualifying`, no solo `rules`.
- Un rps "permitido" puede seguir disparando el WAF en programas grandes: por eso existe el canario.
- Los hallazgos por versión casi nunca son reportables (backports, "known CVEs without PoC"): sirven para priorizar la caza manual.
- Desde pythonw, cualquier subprocess abre una ventana si no lleva CREATE_NO_WINDOW.
