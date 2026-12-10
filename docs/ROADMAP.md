# AutoHunter — Roadmap de mejoras

> Estado actual y decisiones: [ARCHITECTURE.md](ARCHITECTURE.md). Cada mejora = una rama `feat/<x>` → PR a `dev`.
> Impacto: 🔴 alto · 🟡 medio · 🟢 bajo. Esfuerzo: S (≤1 sesión) · M (2–3) · L (varias).

## 0. Resumen priorizado

| # | Mejora | Impacto | Esfuerzo | Fase |
|---|---|---|---|---|
| 1 | ✅ Dossier descargable por empresa (ZIP + informe) — `feat/dossier` | 🔴 | S | 1 |
| 2 | ✅ Recon pasivo máximo para programas `forbidden` (cero tráfico al objetivo) — `feat/recon-pasivo` | 🔴 | M | 1 |
| 3 | ✅ Monitor de cambios: subdominios, JS y scope nuevos (alerta de "activo fresco") — `feat/novedades` | 🔴 | M | 1 |
| 4 | 🟡 Modo "Claude hunter" — ✅ v1 `feat/claude-hunter` (brief → plan manual) · pendiente ejecución asistida con trazabilidad | 🔴 | M | 2 |
| 5 | 🟡 Motor n-day / replicación de bugs OSS — ✅ v1 `feat/nday-engine` (versiones→CVE, retire.js, `replicate`) · pendiente patch-diff con Claude | 🔴 | L | 2 |
| 6 | 🟡 Más herramientas por nivel de política — ✅ v1 `feat/escaneos-nuevos` (registro `ah/scans/`: CDN, APIs, auditoría de clientes) · pendiente gowitness, arjun, dalfox… | 🟡 | M | 1–2 |
| 7 | 🟡 Móvil y binarios — ✅ APK estático `feat/movil` · pendiente IPA y Ghidra headless | 🟡 | M | 2 |
| 8 | ✅ Hallazgos: deduplicado, scoring, estados y borrador de informe — `feat/hallazgos` | 🟡 | M | 2 |
| 9 | Arquitectura por componentes → servicios con bus de eventos | 🟡 | L | 3 |
| 10 | 🟡 Calidad: ✅ tests + CI · pendiente tipado, observabilidad, backups | 🟡 | M | continuo |
| 11 | Ejecución 24/7 (VPS o PC sin suspensión) · ✅ freno 429, pausa global y sin ventanas | 🔴 | S | 1 |
| 12 | Multi-plataforma (HackerOne, Intigriti, Bugcrowd) | 🟢 | M | 3 |

---

## 1. ✅ Dossier por empresa — "descárgame todo lo que sé de X"

> **Hecho (26/11/2026).** Pendiente de esta sección: dossier global de todos los programas y PDF directo (hoy: `dossier.html` → Imprimir → PDF).

**Qué:** botón **Descargar dossier** en la ficha del programa + `hunter.py export <slug>`.

**Contenido del ZIP** (`<slug>_<fecha>.zip`):
- `dossier.md` (y PDF opcional): resumen, reglas clave, política aplicada, scope/OOS, superficie
  (hosts, tecnologías y versiones), hallazgos con estado, notas de triaje, siguientes pasos.
- `assets.csv` (URL, status, título, servidor, tecnologías), `subdomains.txt`, `resolved.txt`.
- `findings.json` / `findings.csv`, `triage/*.md`, salidas crudas (`httpx.jsonl`, `nuclei*.jsonl`).
- `program.json` (reglas originales) + `policy.json`.
- Capturas (cuando exista la etapa de screenshots) y APK/IPA analizados.

**Extra:** "export diferencial" (solo lo nuevo desde la última descarga) y un dossier global
de todos los programas para análisis offline.

## 2. ✅ Recon máximo en programas `forbidden` (40 de 49)

> **Hecho (26/11/2026)** en `ah/passive.py`, que corre en todos los programas inscritos (también `forbidden`) cada 7 días:
> - gau: Wayback, CommonCrawl, OTX y URLScan, con un techo de 250.000 URLs.
> - Clasificación de lo recogido: endpoints API, URLs con parámetros, ficheros sensibles archivados y JS.
> - CNAME colgantes (takeover) solo por DNS.
> - IPs internas publicadas en DNS.
> - Shodan InternetDB sin API key, filtrando CDN y hosting compartido.
> - Hasta 40 JS propios descargados de web.archive.org y analizados con jsluice (endpoints y secretos).
>
> Pendiente de esta sección:
> - uncover con API keys de Shodan/Censys.
> - asnmap.
> - Búsqueda de código en GitHub.
> - Buckets.
> - Favicon hash.
> - Nivel ligero (gowitness, JS en vivo, `security.txt`).

Las reglas prohíben **escáneres y tráfico alto**, no el reconocimiento. Hay mucho que se puede
hacer sin enviar un solo paquete al objetivo, o con el tráfico de una persona navegando.

### 2a. Pasivo puro (0 peticiones al objetivo), siempre permitido
| Técnica | Herramienta | Qué aporta |
|---|---|---|
| Certificados históricos | crt.sh, Certspotter (API) | Subdominios olvidados, entornos de staging |
| URLs históricas | `gau`, `waybackurls` (Wayback, CommonCrawl, OTX, URLScan) | Endpoints, parámetros, ficheros `.js`, rutas viejas |
| Índices de terceros | `uncover` (Shodan, Censys, FOFA…) con API key | Puertos/servicios y versiones **sin escanear tú** |
| ASN e IP | `asnmap`, BGP.he | Rangos propios → hosts fuera del DNS |
| DNS histórico / CNAME | `dnsx -cname` sobre la lista | **Subdomain takeover** (CNAME colgantes) sin tocar el host |
| Código público | GitHub/GitLab code search, `trufflehog` en orgs públicas | Secretos, endpoints internos, nombres de host |
| Buckets | Patrones de nombres + listados públicos (GrayhatWarfare) | S3/GCS/Azure expuestos |
| JS de Wayback | Descargar JS archivados → `jsluice` | Endpoints y claves sin pedirlos al servidor |
| Favicon hash | Shodan `http.favicon.hash` | Paneles del mismo producto en otras IP |

### 2b. Ligero "como un navegador" (≤1 rps, UA obligatorio), cuando `passive_probe_ok`
- Captura de pantalla por host (`gowitness`): 1 petición, permite triar visualmente cientos de hosts.
- Descarga de los `.js` referenciados en la home + `jsluice`/LinkFinder → endpoints, secretos, APIs.
- `robots.txt`, `sitemap.xml`, `/.well-known/*`, `security.txt`: los ficheros que pediría un navegador.
- Fingerprint de versión fino con lo ya descargado (cabeceras, meta generator, hashes de assets).

### 2c. Lo que no se puede automatizar → **Claude** (ver §4)
Pruebas lógicas a ritmo humano: IDOR con dos cuentas propias, flujos de pago o registro,
autenticación, control de acceso, pruebas de un único endpoint sospechoso.

## 3. ✅ Monitor de cambios (lo que más paga en bug bounty)

> **Hecho (26/11/2026).**
> - Tabla `events` con prioridad y pestaña **Novedades** en el panel.
> - Recon delta diario: subfinder y dnsx (pasivos) cada día; httpx **solo** sobre los hosts nunca sondeados.
> - Eventos detectados:
>   - programa nuevo;
>   - scope añadido o retirado;
>   - reglas cambiadas;
>   - subdominio nuevo;
>   - URL viva nueva;
>   - cambio de versión o de tecnología;
>   - endpoints API, ficheros sensibles y endpoints de JS nuevos (vía pasivo);
>   - hallazgos medium+ y takeover.
> - La primera pasada de cada programa crea la línea base sin eventos.
>
> Pendiente de esta sección:
> - certstream en tiempo real (hoy el retraso máximo es un día).
> - hash de JS en vivo para programas con sondeo permitido.

Los activos **nuevos** son los menos probados. Ronda diaria que compara y avisa de:
- **Subdominios nuevos** en cualquier programa inscrito (CT logs en tiempo real con `certstream`).
- **JS que cambia** (hash): nuevos endpoints o features recién desplegadas.
- **Cambios de tecnología o versión** en un host (actualizaciones o regresiones).
- **Scope o reglas nuevas**: ya existe; añadir el diff legible ("añadido `*.api.x.com`").
- **CNAME que empieza a colgar** → takeover.

El panel mostrará una pestaña **Novedades**, ordenada por "frescura × valor del asset".

## 4. 🟡 Modo "Claude hunter": trabajo manual asistido

> **v1 hecha (26/11/2026):**
> - Botón **Preparar caza** (o `hunter.py hunt <slug>`) → brief de ≤9.000 caracteres con reglas, premios y exclusiones, scope, superficie interesante, endpoints API/JS, parámetros y hallazgos abiertos.
> - La tarea de Claude escribe un plan de ≤12 tareas atómicas (objetivo, hipótesis, pasos, cuentas, límites, si cualifica) que se ve en la ficha.
> - No ejecuta nada.
> - Primer plan real: Buildexample, con IDOR en documentos y facturas de su API, OAuth `redirect_uri` y proxy de enlaces.
>
> Pendiente: ejecución asistida en sesión con registro de cada petición y presupuesto de tokens por programa.

Para cada programa, Claude genera y ejecuta (con aprobación) un **plan de caza** en sesiones cortas:
1. **Brief del programa** (1 vez): qué premian, qué no, superficie más jugosa, cuentas necesarias.
2. **Tareas atómicas** en una cola `hunt_*.md`, por ejemplo: "revisar los endpoints `/api/v2/*`
   sacados del JS de app.x.com en busca de IDOR (cuentas A y B)".
3. Ejecución a ritmo humano con el UA del programa, registro de cada petición (trazabilidad) y
   parada en cuanto haya una señal → el operador valida.
4. **Presupuesto de tokens** por programa y por día; prioridad por bounty máximo × superficie fresca.

Útil en los programas `forbidden`, donde la automatización no llega.

## 5. 🟡 Motor n-day y replicación de bugs OSS

> **v1 hecha (26/11/2026)** en `ah/nday.py`:
> - Versiones del inventario → CVE vía NVD (`virtualMatchString` respeta rangos; caché de 7 días; API key opcional en `config.yaml: nvd.api_key`).
> - Exclusión de CVEs de DoS, que están prohibidos en todos los programas.
> - Marca KEV.
> - Contexto de SO/servidor para avisar de backports de distro.
> - retire.js sobre los JS archivados.
> - `hunter.py replicate <CVE>` y botón **Replicar CVE** en Inventario: producto y rango → hosts en rango por programa, KEV, template de nuclei disponible, si el activo está permitido y el embargo. Genera novedad y hallazgo.
>
> Pendiente:
> - Patch-diff con Claude → template propio.
> - Versiones más finas (rutas de versión por producto, hashes de estáticos).
> - Feeds GHSA/OSV en tiempo real.

Objetivo: cuando sale un fallo en un proyecto open source, saber en minutos qué hosts en scope son
vulnerables y comprobarlo con **una** petición cuando la política lo permita.

1. **Versiones exactas**:
   - `retire.js` para librerías JS.
   - Wappalyzer con versión.
   - Rutas de versión conocidas por producto (`/api/version`, `readme.html`, hashes de ficheros estáticos).
   - Banners que Shodan ya indexa.
2. **Feeds de vulnerabilidades**: OSV, GHSA, NVD (CPE), CISA KEV, avisos de vendors,
   nuevos templates de nuclei, exploit-db.
3. **Matcher CPE/versión** contra el inventario → candidatos con **rango de versiones afectado**.
4. **Patch-diff con Claude**: dado el commit que arregla un fallo, Claude extrae el patrón y genera
   un template de nuclei **no destructivo** de detección. Se revisa y se guarda en `templates/`.
5. **Embargo**: respetar `nday_embargo_days` (muchos programas no premian CVEs de <30 días)
   → "aviso programado" para cuando venza.
6. **Modo replicación**: `hunter.py replicate <CVE|URL del advisory>` → producto, versiones,
   hosts afectados, template y plan de verificación.

## 6. 🟡 Más herramientas, por nivel de política

> **Hecho (01/12/2026)** en `ah/scans/` (rama `feat/escaneos-nuevos`):
> - Registro de escaneos: cada uno declara `name`, `level` (pasivo/ligero/activo), `applies` (todos/plataformas/clientes), función y `every_days`.
> - Guardián `scans.allowed()`: pasivo siempre; ligero si `probe_allowed`; activo si `active_allowed` y, en plataformas, además con el escaneo nombrado en `extra_scans` de la política (solo Claude lo escribe). `forbidden_tests` veta por nombre o etiqueta. Programa en pausa: nada.
> - **`cdn`** (ligero): DNS (CNAME, A, rangos de Cloudflare) + cabeceras de httpx → hosts de la misma marca sin la CDN del resto; 1 GET al candidato y 1 al gemelo protegido; misma app → hallazgo `cdn-bypass` (medium) con evidencia.
> - **`apis`** (ligero): ≤ 6 rutas de especificación + 1 introspección GraphQL (lectura) por host, ≤ 40 hosts; endpoints a `passive` (`api`, `api_spec`).
> - **`auditoria`** (activo, solo clientes con modo activo y firma vigente): katana -d 2, nuclei -dast (sin dos/intrusive/bruteforce/default-login), ffuf con 254 rutas (tope 2000), TLS y cabeceras, CORS, open redirect, naabu top 100 (connect, `-ec`). Herramientas vigiladas con el canario 429.
> - Fase `extra` en el progreso; resultados en `data/programs/<slug>/scans.json` y en la ficha ("Lo que hay que mirar").
> - Pendiente: probar contra un cliente real autorizado; ffuf y naabu (con `libpcap-dev`) sin instalar en WSL.


| Nivel | Herramientas nuevas |
|---|---|
| Pasivo (siempre) | `gau`, `waybackurls`, `uncover`, `asnmap`, `certstream`, `trufflehog`, `semgrep` (repos), `retire.js`, `dnsx -cname` + fingerprints de takeover (`subzy`/`nuclei -tags takeover` offline) |
| Ligero (`passive_probe_ok`) | `gowitness`, `jsluice`, `katana -d 1 -rl 1`, comprobaciones de un fichero (`security.txt`, `.well-known`) |
| Activo (`allowed`/`limited`) | `nuclei -as` (ya), `nuclei -dast` sobre URLs con parámetros, `ffuf` con listas pequeñas, `arjun`, `x8` (parámetros ocultos), `dalfox` (XSS), `crlfuzz`, comprobaciones CORS y de `open redirect` |
| Repos y código | `semgrep` + reglas propias, `osv-scanner` (ya), `gitleaks` (ya) con filtro de falsos positivos |

Cada herramienta se declara con su **nivel**, y el guardián de política decide si puede correr
(ver §9, *ToolPlugin*).

## 7. 🟡 Móvil y binarios

> **APK hecho (26/11/2026)** en `ah/mobile.py`:
> - el operador deja el APK/XAPK en `data/programs/<slug>/apk/`. **No se descargan binarios de mirrors de terceros** (regla de seguridad).
> - jadx decodifica manifest y recursos (`--no-src`, segundos) y se escanean las strings de los `classes*.dex`; decompilación completa opcional (`mobile.full_decompile`). APK de 80 MB: 32 s. Nunca se ejecuta.
> - Del manifest se extrae: debuggable, allowBackup, cleartext, componentes exportados sin permiso y deeplinks.
> - Del código propio (sin librerías de terceros) se extraen endpoints en scope (al inventario y a Novedades), secretos (AWS, Stripe, GitHub, SendGrid, claves privadas, genéricos sin placeholders) y Firebase.
> - MobSF sigue siendo opcional sobre los mismos APK.
>
> Pendiente: IPA, Ghidra headless para binarios de escritorio.

- **Android**:
  - `apkeep` → `jadx` + `apkleaks` + MobSF estático.
  - Extraer **endpoints, claves y deeplinks** y añadir al inventario los hosts nuevos que estén en scope.
  - Firebase/Google API keys mal restringidas.
- **iOS**: IPA descifrada (si el operador la aporta) → `class-dump`, strings, plist, ATS.
- **Binarios de escritorio** en scope (p. ej. clientes VPN): Ghidra headless con scripts para
  buscar funciones peligrosas y librerías con CVE.
- **Repos en scope**: ya hay `osv-scanner` y `gitleaks`; añadir `semgrep` y reglas por lenguaje.

## 8. ✅ Hallazgos: de ruido a informe

> **Hecho (26/11/2026)** en `ah/findings.py`:
> - Score 0–100 = severidad + fuente + bounty + frescura − ruido.
> - Pistas de falso positivo: rutas de test, docs o ejemplos; placeholders; CVE sin verificar; 'non qualifying' del programa.
> - 8 estados con notas.
> - Agrupación por patrón en el panel.
> - Borrador de informe `.md` en formato YWH con checklist previo al envío.
> - El triaje de Claude recibe los hallazgos ordenados por score y salta los cerrados.
>
> **Hecho (30/11/2026)** en `ah/verify.py` — menos falsos positivos:
> - Re-verificación automática de cada hallazgo nuevo de nuclei (misma plantilla, misma URL, mismo rps/UA,
>   solo con `active_allowed`): se reproduce → `verificado`; no → `inestable` (cerrado). Máx. `fp.reverify_max`/ronda.
> - Silenciado aprendido: regla descartada ≥3 veces en ≥2 programas → sus nuevos entran `silenciado` (reversible).
> - Métrica de ruido por (fuente, regla) en `/api/noise` + tabla en Hallazgos con Silenciar/Reactivar.
> - Nuevo vs recurrente (`seen_count`) en la lista, la ficha y "Lo que hay que mirar".
>
> Pendiente: re-verificar también otras fuentes (p. ej. un GET para `wayback-file`/`retire` respetando
> `probe_allowed`) y usar el % de ruido para bajar el score de reglas ruidosas antes de que se silencien.
>
> **Informe PDF de cliente (30/11/2026)** en `ah/report.py` (`feat/informe-automatico`): botón *Generar informe* en la
> ficha de cada `cliente-*` → `Auditoría de seguridad — <Empresa>.pdf` con la estructura de la plantilla, instantánea JSON
> por informe y sección "Cambios desde el informe anterior". Pendiente: campo `concern` (preocupación del cliente) en el
> formulario de alta, estado `corregido` explícito y TLS en el anexo (requiere `httpx -tls-grab`).

- **Deduplicado y agrupado**: mismo patrón en N hosts → 1 candidato.
- **Scoring**: severidad × valor del asset × bounty del programa × si es explotable (KEV/exploit) ×
  frescura × si el programa lo excluye (`non_qualifying`).
- **Estados**: nuevo → triado → verificado → reportado → aceptado/duplicado/informativo, con notas.
- **Borrador de informe** con la plantilla de la carpeta (`Plantilla_Informe_Pentest.pdf`) o el
  formato de YWH: pasos, PoC, impacto, CVSS sugerido. El operador revisa y envía.
- **Métricas**: tasa de falsos positivos por herramienta, para retirar las que solo meten ruido.

## 9. Arquitectura objetivo: componentes → servicios

### Recomendación honesta
Con un solo usuario y un PC, una red de microservicios desde el día 1 añade más complejidad
(despliegue, red, depuración) que beneficio. El camino que escala sin romper nada:

1. **Fase A, monolito modular con puertos y adaptadores (hexagonal)**: interfaces claras dentro
   del mismo proceso.
2. **Fase B, workers desacoplados por un bus de eventos** (Redis Streams o NATS) en Docker Compose.
3. **Fase C, servicios independientes** desplegables en un VPS o en varios nodos cuando haga falta
   (más programas, más plataformas, más IPs de salida).

El código de la fase A **ya es** el de la fase C: solo cambia el transporte (llamada local → evento).

### Componentes (bounded contexts)

```mermaid
flowchart LR
  subgraph Ingesta
    PW[platform-watcher<br/>YWH · H1 · Intigriti]
    VI[vuln-intel<br/>OSV · GHSA · NVD · KEV]
  end
  subgraph Gobierno
    SP[scope-policy<br/>scope · OOS · política]
    LLM[llm-gateway<br/>presupuesto · caché · prompts]
  end
  subgraph Ejecucion
    ORC[orchestrator<br/>DAG por programa]
    RL[rate-limiter<br/>token bucket por programa]
    EG[egress-guard<br/>proxy: scope + UA + rps]
    WP[workers pasivos]
    WL[workers ligeros]
    WA[workers activos]
  end
  subgraph Conocimiento
    INV[inventory<br/>hosts · tech · versiones]
    FND[findings<br/>dedupe · scoring · estados]
    ART[(artifact-store<br/>salidas · capturas · APK)]
  end
  subgraph Salida
    API[api-gateway + panel]
    NOT[notifier<br/>Telegram · email]
    EXP[exporter<br/>dossier ZIP/PDF]
  end
  PW -- program.changed --> SP --> ORC
  ORC --> WP & WL & WA
  WL & WA --> EG
  EG --> RL
  WP & WL & WA -- results --> INV & FND & ART
  VI -- advisory.published --> MATCH[nday-matcher] --> INV
  MATCH --> FND
  SP & FND --> LLM
  FND --> NOT
  INV & FND & ART --> API & EXP
```

### Patrones clave
| Patrón | Dónde | Por qué |
|---|---|---|
| **Hexagonal (puertos/adaptadores)** | Todo el dominio | Cambiar SQLite→Postgres, WSL→Docker o YWH→H1 sin tocar la lógica |
| **Plugin + Strategy** (`ToolPlugin`) | Herramientas | Cada herramienta declara nombre, nivel de política, entradas/salidas y parser; añadir una = 1 fichero |
| **Policy Enforcement Point** | `scope-policy` + `egress-guard` | Ninguna petición sale sin pasar por scope, OOS, UA y rate-limit, **ni siquiera si un plugin tiene un bug** |
| **Proxy de salida (egress)** | `egress-guard` | Toda la salida de las herramientas por un proxy local que inyecta las cabeceras, aplica el rate-limit y bloquea lo que esté fuera de scope |
| **Token bucket centralizado** | `rate-limiter` | El límite es por programa aunque haya 10 workers en paralelo |
| **Pipeline como DAG** | `orchestrator` | Etapas con dependencias, reintentos e idempotencia; reanudar tras un corte (batería) |
| **Event-driven (pub/sub) + Outbox** | Bus | Desacopla productores y consumidores sin perder eventos |
| **Repository** | Persistencia | Acceso a datos testeable e intercambiable |
| **CQRS ligero** | Panel | Lecturas desde vistas precalculadas; el panel nunca bloquea el pipeline |
| **Circuit breaker** | Llamadas externas | Si una API (YWH, Shodan) falla, no tumba la ronda |
| **Anti-corruption layer** | `platform-watcher` | Traduce cada plataforma (YWH, H1…) a un modelo común `Program/Scope/Rules` |

### Infraestructura por fases
| | Fase A | Fase B | Fase C |
|---|---|---|---|
| Ejecución | Python + WSL | Docker Compose (un contenedor por worker) | VPS / varios nodos |
| Datos | SQLite | Postgres | Postgres gestionado + réplicas |
| Artefactos | Disco | MinIO (S3 local) | S3 |
| Bus | Llamadas locales | Redis Streams / NATS | NATS JetStream |
| Panel | `http.server` | FastAPI + frontend por componentes (Svelte/React) | + autenticación (passkey) y acceso por Tailscale |
| Observabilidad | Log | Logs estructurados + métricas Prometheus | Grafana + alertas |

## 10. Calidad y operación

> **Hecho (26/11/2026):**
> - 81 tests `pytest` (scope con casos reales de YWH, política y gate de activo, clasificación pasiva, heurísticas del dossier, seguridad del panel).
> - `ruff`.
> - GitHub Actions en cada PR/push a `dev` y `main`.
>
> Los tests ya cazaron un fallo real: el wildcard `*. vfsevisa.id` con espacio perdía los subdominios.

- **Tests**:
  - `pytest` para `scope.py` (casos reales de YWH) y `policy.py` (heurística y gate).
  - Parsers de herramientas probados con fixtures.
  - Test de **"ninguna petición fuera de scope"**.
- **CI** en GitHub Actions: lint (ruff), tipos (mypy), tests en cada PR a `dev`.
- **Configuración**: `pydantic-settings`; secretos fuera del YAML (Windows Credential Manager / `.env`).
- **Reanudación**: checkpoints por etapa (httpx `-resume`) para sobrevivir a cortes y suspensiones.
- **Backups**: copia diaria de `data/` (cifrada) y retención de salidas crudas.
- **Auditoría**: registro de cada petición activa (programa, herramienta, destino, hora), útil si un
  programa pregunta por tu tráfico.
- **24/7**: VPS barato con IP dedicada (y la de casa intacta) o PC enchufado sin suspensión.

## 11. Más ideas

- **Puntuación de programas (ROI)**: bounty × superficie × frescura × competencia (reports_count)
  → "dónde cazar hoy".
- **Hacktivity y duplicados**: leer lo divulgado para no reportar lo ya conocido y aprender patrones.
- **Notas por programa** en el panel (cuentas de test, ideas, callejones sin salida).
- **Gestor de cuentas de test** (alias `@yeswehack.ninja`) sin guardar contraseñas en claro.
- **Calendario de embargos y ventanas de prueba** (p. ej. Buildexample tiene ventanas horarias).
- **Base de conocimiento**: técnicas que funcionaron, con plantillas reutilizables.
- **Modo VDP**: incluir programas sin bounty solo para practicar o ganar reputación.
- **Exportar el inventario a Burp** (scope y sitemap) para el trabajo manual.
- **Panel móvil** (responsive + PWA) para revisar hallazgos desde el teléfono.

## 12. Fases propuestas

| Fase | Ramas | Resultado |
|---|---|---|
| **1. Sacar jugo a lo que hay** | `feat/dossier`, `feat/recon-pasivo`, `feat/novedades`, `ops/24x7` | Dossier descargable, recon pasivo completo en los 40 `forbidden`, alertas de activos nuevos |
| **2. Encontrar bugs** | `feat/claude-hunter`, `feat/nday-engine`, `feat/findings-lifecycle`, `feat/mobile` | Caza asistida, n-day con versiones exactas, hallazgos triados con borrador de informe |
| **3. Escalar** | `arch/hexagonal`, `arch/event-bus`, `arch/docker`, `feat/multiplatform` | Plugins, egress-guard, Docker Compose, HackerOne/Intigriti |
| **Continuo** | `chore/tests-ci` | Tests de scope/política y CI en cada PR |
