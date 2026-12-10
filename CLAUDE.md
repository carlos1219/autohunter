# AutoHunter — instrucciones para Claude

Antes de tocar nada lee **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** (qué hay hecho y por qué) y
**[docs/ROADMAP.md](docs/ROADMAP.md)** (qué falta). Actualiza ambos cuando termines una mejora:
marca lo hecho en el roadmap y refleja el nuevo estado en el contexto.

## Reglas que no se negocian
- Las **reglas de cada programa mandan**. Solo una política `source=claude` con `automation`
  `allowed`/`limited` habilita escaneo activo. Ante la duda: `forbidden`/`unknown`.
- Todo objetivo pasa por `Scope.allows()` (incluye OOS). Nada de fuerza bruta, DoS ni pruebas
  destructivas. UA/cabeceras obligatorias del programa siempre.
- Nunca enviar informes a YesWeHack: los valida y envía el operador.
- `data/` y `config.yaml` nunca se suben al repo.
- Gasta pocos tokens: trabaja con resúmenes (`rules-digest`, cola de triaje), no con salidas crudas.

## Flujo de trabajo
- `main` = estable (lo ejecuta la carpeta estable y la tarea programada).
- Desarrollo en un worktree aparte, rama `feat/<x>` desde `dev`,
  PR hacia `dev`; cuando el operador lo aprueba, `dev` → `main` y `git pull` en la carpeta estable.
- Antes de cada PR: `ruff check . && pytest` (lo exige el CI). Todo cambio en scope/política/panel lleva test.
- Probar el panel de la rama con `run_dev_panel.cmd` (puerto 8766, datos reales, sin bot).
- Idioma: español. Tono directo.
