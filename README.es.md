<h1 align="center">PAMv2</h1>

<p align="center"><strong>Gestión de accesos privilegiados para personas y para agentes de IA.</strong><br>
Una bóveda, un punto de control, un registro: el secreto llega al destino y nunca a quien lo
pide, sea una ingeniera en un terminal o un agente que invoca una herramienta.</p>

<p align="center">
<a href="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg"></a>
<a href="LICENSE"><img alt="Licencia: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white"></a>
<a href="https://github.com/morandeirachema/PAMv2/wiki"><img alt="Wiki" src="https://img.shields.io/badge/docs-wiki-2c6d5c.svg"></a>
</p>

> ⚠️ **Alfa · con fines de aprendizaje.** PAMv2 es un proyecto educativo. Nadie ajeno al
> proyecto lo ha auditado y **no** está listo para producción. Léelo, ejecútalo, aprende de él,
> contribuye. No le confíes credenciales privilegiadas reales.
>
> 📖 **[Read it in English →](README.md)** · 📚 **[Wiki](https://github.com/morandeirachema/PAMv2/wiki)** · 🗺️ **[Hoja de ruta](ROADMAP.md)**

La documentación de referencia y la wiki están en inglés. Esta página resume el proyecto en
español.

---

## En pocas palabras

- **Qué es.** Un sistema de gestión de accesos privilegiados (PAM) de código abierto, en Go y
  PostgreSQL. Guarda las credenciales privilegiadas en una bóveda y se coloca entre quien pide
  el acceso y la máquina: autentica a quien lo pide, abre la credencial justo a tiempo, la usa
  él mismo y registra lo ocurrido.
- **Dos tipos de solicitante.** Una **persona** abre una sesión (SSH, RDP, una base de datos,
  Kubernetes) a través del **servidor**. Un **agente de IA** invoca una herramienta por
  [MCP](https://modelcontextprotocol.io) a través del **bróker de agentes**. Ninguno llega a
  tener el secreto.
- **De dónde viene.** PAMv2 es la fusión de dos proyectos del mismo mantenedor: PAMv1, un PAM
  general para personas, y PAMvMCP, un PAM solo para agentes de IA. Las dos historias están
  completas en este repositorio.
- **Estado.** La fase 0 de 7 está publicada ([hoja de ruta](ROADMAP.md)): un repositorio, un
  módulo de Go, una CI. Los dos programas siguen ejecutándose por separado, el servidor en la
  v0.0.82 y el bróker de agentes en la v0.1.70; las fases siguientes los funden en uno. Aún no
  se ha publicado nada con el nombre PAMv2.
- **Pruébalo.** Cada programa arranca en un minuto y sin base de datos: mira
  [Inicio rápido](#inicio-rápido).
- **Sigue leyendo.** La [wiki](https://github.com/morandeirachema/PAMv2/wiki) para una visita
  guiada y el [índice de documentación](docs/README.md) para los documentos de referencia.

## La idea

> **Confía en el punto de control, no en quien pide.**

Una credencial privilegiada que una persona puede leer se puede copiar, guardar, robar con un
engaño o reutilizar. Una que puede leer un agente de IA está a una inyección de instrucciones
de usarse para algo que nadie pidió. PAMv2 le quita la credencial a los dos. Toda acción
privilegiada pasa por un punto de control que guarda el secreto, decide si la acción está
permitida, la ejecuta y devuelve solo el resultado, con un registro que el solicitante no
puede modificar.

| | Personas | Agentes de IA |
|---|---|---|
| **Programa** | `pam-server` | `pamvmcp` |
| **Unidad de privilegio** | Una sesión: un flujo interactivo en el que escribe una persona | Una llamada a una herramienta: tipada, acotada, decidida de una en una |
| **Cómo se conecta** | `ssh`, un navegador, `psql`, operaciones al estilo de `kubectl`, RDP y VNC en la consola | Cualquier cliente MCP, por HTTP |
| **Quién decide** | Roles, perfiles a medida, cajas fuertes, aprobaciones, franjas horarias, MFA | Una política sobre quién llama, qué herramienta y con qué argumentos; una regla puede exigir a una persona |
| **Qué se registra** | La propia sesión (la grabación del terminal, las sentencias de una base de datos), con su huella en la auditoría | Cada llamada, escrita en una cadena de hashes antes de ejecutarse |
| **Dónde vive** | La raíz del repositorio: [`cmd/`](cmd), [`internal/`](internal), [`deploy/`](deploy), [`docs/`](docs) | [`agentbroker/`](agentbroker) |
| **Su página** | [El servidor](docs/SERVER.es.md) | [El bróker de agentes](agentbroker/README.md) (en inglés) |

## Cómo encaja

```mermaid
flowchart LR
    person["Persona<br/>ssh · navegador · psql"]
    agent["Agente de IA<br/>cualquier cliente MCP"]

    subgraph pamv2["PAMv2"]
        direction TB
        server["<b>pam-server</b><br/>pasarela de sesiones · bóveda · rotación<br/>aprobaciones · consola 5250 · API REST"]
        broker["<b>pamvmcp</b><br/>puerta MCP · política · aprobaciones<br/>auditoría encadenada · pasarela a otros MCP"]
        db[("PostgreSQL<br/>hoy, una base de datos cada uno")]
        server --- db
        broker --- db
    end

    targets["Destinos<br/>Linux · Windows · bases de datos<br/>Kubernetes · API HTTP · servidores MCP"]

    person -- "sesión, sin credencial" --> server
    agent -- "llamada, sin credencial" --> broker
    server -- "credencial inyectada justo a tiempo" --> targets
    broker -- "credencial inyectada justo a tiempo" --> targets
```

Hoy los dos programas comparten repositorio, módulo de Go y CI, y nada más: cada uno tiene su
formato de bóveda, su esquema de base de datos, su consola y sus ajustes. La
[hoja de ruta](ROADMAP.md) elimina esa duplicación fase a fase, y cada fase deja los dos
programas funcionando.

## Qué funciona hoy

**El servidor** (`pam-server`, el código que era PAMv1) intermedia SSH, PostgreSQL, SQL Server,
WinRM, telnet y operaciones de Kubernetes, además de RDP, VNC y SSH en el navegador. Lo rodean
roles y perfiles a medida; inicio de sesión con Active Directory, Entra ID, OIDC y SAML, con
MFA; aprobaciones y cajas fuertes; acceso de emergencia con quórum M de N; rotación y
descubrimiento de credenciales; grabación y supervisión en vivo de sesiones; una auditoría que
delata la manipulación, exportable en OCSF; y una consola de pantalla verde IBM 5250 pensada
para el teclado. Se despliega con Docker Compose, Kubernetes, Helm, Terraform o como appliance
virtual. Detalles: **[el servidor](docs/SERVER.es.md)**.

**El bróker de agentes** (`pamvmcp`, el código que era PAMvMCP) es un servidor MCP. En cada
llamada verifica quién llama, comprueba los argumentos contra el esquema de la herramienta,
decide según la política, escribe la intención en una cadena de hashes antes de ejecutar nada y
ejecuta en el lado del servidor. Sus herramientas alcanzan SSH, PostgreSQL y SQL Server, API
HTTP, Kubernetes y WinRM, y las herramientas de cualquier servidor MCP ascendente, fijadas y
comprobadas de nuevo en cada llamada. Se despliega con Docker Compose o Kubernetes. Detalles:
**[el bróker de agentes](agentbroker/README.md)**.

Lo que **todavía no** es cierto, para que nadie lo dé por hecho:

- Los dos programas no comparten bóveda, base de datos, usuarios ni auditoría.
- La imagen publicada del servidor sigue siendo `ghcr.io/morandeirachema/pamv1:0.0.82`. El
  bróker de agentes no tiene imagen publicada: se construye desde este repositorio.
- El servidor contiene además un bróker de agentes propio, más pequeño, anterior a la fusión.
  La hoja de ruta lo sustituye por el del bróker de agentes.

## Inicio rápido

Para probarlos basta una instalación de Go (1.26 o posterior), sin base de datos: cada uno usa
su almacén en memoria cuando `PAM_DATABASE_URL=memory`. Los dos escuchan en `:8080` por
defecto: ejecuta uno cada vez, o dale al segundo otra dirección con `PAM_LISTEN_ADDR`.

**El servidor**, para personas:

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey) PAM_API_KEY=demo-key PAM_DATABASE_URL=memory
./pam-server        # consola y API REST en :8080, pasarela SSH en :2222
```

Abre `http://localhost:8080/`, entra con `demo-key`, da de alta un destino y una credencial, y
conéctate a través de la pasarela usando la clave de la API como contraseña de SSH:

```bash
ssh -p 2222 root@web-01@localhost
```

**El bróker de agentes**, para agentes de IA:

```bash
cd agentbroker
go build ./cmd/pamvmcp
export PAM_MASTER_KEY=$(./pamvmcp -genkey) PAM_API_KEY=change-me-to-16-plus-chars \
       PAM_DATABASE_URL=memory PAM_POLICY_FILE=deploy/policy.example.yaml
./pamvmcp           # consola, API REST y la puerta MCP en :8080
```

Crea un agente y concédele un destino (el [manual](agentbroker/docs/MANUAL.md) lo recorre paso
a paso) y apunta cualquier cliente MCP a `http://localhost:8080/mcp` con
`Authorization: Bearer <clave del agente>`.

Para un despliegue real con PostgreSQL, mira
**[Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment)** en la wiki.

## Hoja de ruta

Cada fase funciona de principio a fin: se ejecuta, pasa sus pruebas y se despliega como código.

| Fase | Qué | Estado |
|---|---|---|
| 0 | **Un repositorio.** Las dos historias, un módulo de Go, una CI, una documentación de producto | ✅ |
| 1 | **Un nombre, primera versión.** Imágenes, chart y binarios con el nombre de PAMv2; una versión firmada de los dos programas | Planificada |
| 2 | **Una bóveda.** El bróker de agentes adopta el cifrado de sobre del servidor y sus proveedores de claves | Planificada |
| 3 | **Un almacén.** Un esquema de PostgreSQL y una historia de migraciones | Planificada |
| 4 | **Una identidad.** Los mismos usuarios, roles e inicio de sesión para los dos programas | Planificada |
| 5 | **Un bróker de agentes.** El bróker pequeño del servidor deja paso al del bróker de agentes | Planificada |
| 6 | **Una auditoría.** Un registro encadenado, un mapeo OCSF, un envío a un SIEM | Planificada |
| 7 | **Un programa.** Una consola, una configuración, un binario; `agentbroker/` desaparece | Planificada |

El plan completo, y lo que cada predecesor dejó abierto, está en **[ROADMAP.md](ROADMAP.md)**.

## Historia

PAMv2 no empezó en un repositorio vacío. Su rama `main` continúa la de PAMv1 (854 commits, 316
fases, última versión v0.0.82) y fusiona la de PAMvMCP (179 commits, 69 fases, última versión
v0.1.70) bajo `agentbroker/`. Cada commit conserva su hash, y todas las etiquetas de versión de
los dos proyectos están aquí con un prefijo: `pamv1/v0.0.82`, `pamvmcp/v0.1.70` y las
anteriores.

Los dos registros de ese trabajo se conservan tal como se escribieron: la
[hoja de ruta](docs/history/PAMv1-ROADMAP.md) y el
[registro de cambios](docs/history/PAMv1-CHANGELOG.md) de PAMv1, y la
[hoja de ruta](agentbroker/ROADMAP.md) y el [registro de cambios](agentbroker/CHANGELOG.md) de
PAMvMCP.

## Seguridad

PAMv2 es software alfa sin auditoría externa. Comunica una vulnerabilidad en privado, como
explica **[SECURITY.md](SECURITY.md)**; no abras una incidencia pública.

## Licencia

Apache-2.0. Consulta [LICENSE](LICENSE) y [NOTICE](NOTICE).
