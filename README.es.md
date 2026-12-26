<h1 align="center">PAMv2</h1>

<p align="center"><strong>Acceso privilegiado sin secretos privilegiados.</strong><br>
Gestión de accesos privilegiados (PAM) de código abierto para personas y para agentes de IA: la
credencial llega al destino y nunca a quien la pide, y cada acción deja un registro que quien
la pide no puede modificar.</p>

<p align="center">
<a href="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/morandeirachema/PAMv2/actions/workflows/ci.yml/badge.svg"></a>
<a href="LICENSE"><img alt="Licencia: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue.svg"></a>
<a href="https://go.dev/"><img alt="Go" src="https://img.shields.io/badge/Go-1.26-00ADD8.svg?logo=go&logoColor=white"></a>
<a href="https://modelcontextprotocol.io"><img alt="MCP" src="https://img.shields.io/badge/MCP-2026--07--28%20%2B%20anteriores-7c3aed.svg"></a>
<a href="https://github.com/morandeirachema/PAMv2/wiki"><img alt="Wiki" src="https://img.shields.io/badge/docs-wiki-2c6d5c.svg"></a>
</p>

<p align="center">
<a href="#inicio-rápido">Inicio rápido</a> ·
<a href="https://github.com/morandeirachema/PAMv2/wiki">Documentación</a> ·
<a href="#capacidades">Capacidades</a> ·
<a href="#despliegue">Despliegue</a> ·
<a href="ROADMAP.md">Hoja de ruta</a> ·
<a href="SECURITY.md">Seguridad</a>
</p>

> ⚠️ **Alfa · con fines de aprendizaje.** PAMv2 es un proyecto educativo. Nadie ajeno al
> proyecto lo ha auditado y **no** está listo para producción. Léelo, ejecútalo, aprende de él,
> contribuye. No le confíes credenciales privilegiadas reales.
>
> 📖 **[Read it in English →](README.md)** · 📚 **[Wiki](https://github.com/morandeirachema/PAMv2/wiki)** · 🗺️ **[Hoja de ruta](ROADMAP.md)**

La documentación de referencia y la wiki están en inglés. Esta página resume el proyecto en
español.

<p align="center"><img alt="La consola de PAMv2: el menú principal de una pantalla verde IBM 5250" src="docs/img/portal-main-menu.svg" width="640"></p>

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
- **Estado.** La fase 37 de 38 está publicada ([hoja de ruta](ROADMAP.md)): un repositorio, un
  módulo de Go, una CI, un nombre, una bóveda, una base de datos, una identidad, un bróker de
  agentes, una auditoría, un programa, un paquete para cada trabajo, un nombre por persona, una
  revisión del conjunto, claves que dicen lo que son, inicio de sesión a fondo, una sola vista
  del riesgo, lo que las auditorías dejaron abierto, cerrado, y las ejecuciones con software real
  como CI (una actualización desde la v0.1.1 en cada push), los grupos como sujetos de
  concesión, el registro buscado y conservado, una cuenta para muchos objetivos, los
  certificados en la puerta, un depósito cifrado de los secretos, túneles a lo que no habla
  ningún protocolo que PAMv2 conozca, una compilación FIPS con un único perfil de cifrado para
  ambas compilaciones, los grupos que envía el proveedor de identidad por SCIM, tres pruebas
  más con software real en la CI, la cabecera firmada del registro exportada de forma
  programada, un aviso firmado cuando rota un secreto, una clave de CA de SSH que no sale de
  un HSM ni de Vault, las claves SSH que hay en los objetivos, encontradas, y sesiones de
  MySQL, sesiones web a consolas propias, shells en pods de Kubernetes y pruebas en
  almacenamiento de una sola escritura, grupos del directorio justo a tiempo, cuentas de MySQL
  creadas por sesión (y MariaDB), una clave permanente retirada a partir de un hallazgo, con
  la aprobación de un segundo administrador, el linaje de un agente, leído en un solo sitio,
  y una credencial borrada que puede volver. La fase 38 está planificada: una contraseña que
  cambia a la hora que eligió su responsable. La última
  versión es la v0.4.7, firmada y atestiguada ([changelog](CHANGELOG.md)): lo borrado
  se puede guardar y recuperar, y las tareas de fondo ya no detienen el servidor. `pam-server` es el único binario, y ejecuta el bróker de
  agentes en su proceso cuando se le da el archivo de política del bróker.
- **Pruébalo.** Arranca en un minuto y sin base de datos: mira
  [Inicio rápido](#inicio-rápido).
- **Sigue leyendo.** La [wiki](https://github.com/morandeirachema/PAMv2/wiki) para una visita
  guiada y el [índice de documentación](docs/README.md) para los documentos de referencia.

## Por qué PAMv2

Una credencial privilegiada que una persona puede leer se puede copiar, guardar, robar con un
engaño o reutilizar. Una que puede leer un agente de IA está a una inyección de instrucciones
de usarse para algo que nadie pidió. Las bóvedas que entregan el secreto a quien tiene permiso
para pedirlo solo cambian el problema de sitio. PAMv2 le quita la credencial a los dos tipos de
solicitante:

> **Confía en el punto de control, no en quien pide.**

Toda acción privilegiada pasa por un punto de control que guarda el secreto, decide si la
acción está permitida, la ejecuta y devuelve solo el resultado, con un registro que el
solicitante no puede modificar.

| | |
|---|---|
| 🔐 **Quien pide nunca tiene el secreto** | Las credenciales se abren justo a tiempo, dentro de la pasarela, y se inyectan en la conexión con el destino. Las pruebas lo demuestran contra un servidor que acepta *solo* la contraseña guardada en la bóveda. |
| 🧾 **Todo deja evidencia** | Las sesiones se graban y su huella entra en la auditoría. Cada llamada de un agente se escribe en una cadena de hashes *antes* de ejecutarse, y se rechaza si no se puede escribir. Todo uso de un secreto de la bóveda contra un destino, sea una sesión entera o una sola orden, se registra antes de abrir el secreto. |
| 🤖 **Pensado para agentes tanto como para personas** | Una puerta MCP con política por llamada sobre quién llama, qué herramienta y con qué argumentos; una regla puede dejar la llamada en espera hasta que una persona la apruebe. |
| 🧩 **Una sola pila, sin dispersión** | Un lenguaje, una base de datos (PostgreSQL), un repositorio, una CI. Se despliega como código: Docker Compose, Kubernetes, Helm, Terraform o un appliance virtual. |
| 🔍 **Legible de principio a fin** | El sistema entero, sus documentos de diseño, sus autoauditorías y sus 385 fases de historia están en este repositorio. Está hecho para estudiarse. |

## Dos puertas, un punto de control

| | Personas | Agentes de IA |
|---|---|---|
| **Programa** | `pam-server`: el servidor | `pam-server`: el bróker de agentes, activo cuando se le da su archivo de política (`PAM_POLICY_FILE`) |
| **Unidad de privilegio** | Una sesión: un flujo interactivo en el que escribe una persona | Una llamada a una herramienta: tipada, acotada, decidida de una en una |
| **Cómo se conecta** | `ssh`, un navegador, `psql`, operaciones al estilo de `kubectl`, RDP y VNC en la consola | Cualquier cliente MCP, por HTTP |
| **Quién decide** | Roles, perfiles a medida, cajas fuertes, aprobaciones, franjas horarias, MFA | Una política sobre quién llama, qué herramienta y con qué argumentos; una regla puede exigir a una persona |
| **Qué se registra** | La propia sesión (la grabación del terminal, las sentencias de una base de datos), con su huella en la auditoría | Cada llamada, escrita en una cadena de hashes antes de ejecutarse |
| **Dónde vive** | La raíz del repositorio: [`cmd/`](cmd), [`internal/`](internal), [`deploy/`](deploy), [`docs/`](docs) | [`internal/agents/`](internal/agents), y sus documentos en [`docs/`](docs/AGENT-BROKER.md) |
| **Su página** | [El servidor](docs/SERVER.es.md) | [El bróker de agentes](docs/AGENT-BROKER.md) (en inglés) |

```mermaid
flowchart LR
    person["Persona<br/>ssh · navegador · psql"]
    agent["Agente de IA<br/>cualquier cliente MCP"]

    subgraph pamv2["PAMv2 · pam-server"]
        direction TB
        server["<b>El servidor</b><br/>pasarela de sesiones · bóveda · rotación<br/>aprobaciones · consola 5250 · API REST"]
        broker["<b>El bróker de agentes</b><br/>puerta MCP · política · aprobaciones<br/>pasarela a otros MCP"]
        db[("PostgreSQL<br/>una base de datos, una auditoría")]
        server --- db
        broker --- db
    end

    targets["Destinos<br/>Linux · Windows · bases de datos<br/>Kubernetes · API HTTP · servidores MCP"]

    person -- "sesión, sin credencial" --> server
    agent -- "llamada, sin credencial" --> broker
    server -- "credencial inyectada justo a tiempo" --> targets
    broker -- "credencial inyectada justo a tiempo" --> targets
```

Un solo binario ejecuta los dos. El bróker de agentes arranca en el proceso de `pam-server`
cuando se le da su archivo de política, con una bóveda, una base de datos, un inicio de sesión,
un inventario y una auditoría; su consola está en `/agents/` en el puerto del servidor, y su
puerta MCP tiene un puerto propio. La [hoja de ruta](ROADMAP.md) quitó la duplicación fase a
fase, y cada fase dejó las dos mitades funcionando. Los documentos del bróker de agentes están en
[`docs/`](docs/AGENT-BROKER.md), junto a los del servidor, y sus ejemplos en
[`deploy/agent-broker/`](deploy/agent-broker/README.md).

## Capacidades

### Para personas: `pam-server`

| Área | Qué hace |
|---|---|
| **Pasarela de sesiones** | Intermedia SSH, PostgreSQL, SQL Server, WinRM, telnet y operaciones de Kubernetes, además de RDP, VNC y SSH en el navegador. Quien opera se autentica en PAMv2; la credencial del destino se inyecta y nunca se muestra. |
| **Identidad y acceso** | Cuatro roles integrados y perfiles de permisos a medida; inicio de sesión con Active Directory, Entra ID, OIDC y SAML 2.0, con mapeo de grupos y MFA; cajas fuertes, franjas horarias y concesiones por destino. |
| **Aprobaciones y acceso de emergencia** | Solicitudes de acceso con aprobadores; acceso de emergencia con quórum M de N; acceso de terceros con concesiones acotadas en el tiempo y aprobadas por el cliente. |
| **Bóveda y rotación** | Cifrado de sobre (una clave por secreto, envuelta por una KEK local, de Vault Transit, de AWS KMS o PKCS#11); rotación, descubrimiento y conciliación de credenciales; préstamo y devolución. |
| **Grabación y supervisión** | Grabación de sesiones, supervisión en vivo y una lista de órdenes prohibidas aplicada allí donde se ve una orden concreta. |
| **Auditoría e integraciones** | Una auditoría que delata la manipulación, exportación OCSF para un SIEM, métricas, alertas, correspondencia con NIS2, guía para entornos OT. |
| **Experiencia de operación** | Una consola de pantalla verde IBM 5250 pensada para el teclado y una API REST. |

Detalles: **[el servidor](docs/SERVER.es.md)**.

### Para agentes de IA: el bróker de agentes

| Área | Qué hace |
|---|---|
| **Puerta MCP** | La revisión 2026-07-28, sin estado, petición a petición, y las anteriores mediante `initialize` y una sesión, en la misma dirección. |
| **Decisión por llamada** | Quién llama se verifica con la propia clave del agente; los argumentos se comprueban contra el esquema de la herramienta; política sobre quién llama, qué herramienta y qué argumentos; gana la primera regla que coincide, y sin coincidencia se deniega. |
| **Herramientas nativas** | `ssh_exec`, `db_query` (PostgreSQL y SQL Server), `http_call`, `k8s_get`, `k8s_logs`, `k8s_rollout_restart`, `winrm_exec`, y las herramientas de cualquier servidor MCP ascendente, fijadas y comprobadas de nuevo en cada llamada. |
| **Personas en el circuito** | Una regla puede dejar una llamada en espera hasta que decida un aprobador, desde la consola, una API o un enlace firmado; el principio de los cuatro ojos excluye a todos los que están detrás de la llamada. |
| **Evidencia** | Una auditoría encadenada escrita *antes* de ejecutar, paquetes de evidencia firmados y verificables sin conexión, y envío OCSF a un SIEM. |

Detalles: **[el bróker de agentes](docs/AGENT-BROKER.md)**.

### Lo que todavía no es cierto

Para que nadie lo dé por hecho:

- La v0.4.7 es una versión preliminar, y PAMv2 es alfa: la fusión está hecha, y salir de alfa es
  decisión del mantenedor. La v0.1.0 fue la última
  versión con `pam-broker` y su imagen; un despliegue que los usa, o uno hecho con los nombres
  de los predecesores, se traslada como explica [deploy/UPGRADING.md](deploy/UPGRADING.md).
- El bróker de agentes propio del servidor, más pequeño y anterior a la fusión, ya no existe:
  `pam-server` ejecuta en su lugar el bróker de agentes en su propio proceso, y
  [deploy/UPGRADING.md](deploy/UPGRADING.md#phase-5-step-4-the-servers-own-broker-gives-way) dice qué cambia un despliegue que lo usaba.
- Nadie ajeno al proyecto ha auditado PAMv2. Las [autoauditorías](docs/SECURITY-GAPS.md)
  recogen lo que el proyecto encontró en sí mismo, incluidos sus errores. No hay
  ningún hallazgo abierto.
- La CI actualiza una v0.1.1 con datos en cada push, y ejecuta un cliente
  OpenSSH real, un clúster de Kubernetes real y SQL Server con un certificado propio contra lo
  que construye (fase 15), y desde la fase 24 un controlador real de SQL Server a través de la
  pasarela del servidor, la extensión del navegador en un Chrome real y External Secrets
  Operator en un clúster real. Sin ejecutar en ningún sitio: SCIM desde un proveedor real, el modo TLS
  `strict` de SQL Server (necesita SQL Server en Windows) y una llave FIDO2 en el proxy.

## Destinos compatibles

| Destino | Servidor (personas) | Bróker de agentes (agentes) |
|---|:---:|:---:|
| Linux / Unix por SSH | ✅ sesiones, SFTP | ✅ `ssh_exec` |
| PostgreSQL | ✅ sentencias auditadas | ✅ `db_query` |
| SQL Server | ✅ | ✅ `db_query` |
| Windows por WinRM | ✅ | ✅ `winrm_exec` |
| Kubernetes | ✅ operaciones concretas | ✅ `k8s_get`, `k8s_logs`, `k8s_rollout_restart` |
| RDP y VNC | ✅ en el navegador | — |
| Equipos de red por telnet | ✅ desactivado por defecto: telnet no cifra | — |
| API HTTP | — | ✅ `http_call` |
| Servidores MCP ascendentes | — | ✅ herramientas fijadas |

## Despliegue

Todo es infraestructura como código: nada se aplica a mano.

| Opción | Para | Dónde |
|---|---|---|
| **Demo en memoria** | Probarlo en un minuto, sin base de datos | [Inicio rápido](#inicio-rápido) |
| **Docker Compose** | Un solo equipo con un PostgreSQL endurecido | [`deploy/docker/`](deploy/docker/README.md) |
| **Kubernetes** | Un clúster, con manifiestos validados en la CI | [`deploy/k8s/`](deploy/k8s/README.md) |
| **Helm** | `pam-server` como chart | [`deploy/helm/pamv2/`](deploy/helm/pamv2/README.md) |
| **Terraform** | `pam-server` en Kubernetes, como módulo, y un módulo de ejemplo para un PostgreSQL gestionado | [`deploy/terraform/`](deploy/terraform/README.md) |
| **Appliance virtual** | Una máquina virtual para importar, construida sin intervención y sin secretos incluidos | [`deploy/ova/`](deploy/ova/README.md) |

Compose, los manifiestos, el chart y el módulo de Terraform activan el bróker de agentes con su
archivo de política. Cómo elegir entre ellas, y qué necesita cualquier despliegue:
[`deploy/`](deploy/README.md); los ejemplos de política, emisores y detecciones del bróker de
agentes están en [`deploy/agent-broker/`](deploy/agent-broker/README.md).
Paso a paso: **[Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment)** en la
wiki. Si actualizas un despliegue anterior a PostgreSQL 19:
[`deploy/docker/README.md`](deploy/docker/README.md#upgrading-from-postgresql-17-or-18).

## Seguridad por diseño

| Principio | En la práctica |
|---|---|
| **Los secretos nunca salen como dato** | Un secreto guardado no se serializa nunca hacia un cliente; el texto en claro solo existe dentro de la pasarela, entre la última barrera y la conexión. |
| **Fallar cerrado** | Una configuración errónea o una política que no carga detienen el programa. Nada que vaya a usar un secreto de la bóveda contra un destino ocurre si no se puede registrar antes. |
| **Autorizar en cada puerta** | Una única matriz de capacidades decide para cada ruta y conexión; una nueva forma de llegar a un destino debe nombrar su acción. |
| **Tiempo constante donde importa** | Las comparaciones de claves y secretos usan comparación en tiempo constante; la clave de emergencia solo se configura como hash. |
| **Verificado con pruebas, no con afirmaciones** | Las rutas críticas para la seguridad se demuestran de punta a punta contra servidores en proceso, y la CI ejecuta `staticcheck`, `govulncheck`, `gosec` y el detector de carreras en cada cambio. |

Las invariantes están en la [arquitectura de bajo nivel](docs/ARCHITECTURE-LOW-LEVEL.md#6-security-relevant-invariants-do-not-regress)
y los hallazgos en las [autoauditorías](docs/SECURITY-GAPS.md). Comunica una vulnerabilidad en
privado: **[SECURITY.md](SECURITY.md)**.

## Inicio rápido

Para probarlo basta una instalación de Go (1.26 o posterior), sin base de datos: usa su almacén
en memoria cuando `PAM_DATABASE_URL=memory`.

**El servidor**, para personas:

```bash
go build ./cmd/pam-server
export PAM_MASTER_KEY=$(./pam-server -genkey) PAM_API_KEY=demo-key PAM_DATABASE_URL=memory
./pam-server        # consola y API REST en :8080, pasarela SSH en :2222
```

`curl http://localhost:8080/healthz` dice si está en marcha. Abre `http://localhost:8080/`,
entra con `demo-key`, da de alta un destino y una credencial, y conéctate a través de la
pasarela usando la clave de la API como contraseña de SSH:

```bash
ssh -p 2222 root@web-01@localhost
```

**El bróker de agentes**, para agentes de IA, es el mismo programa, arrancado con su archivo
de política:

```bash
PAM_POLICY_FILE=deploy/agent-broker/policy.example.yaml ./pam-server
# el servidor como arriba, y el bróker de agentes: su consola en http://localhost:8080/agents/
# (menú principal 43), y la puerta MCP en :8081
```

Crea un agente y concédele un destino (el [manual](docs/AGENT-BROKER-MANUAL.md) lo recorre paso
a paso) y apunta cualquier cliente MCP a `http://localhost:8081/mcp` con
`Authorization: Bearer <clave del agente>`.

Para un despliegue real con PostgreSQL, mira
**[Deployment](https://github.com/morandeirachema/PAMv2/wiki/Deployment)** en la wiki.

## Hoja de ruta

Cada fase funciona de principio a fin: se ejecuta, pasa sus pruebas y se despliega como código.

| Fase | Qué | Estado |
|---|---|---|
| 0 | **Un repositorio.** Las dos historias, un módulo de Go, una CI, una documentación de producto | ✅ |
| 1 | **Un nombre, primera versión.** Imágenes, chart y binarios con el nombre de PAMv2; una versión firmada de los dos programas, la v0.1.0 | ✅ |
| 2 | **Una bóveda.** El bróker de agentes adopta el cifrado de sobre del servidor y sus proveedores de claves | ✅ |
| 3 | **Un almacén.** Una base de datos PostgreSQL y una historia de migraciones | ✅ |
| 4 | **Una identidad.** Los mismos usuarios, roles e inicio de sesión para los dos programas | ✅ |
| 5 | **Un bróker de agentes.** El bróker pequeño del servidor deja paso al del bróker de agentes | ✅ |
| 6 | **Una auditoría.** Un registro encadenado, un mapeo OCSF, un envío a un SIEM | ✅ |
| 7 | **Un programa.** Una consola, una configuración, un binario; `agentbroker/` desaparece | ✅ |
| 8 | **Uno de cada.** Ningún par de paquetes hace el mismo trabajo; `api`, `store`, `config` y `web` del bróker de agentes quedan como su mitad | ✅ |
| 9 | **Un nombre por persona.** Todas las fuentes de inicio de sesión nombran igual a las personas; permisos y segundos factores lo siguen (cierra CX) | ✅ |
| 10 | **La fusión revisada.** Una autoauditoría fechada de las costuras que dejó la fusión | ✅ |
| 11 | **Claves que dicen lo que son.** Claves de agente con prefijo, un límite a su vida, tokens que cada persona crea para sí | ✅ |
| 12 | **Inicio de sesión a fondo.** Duración e inactividad de la sesión, una ventana para el segundo factor, recuperación del factor, claves SSH en el proxy | ✅ |
| 13 | **Una vista del riesgo.** Personas y agentes ordenados juntos por privilegio, hallazgos filtrados, un motor de puntuación | ✅ |
| 14 | **Lo que las auditorías dejaron abierto.** Los cinco hallazgos abiertos de la autoauditoría, cada uno cerrado con una prueba | ✅ |
| 15 | **Ejecutarlo donde va a ejecutarse.** La actualización, las bases de datos antiguas y clientes reales, en un despliegue real; después, una versión | ✅ |
| 16 | **Grupos como sujetos de un permiso.** Un permiso y una pertenencia a una caja fuerte nombran un grupo del directorio | ✅ |
| 17 | **El registro, buscado y conservado.** Sesiones pasadas y ejecuciones de agentes por quién, objetivo y cuándo; una retención que la cadena admita | ✅ |
| 18 | **Una cuenta, muchos objetivos.** Una cuenta compartida guardada una vez y rotada una vez | ✅ |
| 19 | **Certificados en la puerta.** El certificado X.509 de una persona en la consola, el X.509-SVID de un agente en `/mcp` | ✅ |
| 20 | **Secretos que sobreviven al PAM.** Una exportación de custodia programada, sellada para una clave que PAMv2 no tiene | ✅ |
| 21 | **Túneles hacia lo que no habla un protocolo que PAMv2 conozca.** Un objetivo `tcp` tras las mismas puertas, capturado | ✅ |
| 22 | **Una compilación FIPS.** El mismo código compilado con el módulo FIPS 140-3 de la herramienta de Go | ✅ |
| 23 | **Los grupos, desde el proveedor.** Los grupos de SCIM y sus miembros pasan a ser los grupos de una persona; un administrador puede cambiarlos | ✅ |
| 24 | **Prueba con software real, segunda ronda.** La pasarela de SQL Server, la extensión del navegador y External Secrets Operator, cada uno contra el software real en la CI | ✅ |
| 25 | **Puntos de control que salen del edificio.** La cabecera firmada del registro, exportada de forma programada, y el registro contrastado con ella | ✅ |
| 26 | **Una rotación avisa a quien depende de ella.** Un aviso firmado cuando rota un secreto, nunca el secreto | ✅ |
| 27 | **Una clave de CA de SSH que nunca sale de su HSM.** La autoridad de certificación firma mediante PKCS#11 o Vault | ✅ |
| 28 | **Las claves SSH permanentes, encontradas.** Las claves de los objetivos que la bóveda no gestiona, como hallazgos | ✅ |
| 29 | **Sesiones de MySQL.** Una pasarela de MySQL para las personas y `db_query` para los agentes | ✅ |
| 30 | **Sesiones web a consolas propias.** Una consola web de administración a través de PAMv2, con su inicio de sesión inyectado y cada petición registrada | ✅ |
| 31 | **Sesiones exec de Kubernetes para personas.** Un shell en un pod con un token hecho para la sesión | ✅ |
| 32 | **Pruebas en almacenamiento de una sola escritura.** Puntos de control, archivos y grabaciones en un bucket con Object Lock | ✅ |
| 33 | **Grupos del directorio justo a tiempo.** Una persona en un grupo del directorio durante una ventana aprobada | ✅ |
| 34 | **Cuentas de MySQL creadas por sesión.** Una cuenta por sesión, eliminada después; MariaDB probada | ✅ |
| 35 | **Una clave permanente retirada a partir de un hallazgo.** La retirada aprobada de una clave que el escaneo encontró | ✅ |
| 36 | **El linaje de un agente, leído en un solo sitio.** Quién es un agente, quién responde por él, por quién actuó, qué puede alcanzar y qué hizo | ✅ |
| 37 | **Una credencial borrada que puede volver.** Lo borrado se guarda sellado un tiempo, fuera del alcance de todas las puertas, y se recupera sin sus accesos de antes | ✅ |
| 38 | **Una contraseña que cambia a la hora que eligió su responsable.** Un calendario en una zona horaria con nombre, que se cumple dentro de su ventana o espera a la fecha siguiente | Planificada |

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
[hoja de ruta](docs/history/PAMvMCP-ROADMAP.md) y el [registro de cambios](docs/history/PAMvMCP-CHANGELOG.md) de
PAMvMCP.

## Comunidad y soporte

PAMv2 lo mantiene una persona y no tiene soporte comercial. Lo que sí ofrece:

- **Preguntas e ideas:** abre una incidencia; las [preguntas frecuentes](https://github.com/morandeirachema/PAMv2/wiki/FAQ) (en inglés) resuelven las habituales.
- **Contribuir:** [CONTRIBUTING.md](CONTRIBUTING.md) explica el flujo de trabajo, las comprobaciones de la CI y el estilo de la casa.
- **Vulnerabilidades:** en privado, como explica [SECURITY.md](SECURITY.md). No abras una incidencia pública para una.

## Licencia

Apache-2.0. Consulta [LICENSE](LICENSE) y [NOTICE](NOTICE).
