> Configuración vigente (#3): [asistente técnico protegido sin Cron temporales](docs/setup-wizard.md). Sustituye las instrucciones históricas de enrolamiento/confirmación por Cron. Reutiliza instalación y motor; un único service permanente registra CLI y delega al worker existente.

> Autenticación vigente: [identidades técnicas independientes](docs/technical-auth.md). Las instrucciones previas de sesión/propietario POS y actor `tito:` quedan sustituidas; requiere nuevo ZIP y enrolamiento técnico.

# Tito DB Manager

## Entrega para hosting sin Terminal y política por entorno

[Instalación por ZIP, File Manager y Cron Jobs](docs/cpanel-installation.md). Actions construye un runtime con vendor desde composer.lock, manifest y SHA256; publicar código no instala ni habilita el hosting.

La configuración privada debe declarar `environment` como `development`, `staging` o `production`. `require_totp` es booleano estricto y true por defecto; producción no permite false. Solo desarrollo/staging realmente aislados pueden omitirlo con `isolated_environment=true`. El cliente no puede cambiar estos valores. Se mantienen autorización de propietario, sesión, revisión exacta, backup, gate y auditoría; la cola queda vinculada a la política.

`bin/hosting.php` proporciona diagnóstico y enrolamiento local por Cron. No es una ruta HTTP y no imprime la semilla: la entrega en un archivo privado temporal para el administrador. El worker sigue siendo CLI. Ver la guía antes de programar tareas.

Módulo PHP independiente para cargar un archivo SQL desde una aplicación, revisar su contenido y autorizar su ejecución con Google Authenticator. También consulta tablas, columnas, índices y relaciones de la BD configurada, sin devolver registros en esos endpoints.

**Estado: primera versión para integración y QA; deshabilitada por defecto.** Publicar este repositorio no despliega ni habilita acceso a ninguna base real. No contiene credenciales, datos de clientes ni respaldos. Los ejemplos de autenticación/mantenimiento fallan cerrados hasta conectarlos al anfitrión.

## Uso diario después de instalar

1. Entra con tu sesión existente, como responsable autorizado del sistema.
2. Selecciona un `.sql`. El archivo se almacena para revisión; todavía no se ejecuta.
3. Revisa todo el SQL, las advertencias de cambios de datos y la estructura actual.
4. Confirma el archivo exacto y escribe el código del autenticador.
5. El ejecutor privado comprueba permisos vigentes, espera mantenimiento, realiza un respaldo y ejecuta las sentencias una por una.
6. El panel muestra el estado y las sentencias completadas. Si hay un fallo parcial, no lo reintenta ni continúa con otras migraciones.

Google Authenticator funciona como TOTP estándar; no se conecta la BD a Google y no se envían contraseñas por correo. La API recibe códigos, nunca la semilla del autenticador.

## Qué reutiliza

| Herramienta | Uso en este proyecto |
| --- | --- |
| Doctrine DBAL | Conexiones preparadas y ejecución MySQL/MariaDB; no requiere ORM ni Laravel |
| phpMyAdmin SQL Parser | Léxico, separación de sentencias y análisis de sintaxis MySQL |
| OTPHP | TOTP compatible con Google Authenticator; el módulo agrega consumo único y límites de intentos |
| Slim / PSR-7 | Adaptador HTTP para la API anfitriona |

No se usa Doctrine Migrations como motor de clases PHP ni se ejecuta PHP subido: aquí el contrato de entrada son archivos SQL. El historial y los estados de autorización viven en un almacén privado SQLite, separado de los datos del negocio.

Alternativas investigadas: [Adminer](https://www.adminer.org/) permite cargar SQL y tiene [OTP para Google Authenticator](https://www.adminer.org/en/plugins/otp/); sirve como administrador web completo. [Phinx](https://phinx.org/) y [Doctrine Migrations](https://www.doctrine-project.org/projects/migrations) sirven para migraciones versionadas desde PHP. Esta capa cubre específicamente carga/revisión por API, autorización por archivo, cola, respaldo obligatorio y control de fallos. No instala esas herramientas como consolas paralelas.

## Instalación e integración (una vez)

Requiere PHP8.3+, PDO MySQL, PDO SQLite, sodium y soporte UTF-8; Composer instala las dependencias. Para el proveedor de respaldo incluido se necesita `mysqldump` o `mariadb-dump` ejecutable mediante `proc_open`. El worker corre por CLI, fuera del límite de una petición HTTP.

1. Instala el paquete y sus dependencias **fuera de `public_html`**. No publiques `bin/`, `src/`, `vendor/`, el almacén SQLite ni los respaldos. Solo los dos archivos de `web/` son recursos de interfaz.
2. Copia [config.example.php](examples/config.example.php) a un archivo privado con permisos0600. Configura una BD existente, una cuenta de migración cuyos permisos se limiten exactamente a esa BD, una clave propia aleatoria de32bytes y un identificador estable de instalación. No acepta conexiones/destinatarios/comandos proporcionados por HTTP. En nombres con `_`, los GRANT deben escapar ese carácter para no otorgar un patrón de bases.
3. Implementa `authenticate` con las sesiones reales y `can_execute` con comprobación actualizada de actividad/permisos. Configura `allowed_actors` explícitamente: un administrador de empresa no obtiene autoridad sobre una BD compartida por ser administrador. Ejemplo específico: [Tito Trazabilidad](examples/tito-trazabilidad.php).
4. Conecta [MaintenanceGate](src/MaintenanceGate.php) a **toda la API y a cada proceso que escriba**, mediante middleware y `withShared()`. Debe usar exactamente el mismo directorio que el worker. Una bandera que nadie verifica no sirve. Pausa procesos antiguos al habilitar la integración por primera vez; revisa también integraciones externas que escriban directamente.
5. Comprueba espacio, ubicación privada, retención y restauración de respaldos. El adaptador incluido solo acepta MySQL local y tablas InnoDB. Para otros motores, conexiones remotas/TLS o backups del proveedor, implementa `Backup`; nunca se acepta una prueba de respaldo enviada por el cliente HTTP. Un código de salida correcto y un hash verifican creación del archivo, no sustituyen un ensayo de restauración.
6. En la terminal privada del responsable configura `TITO_DB_MANAGER_CONFIG` con la ruta del archivo privado y ejecuta `php bin/manager.php provision ACTOR`. El URI resultante **contiene la semilla**: úsalo solo para configurar el teléfono, no lo pegues en chats, logs ni generadores QR externos. Confirma la configuración con `php bin/manager.php enable ACTOR`, introduciendo el código por stdin. No hay enrolamiento ni restablecimiento público del segundo factor.
7. Registra el adaptador de [Slim](examples/slim.php), solo tras configurar HTTPS y autenticación del anfitrión. Detrás de un proxy, el esquema HTTPS debe proceder de la configuración confiable del servidor; nunca de un header arbitrario. Reutiliza la política CORS de la API. La autenticación usa Bearer verificado; no usa cookies como sustituto.
8. Monta `web/db-manager.js` con el cliente API existente y carga su CSS. El callback `request(path,{method,body})` debe devolver JSON decodificado y lanzar un error ante respuestas no exitosas. El panel no guarda ni crea tokens de sesión.
9. Programa `php /ruta/privada/tito-db-manager/bin/worker.php` cada minuto con la misma configuración privada y extensiones PHP. No existe endpoint HTTP que ejecute directamente una migración. El respaldo se crea automáticamente antes del SQL.
10. Valida el circuito completo con una BD de QA y un responsable autorizado antes de habilitarlo en el negocio. La configuración inicial de hosting es necesaria una vez; no hay que copiar SQL a cPanel en cada migración.

## API

Rutas relativas al prefijo `/ops/db` configurable al registrar el módulo. Todas exigen HTTPS, sesión verificada y actor permitido. Las respuestas llevan `Cache-Control: no-store`.

| Método y ruta | Resultado / cuerpo |
| --- | --- |
| `GET /database` | Disponibilidad de la BD configurada, identificador opaco y huella de estructura |
| `GET /tables?after=nombre` | Hasta100 tablas/vistas; cursor `next_after` |
| `GET /tables/nombre` | Columnas/tipos, índices y relaciones; sin filas/defaults/comentarios |
| `GET /migrations` | Las100 migraciones más recientes de este destino |
| `POST /migrations` | `{filename,sql}`; almacena para revisión, devuelve201 |
| `GET /migrations/ID` | Archivo original y detalle autorizado; no devuelve rutas de respaldo ni semilla TOTP |
| `POST /migrations/ID/review` | `{}`; actualiza la huella de estructura que deberá revisar el responsable |
| `POST /migrations/ID/approve` | `{sha256,schema_sha256,code,confirm:"APPLY"}`; devuelve202 y deja en cola |

No admite base de datos, credenciales, actor, rol, ruta de fichero, comando de backup ni SQL adicional en esos cuerpos. Los SQL de consulta libre no se exponen como endpoint. Inaccesible no equivale a inexistente: un error de conexión/permisos se informa como servicio no disponible, no como diagnóstico de base ausente.

## Alcance de los SQL

Primera versión: UTF-8, máximo256KiB/archivo y100 sentencias. Admite `CREATE TABLE/INDEX`, `ALTER TABLE`, `DROP TABLE/INDEX`, `INSERT`, `UPDATE` y `DELETE`, dentro de las capacidades del parser. Semicolons en strings y comentarios no separan sentencias. No es un cargador universal de volcados completos.

Rechaza SQL dinámico (`PREPARE/EXECUTE`), `DELIMITER`, comentarios ejecutables de MySQL/MariaDB, rutinas/triggers/eventos, gestión de usuarios/permisos/bases, archivos del servidor y parámetros de conexión. Un archivo histórico con esos patrones debe transformarse en una migración explícita y revisarse; no se afirma que todos los SQL actuales de Tito sean compatibles sin adaptación. Los errores de compatibilidad no ejecutan nada durante la carga.

**Parsear no vuelve seguro un SQL.** Un SQL admitido puede borrar tablas o cambiar datos. Solo personal de confianza con autoridad global debe poder autorizarlo; el acceso de BD limitado a un único esquema y el aislamiento del anfitrión siguen siendo necesarios. No se acepta código PHP. No se promete un `dry run` equivalente a una ejecución: la sintaxis preliminar no comprueba todos los permisos/datos/efectos del servidor.

## Ejecución, historial y recuperación

- Un único almacén de control y una instalación por BD. La réplica de varios servidores requiere un almacén coordinado y un protocolo de mantenimiento compartido; copiar SQLite a cada nodo no está soportado.
- SHA-256 identifica el contenido; no permite volver a subirlo ni ejecutar otra vez el mismo archivo. El nombre también es único por destino. Las rutas/nombres de archivo del servidor nunca proceden del nombre subido.
- El TOTP se consume una vez por período y actor, sin ventana ampliada; cinco intentos fallidos bloquean300segundos. La semilla se cifra con secretbox usando una clave privada independiente. El servidor y el teléfono deben tener hora correcta. Revocar/reconfigurar el factor invalida autorizaciones pendientes.
- La autorización dura5minutos para iniciar la ejecución y se ata al archivo, destino, actor, versión del factor y huella de estructura. El worker vuelve a comprobar actividad/permisos y estructura, también después del respaldo. No valida orden de negocio automáticamente: aplica las migraciones en orden y revisa de nuevo después de cada cambio de estructura.
- La exclusión de MySQL (`GET_LOCK`), la transacción del almacén y el bloqueo local evitan ejecución doble/concurrente dentro de esta instalación. No impiden que otra herramienta externa modifique la BD sin participar del protocolo.
- `MaintenanceGate` espera a que terminen las peticiones previas; bloquea el resto durante la migración y conserva la bandera si el worker muere. Operaciones privadas de diagnóstico siguen requiriendo autenticación. Otros procesos de escritura deben cooperar con el mismo gate.
- Estados: `pending → queued → running → succeeded`. Fallos: `failed` o `interrupted`. Se registra quién cargó/autorizó, fechas y última sentencia confirmada. Una sentencia interrumpida puede haber alcanzado a ejecutarse aunque no exista su checkpoint.
- MySQL puede hacer commit implícito al ejecutar DDL. **No hay rollback automático ni garantía de "todo o nada".** El módulo conserva el respaldo y no vuelve a ejecutar SQL después de un fallo. Tampoco restaura un respaldo automáticamente, porque podría sobrescribir cambios posteriores.
- Ante un fallo: mantener mantenimiento, revisar el estado real y reparar o restaurar desde un respaldo verificado. Solo después un operador local puede registrar el incidente con `php bin/manager.php resolve ID INCIDENTE` y reabrir con `php bin/manager.php resume INCIDENTE`. `resolved` no significa `succeeded` y no habilita reejecución del mismo archivo. No uses estos comandos para ignorar un fallo sin revisarlo.
- Si se pierde el autenticador, el operador local puede usar `revoke` y repetir enrolamiento. No hay bypass por correo de los permisos para migrar. Los logs muestran estados/códigos genéricos, sin SQL, tokens, semillas ni credenciales.
- Respaldos y SQLite contienen información privada. Implementar retención/monitorización del disco según el negocio; no se eliminan backups automáticamente en esta versión. No subirlos a Git ni a servicios de análisis.

## Verificación

```sh
composer install --no-interaction --prefer-dist
composer audit
php tests/run.php
npm ci
npx playwright install chromium
npm test
```

`tests/mysql.php` exige `QA_DISPOSABLE_DATABASE=1` y un servidor local desechable con permisos para crear/eliminar únicamente sus propias bases/usuarios sintéticos. Crea nombres aleatorios `dbm_qa_*` y `dbm_restore_*`, prueba permisos/locks, ejecuta SQL y verifica un respaldo restaurándolo en otra BD de QA. Nunca apuntarlo al servidor del negocio. El workflow proporciona MariaDB10.11 desechable y PHP8.3; sus resultados deben comprobarse para el SHA exacto antes de integrar.

Pruebas locales iniciales: PHP8.4/MariaDB11.8, controles de API y seguridad, backup/restore real y navegador1366/390px. Evidencia actualizada en [docs/validation.md](docs/validation.md). No se ha probado contra una cuenta, configuración ni correo de producción.

Las dependencias conservan sus licencias: Doctrine DBAL/OTPHP/Slim MIT; phpMyAdmin SQL Parser GPL-2.0-or-later. Este primer repositorio se entrega para evaluación e integración; no contiene una licencia comercial de terceros ni cambia las licencias de sus componentes.
