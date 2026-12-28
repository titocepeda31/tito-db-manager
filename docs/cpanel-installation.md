> Autenticación vigente: [identidades técnicas independientes](technical-auth.md). Las instrucciones previas de sesión/propietario POS y actor `tito:` quedan sustituidas; requiere nuevo ZIP y enrolamiento técnico.

# Instalación privada en cPanel sin Terminal

El ZIP se construye en GitHub Actions con `composer.lock`, dependencias de ejecución y licencias. No contiene configuración real, claves, respaldos ni datos. No instala ni activa nada automáticamente.

## Obtener e instalar el artefacto

1. Abrir la ejecución **DB Manager QA** del commit aprobado. Deben aprobar PHP/MariaDB, panel y `bundle`. En Artifacts descargar `db-manager-cpanel-<SHA completo>` (caduca a los30días). No usar el ZIP «Download source»: ese no trae vendor.
2. El artefacto descargado contiene el ZIP instalable `tito-db-manager-<12 caracteres SHA>.zip`, su `.sha256` y `BUILD-INFO.json`. Extraer primero el envoltorio descargado de Actions en el equipo/teléfono. Confirmar que el SHA de BUILD-INFO corresponde al commit revisado y comparar el checksum con el publicado por esa ejecución confiable. Un hash no sustituye comprobar el origen.
3. En Administrador de archivos, subir **el ZIP instalable interior** a la carpeta privada que el agente ya conoce y extraerlo fuera de `public_html`. Queda una carpeta `tito-db-manager` con `vendor/autoload.php`, `src`, `bin` y `manifest.json`. No extraer sobre otra instalación activa: preparar una carpeta nueva y cambiar el autoload después de validar. Conservar el directorio público real y la configuración existente.
4. Conservar archivos privados0600 y directorios0700, propiedad del usuario PHP/Cron. El ZIP conserva licencias de terceros; no modificar vendor a mano. No copiar `config.php` dentro del paquete. La API seguirá usando su propio archivo privado.

## Diagnóstico mediante Cron Jobs

Confirmar que el plan tiene Cron Jobs y que permite PHP CLI, `proc_open`, `flock` y un ejecutable de respaldo. Sin Cron no hay worker automático: mantener el gestor deshabilitado.

En los comandos siguientes **sustituir todas las rutas** por las verificadas del servidor. No contienen contraseñas, claves ni códigos. Crear previamente la carpeta privada de reportes con permisos0700. Programar temporalmente cada minuto y consultar el reporte desde el Administrador de archivos:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php /RUTA_PRIVADA/tito-db-manager/bin/hosting.php check > /RUTA_PRIVADA/reportes/db-manager-check.json 2>&1
```

Debe devolver `requirements_ready`, checks verdaderos y el commit esperado en `distribution.source_commit`. Comprueba cada archivo contra manifest y rechaza alteraciones. Este diagnóstico no abre la BD. Quitar este Cron temporal tras verificarlo. No guardar reportes dentro de una carpeta pública.

El PHP web y el CLI pueden diferir: comprobar también la versión del dominio de la API en MultiPHP Manager, y PDO MySQL/SQLite, sodium y mbstring en su configuración PHP. Un200 de health o PHP CLI correcto no prueba el runtime web. El proveedor de respaldo incluido requiere MySQL local, tablas InnoDB, mysqldump/mariadb-dump ejecutable y restauración ensayada; validar que el backup cubra los objetos del servidor antes de habilitar.

## Configuración privada y política

Instalar primero el adaptador actualizado del PR172, que permite preparación **CLI local** con el gestor todavía deshabilitado. Usar el mismo array privado que carga `config()` y mantener credenciales existentes. Completar autoload/rutas/propietarios/identificador/clave según la guía de la API. Los propietarios son los IDs reales verificados, nunca los de fixtures.

| Clave del adaptador | Producción | Desarrollo o staging aislados |
| --- | --- | --- |
| `db_manager_enabled` | `false` durante instalación | `false` durante instalación |
| `db_manager_environment` | `'production'` explícito | `'development'` o `'staging'` explícito |
| `db_manager_require_totp` | `true`, obligatorio y por defecto | `true` por defecto; permite `false` únicamente con aislamiento declarado |
| `db_manager_isolated_environment` | `false` | `true` si se omite TOTP; exige una instancia/BD realmente separada |

Los booleanos son PHP `true`/`false`, no cadenas. Entorno ausente/desconocido o producción con TOTP false se rechaza. La declaración de aislamiento es responsabilidad del operador; no convierte una BD productiva en staging. La política no se modifica desde HTTP y un cambio invalida aprobaciones pendientes. En ambos modos siguen obligatorios sesión, propietario, hash/esquema exactos, confirmación APPLY, respaldo, gate y auditoría.

La clave `db_manager_key_base64` es una clave nueva aleatoria de32bytes en base64. Si falta, se puede generar con un Cron de una sola preparación que escriba un archivo **privado**, sin emitir la clave:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php -r '$p="/RUTA_PRIVADA/reportes/db-manager-key.txt"; if (!file_exists($p)) { $h=fopen($p,"x"); if (!$h) exit(1); fwrite($h,base64_encode(random_bytes(32))); fclose($h); }'
```

Copiar el valor exclusivamente desde ese archivo privado al config privado, eliminar el archivo y retirar el Cron. No sobrescribir una clave ya configurada ni publicarla en chat, Git, email o Notion. No rotarla sobre un almacén existente sin plan de recuperación.

Verificar la configuración completa, aún con el gestor deshabilitado:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php /RUTA_PRIVADA/tito-db-manager/bin/hosting.php check --config=/RUTA_API_PRIVADA/private/db_manager_runtime.php > /RUTA_PRIVADA/reportes/db-manager-config-check.json 2>&1
```

Debe confirmar configuración cargada, disponibilidad de BD, permisos limitados al esquema y ejecutable de respaldo. Solo consulta metadatos, grants y un lock de diagnóstico; no aplica SQL de negocio ni crea un backup. Un check incompleto es un bloqueo, no motivo para habilitar.

## Enrolamiento TOTP sin Terminal

Solo si el entorno exige TOTP. Usar el actor exacto `tito:EMPRESA:USUARIO`, verificado y permitido en la configuración privada:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php /RUTA_PRIVADA/tito-db-manager/bin/hosting.php provision tito:EMPRESA:USUARIO --config=/RUTA_API_PRIVADA/private/db_manager_runtime.php > /RUTA_PRIVADA/reportes/db-manager-enrollment.json 2>&1
```

El reporte solo muestra estado y nombres de archivo. En `api/runtime/db-manager/setup/` abrir el archivo `enrollment-<id>.json` indicado. **Ese archivo es secreto:** contiene `uri` y `manual_secret` para agregarlo manualmente a Google Authenticator. Nunca usar generadores QR externos ni pegar su contenido en la conversación. El archivo se crea0600, el Cron repetido no regenera ni sobrescribe el factor. Retirar el Cron de provision después de leerlo.

Crear en esa misma carpeta el `confirmation-<id>.json` indicado, con un código actual generado en el teléfono, como string de6dígitos en un objeto con solo la clave `code`. No introducir el código en argv, config.php ni en un comando Cron. Programar cada minuto:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php /RUTA_PRIVADA/tito-db-manager/bin/hosting.php enable tito:EMPRESA:USUARIO --config=/RUTA_API_PRIVADA/private/db_manager_runtime.php > /RUTA_PRIVADA/reportes/db-manager-enable.json 2>&1
```

El código TOTP sigue siendo válido solo durante su período normal, sin ventana ampliada: guardar uno fresco poco antes de la siguiente ejecución de Cron. El archivo de entrada debe ser reciente (máximo90segundos) y se consume incluso al fallar; si expiró o es inválido, actualizar con otro código. Cinco errores mantienen el bloqueo habitual de5minutos. No insistir con el mismo código.

`factor_enabled` confirma enrolamiento y elimina los archivos con semilla/código. `already_enabled` es idempotente. Retirar este Cron de setup al terminar. Los helpers eliminan el archivo de enrolamiento vencido tras15minutos **cuando vuelven a ejecutarse**; quitar Cron antes puede impedir esa limpieza. Si no se copió a tiempo, usar `hosting.php revoke ACTOR --config=...` por Cron local y repetir conscientemente el enrolamiento. Revocar invalida autorizaciones pendientes. No existe endpoint de setup ni bypass HTTP.

## Worker, aceptación y actualización

Tras validar staging/restauración, propietario y runtime, habilitar explícitamente el gestor y programar el worker permanente:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php /RUTA_PRIVADA/tito-db-manager/bin/hosting.php worker --config=/RUTA_API_PRIVADA/private/db_manager_runtime.php > /RUTA_PRIVADA/reportes/db-manager-worker.json 2>&1
```

Se ejecuta cada minuto. Usa el mismo worker privado, con backup y mantenimiento obligatorios. El reporte no contiene SQL, credenciales ni semillas. No ejecutar `bin/manager.php provision` como Cron sin redirección privada: el comando tradicional de Terminal imprime el URI, a diferencia del helper hosting.

Probar primero una instancia aislada con SQL sintético y respaldo restaurable. En producción elegir y autorizar el archivo concreto antes de aplicar. Fallo parcial mantiene mantenimiento y bloquea reintentos; reparación/restauración y comandos locales de recuperación siguen requiriendo revisión. El módulo no necesita una migración MySQL propia: actualiza únicamente su ledger SQLite privado. Colas antiguas sin huella de política no se ejecutan automáticamente.

Para actualizar, conservar el almacén y la clave, instalar un ZIP nuevo en otra carpeta privada, validar su checksum/manifest y cambiar el autoload después de pruebas. No copiar config, runtime o respaldos desde un ZIP, ni borrarlos al actualizar.
