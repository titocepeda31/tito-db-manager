# Configuración TOTP sin Cron temporales (#3)

Esta guía sustituye el enrolamiento por archivos/códigos sincronizados con Cron. Se reutilizan la instalación, clave cifradora, ledger, conexión, respaldos, validación SQL y worker existentes. No reconstruir un instalador. El ZIP de esta versión es solo la entrega normal del cambio; el ZIP88d2742 no incluye el asistente.

## Preparación privada única

Revisar colas y mantenimiento, mantener `db_manager_enabled=false` y detener el worker mientras se prepara/rota un factor. No borrar ledger, clave ni backup. Instalar la versión revisada del paquete y el adaptador compatible del host. Las rutas efectivas siguen siendo las privadas ya verificadas por el agente de API; los ejemplos no adivinan el usuario/ruta de cPanel.

En el array privado existente agregar:

```php
'db_manager_enabled' => false,
'db_manager_setup_enabled' => true,
'db_manager_setup_origin' => 'https://DOMINIO_REAL_DE_LA_API', // origen exacto, sin ruta ni slash final
'db_manager_setup_grant_file' => '/RUTA_PRIVADA/db-manager-setup-grant.json',
```

Conservar `db_manager_environment='production'`, `db_manager_require_totp=true`, `db_manager_principals` técnico vigente, `db_manager_autoload`, raíz pública verificada y credenciales existentes. El gestor operativo y setup no se registran simultáneamente. El adaptador no requiere sesión, rol ni usuario POS. No introducir contraseñas de BD por HTTP. El archivo de grant debe estar fuera de la raíz pública, ser regular/no symlink y tener permisos0600.

## Alta o rotación desde el navegador

1. Abrir `https://DOMINIO_REAL_DE_LA_API/tito-trazabilidad-api/ops/db/setup` (en otros hosts, el prefijo montado correspondiente). No usar un enlace con token ni páginas QR externas. El formulario inicial no concede acceso ni configura nada.
2. Escribir identidad `tech:...`, su token técnico y seleccionar **Alta** o **Rotar**. Si una semilla quedó expuesta, elegir Rotar y mantener operaciones deshabilitadas hasta terminar. Alta conserva un factor ya confirmado y nunca lo reemplaza.
3. Pulsar **Preparar autorización temporal**. El navegador genera aleatoriedad local mediante Web Crypto y muestra un JSON con hash, actor, operación e intervalo15min. Copiarlo una sola vez al archivo privado indicado mediante Administrador de archivos; fijar permisos0600. Ese acto autoriza explícitamente la operación para ese actor. El token de bootstrap queda únicamente en memoria de esa pestaña; no guardarlo en URL, chat, Git, logs ni Notion. No cerrar/recargar la pestaña.
4. Pulsar **Ya guardé el archivo: entrar**. Se consume el grant una sola vez y se establece sesión técnica Secure/HttpOnly/SameSite=Strict. Diagnóstico indica web/CLI, paquete, alcance de BD y requisitos pendientes, sin secretos. No confundir ejecutable disponible con restauración aprobada.
5. Pulsar **Mostrar QR y clave manual**. Escanear QR local con Google Authenticator o escribir los32 caracteres Base32 (160bits) en el teléfono. No compartir capturas. La semilla candidata cifrada caduca como máximo a los10min y se entrega una sola vez. Ingresar código actual de6dígitos y pulsar **Confirmar ahora**; no hay espera ni sincronización con Cron. Cinco intentos incorrectos bloquean5min; no se amplía la ventana TOTP normal.
6. Pulsar **Terminar y cerrar acceso**. Se invalida sesión/grant y se borra el candidato. El código de confirmación no se puede reutilizar para aprobar una migración. La rotación reemplaza el factor solo tras confirmar el nuevo; cambia factor_version e invalida aprobaciones ligadas al anterior. Los archivos antiguos de enrolamiento/confirmación del actor se retiran al comenzar. Si se cancela o expira una rotación, el factor viejo se conserva y NO se considera que la semilla expuesta haya sido corregida: mantener operaciones deshabilitadas.
7. En el archivo privado, dejar `db_manager_setup_enabled=false` y eliminar el JSON del grant. Aunque se olvide este paso, la sesión y el grant usados no autorizan más acciones; el formulario genérico carece de autoridad. Apagar la bandera retira también el formulario del host. Para otra sesión, generar/autorizar un grant nuevo por el mismo canal privado.

Una pérdida de respuesta tras una mutación o recarga de página no debe resolverse repitiendo a ciegas: invalidar la sesión/cancelar si se conserva nonce; retirar el grant anterior y autorizar uno nuevo. Nunca borrar el ledger para reutilizar un grant. Los intentos se conservan por actor y ventana aunque se cree otro grant. Candidatos vencidos se limpian al siguiente acceso; están cifrados y nunca se aceptan vencidos.

## Un único Cron permanente

El modo `service` toma la configuración privada, registra un recibo CLI sin datos sensibles y, con `operations_enabled=false`, NO ejecuta migraciones. El adaptador deriva ese booleano del flag privado existente. Configurar una sola vez, cada minuto, con el PHP8.3 real ya verificado:

```sh
umask 077; /opt/cpanel/ea-php83/root/usr/bin/php /RUTA_PRIVADA/tito-db-manager/bin/hosting.php service --config=/RUTA_API_PRIVADA/private/db_manager_runtime.php > /RUTA_PRIVADA/reportes/db-manager-service.json 2>&1
```

La carpeta de reportes debe ser privada0700. No escribir semilla ni código en el comando. Este Cron reemplaza el Cron previo del worker: no mantener ambos. No se necesitan Cron temporales para generar, confirmar ni rotar TOTP, ni bootstrap CLI. El recibo de CLI caduca a los5min; si no existe, el asistente muestra pendiente en vez de inventar una comprobación. La disponibilidad de `proc_open`, `flock`, PDO SQLite/MySQL, sodium, mbstring y binario de respaldo sigue siendo requisito.

Tras validar runtime web/CLI, alcance de un único esquema, factor, respaldo/restauración en ensayo aislado y recibir autorización de producción, el operador podrá habilitar el gestor por configuración privada. El mismo service delega al worker existente **en otro proceso**, sin heredar el bypass local de setup, y mantiene respaldo, mantenimiento, autorización exacta y auditoría. No habilitar como parte de instalar este PR. El asistente no configura Cron desde HTTP ni modifica config.php.

## Evidencia y límites

Pruebas sintéticas: canje único, HTTPS/origen, POS rechazado, cookie/CSRF/replay, expiración, rate limit, compatibilidad, QR local/manual, confirmación inmediata, rotación, worker ocupado, cierre; MariaDB desechable valida grants, diagnóstico, service deshabilitado y dump/restauración existentes. Ninguna prueba autoriza ejecutar SQL real. Ver `setup-threat-model.md`. No certificar restore productivo ni PHP CLI únicamente con un200 web. Conservar claves/ledger; revocación de credencial técnica sigue requiriendo reiniciar procesos persistentes como en `technical-auth.md`.
