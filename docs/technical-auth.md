# Autenticación técnica independiente

Runtime exige `technical_principals` privado y rechaza configuraciones antiguas con solo callbacks/sesiones. No consulta usuarios, roles ni empresas del POS. Cada identidad técnica actúa sobre la instalación, no sobre una empresa. El alcance `operator` permite operaciones de migración sujetas a aprobación; `schema_read` solo permite metadatos de estructura. Los registros sin alcance conservan el comportamiento histórico de operador.

```php
// Dentro del config privado, nunca en Git ni en parámetros HTTP:
 'technical_principals' => [
   'tech:automation' => [
      'token_sha256' => 'REEMPLAZAR_POR_SHA256_DEL_TOKEN_COMPLETO',
      'expires_at' => 0, // REEMPLAZAR por Unix timestamp futuro, entero.
      'active' => true,
      'scope' => 'operator',
   ],
 ],
```

La plantilla es deliberadamente inválida. Generar un token nuevo `dbm_` seguido de `bin2hex(random_bytes(32))` mediante PHP CLI privado (o Cron de preparación). Calcular `hash('sha256', $token)` sobre el token completo. Escribir el token original solo en un archivo privado0600, fuera de la raíz pública; no imprimirlo en stdout/email/logs. Entregarlo por un canal privado al operador y eliminar el archivo y Cron temporal. Guardar únicamente el hash en config.php0600. No utilizar contraseñas, JWT, IDs ni secretos del POS. Cada identidad tiene un hash distinto y vencimiento explícito; no hay endpoint de emisión ni configuración por HTTP.

Enviar `Authorization: Bearer <token técnico>` exclusivamente por HTTPS a `/ops/db/database`, `/ops/db/tables`, `/ops/db/tables/{tabla}`, `/ops/db/migrations` y sus operaciones review/approve. El contrato JSON y límites del motor no cambian. Nunca enviar secretos en URL, GitHub, Notion ni conversación. El cliente debe proteger su credencial; no se instala en el frontend comercial. No existe acceso anónimo ni consulta de registros mediante estas rutas.

Revocar poniendo `active=false` o eliminando la identidad. Rotar reemplazando su hash y vencimiento; el token anterior deja de autenticar. Usar procesos PHP por petición/Cron o reiniciar procesos persistentes al cambiar config, para que se relea. El worker vuelve a validar identidad activa y vencimiento antes y después del respaldo. La rotación no cancela por sí sola una aprobación existente del mismo actor: para cancelarla revocar/desactivar actor o factor antes de ejecutar y comprobar el estado. No reutilizar IDs técnicos para personas distintas.

En producción se conserva TOTP obligatorio y enrolamiento por asistente técnico protegido o CLI local de recuperación, con actor `tech:automation`. No transferir factores de antiguos actores `tito:EMPRESA:USUARIO`: enrolar de nuevo. Las colas antiguas no adquieren permiso por coincidencia de estructura; los actores POS ya no son autorizados. Conservar ledger, clave cifradora, auditoría y respaldos; no borrar mantenimiento tras un fallo para forzar reintento.

## Instalación y transición

1. Mantener gestor deshabilitado y worker detenido; revisar colas/mantenimiento antes de cambiar identidad.
2. Instalar nuevo ZIP/manifest del commit revisado en carpeta privada nueva. El artefacto 0401ff218122 es anterior a esta corrección y no basta.
3. En el adaptador Tito usar `db_manager_principals` con el mismo formato; ya no `db_manager_owners`. El resto del config/DB privado, protocolo de mantenimiento y respaldos se reutiliza.
4. Diagnosticar configuración aún deshabilitada mediante hosting.php check. Enrolar cada actor técnico con el [asistente protegido](setup-wizard.md), sin Cron temporales; CLI queda para recuperación local.
5. Validar token válido/incorrecto/revocado/vencido, rechazo de sesión POS, metadatos, SQL sintético, TOTP y restauración en instancia aislada. La activación y migraciones productivas requieren autorización aparte.

No hay migración MySQL ni cambio en tablas de usuarios. El paquete conserva panel genérico para herramientas técnicas independientes; no se monta en el menú comercial del POS. Los callbacks de autenticación del motor Api usados en pruebas son un punto de composición de código de confianza; Runtime público exige siempre TechnicalAccess.

## Asistentes de solo lectura

Crear una identidad independiente con un token nuevo, hash y vencimiento propios, y `'scope' => 'schema_read'`. Solo se permite GET database, tables y tables/{tabla}. Se deniega historial de migraciones, toda escritura HTTP, enrolamiento de factores y ejecución del worker, incluso si el actor tuvo una aprobación previa. Los valores de alcance desconocidos se rechazan al cargar la configuración. No se necesita TOTP para consultar metadatos. El operador existente conserva sus permisos y TOTP. Usar un canal privado para las consultas; nunca publicar esquemas ni credenciales en repositorios públicos.

## Preparación técnica y aprobación humana (#7)

Un principal independiente con `'scope' => 'migration_prepare'` puede consultar metadatos y cargar candidatos SQL de nombre versionado (por ejemplo `113_ejemplo--<commit completo de 40 hex>.sql`). Puede consultar/revisar únicamente sus propios candidatos; no listar globalmente, aprobar, enrolar factores ni ejecutar el worker. Máximo cinco candidatos pendientes o creados en la última hora por identidad y destino. Los nombres son una convención de procedencia, no una prueba de autenticidad: el puente debe verificar el archivo exacto de main, y el operador debe revisar SQL/huella/destino antes de aprobar.

Con el gestor habilitado, la página técnica HTTPS `/ops/db/approval#id=<id de 32 hex>` muestra el candidato mediante el token de operador introducido **solo en ese origen** (memoria de la página, nunca URL, GitHub, browser storage o chat). Muestra SQL original, huellas, estado y plan; la persona confirma y escribe TOTP para llamar al endpoint de aprobación existente. El worker existente vuelve a validar autoridad y huellas, genera respaldo y aplica tras autorización. No se automatiza TOTP ni se comparte el token de operador con asistentes. Configurar y verificar cron actualizado y respaldo antes de aprobar. Si la revisión/ejecución falla, no reintentar a ciegas.

El puente de preparación es un componente separado. La autorización temporal de metadatos no autoriza un secreto de preparación permanente. Usar una rama protegida o alternativa aprobada expresamente. No habilitar la nueva identidad hasta validar QA aislada, compatibilidad del host y provisión privada.

## Aprobación delegada desde asistente — desarrollo aislado

No es una prueba de identidad humana independiente: el asistente recibe una autorización explícita
en conversación para un candidato concreto y usa una credencial delegada. Debe registrar el consentimiento
y la evidencia de ejecución; si la huella cambia, pedir una nueva autorización. No aceptar códigos TOTP por chat.

En una instalación de **desarrollo realmente aislada** (BD de pruebas separada, cuenta limitada,
sin ventas reales, sin datos sensibles ni integraciones de producción) configurar una sola vez
`environment=development`, `isolated_environment=true`, `require_totp=false` y el
scope `migration_dev` de un principal técnico dedicado. No cambiar una instalación productiva
de nombre para obtener esta facilidad. La cuenta y destino siguen siendo privados.
En Tito, las banderas respectivas son `db_manager_environment`, `db_manager_isolated_environment`
y `db_manager_require_totp`. El scope se define en `db_manager_principals` como siempre.

Este scope combina preparación limitada y aprobación de **sus propios** candidatos versionados.
Está inactivo si la política no es exactamente desarrollo aislado sin TOTP; staging, producción y
configuración por defecto no pueden autenticarlo. No lista migraciones ajenas, no usa la aprobación
de operador, no enrola factores. `POST /ops/db/migrations/{id}/approve-development` recibe solo
`sha256`, `schema_sha256` y `confirm: APPLY`. La política se verifica nuevamente en el motor;
las huellas y el propietario se validan en la transacción de cola. La auditoría registra
`approved_delegated_development`. El worker revalida la política, vigencia del actor, huellas,
respaldo y mantenimiento como antes; no aplica inmediatamente desde HTTP.
No hay código TOTP inventado, cambio del esquema de negocio ni excepción en producción.

El puente debe verificar SHA de main, Technical checks, archivo exacto, destino permitido y
huellas contra el consentimiento; no volver a revisar o aplicar automáticamente ante cambios o errores.
Una credencial delegada puede emitir solicitudes sin intervención humana técnica adicional:
su seguridad depende del aislamiento y de proteger el canal que la posee. No introducir tokens
de operador de producción en Secrets. Antes de activar, probar revocación, restauración aislada
y políticas negativas; conservar aprobación humana TOTP en producción.
