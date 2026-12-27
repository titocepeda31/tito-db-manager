# Validación — 27 diciembre2026

Primer paquete independiente. No confundir publicación del código con despliegue o habilitación de la BD del negocio.

- PHP8.4.27 CLI y MariaDB11.8.9 en ejecución desechable local, sin bases reales ni credenciales del negocio.
- `php tests/run.php`: controles de acceso del propietario, HTTPS, campos aceptados, SQL/UTF-8/límites, límites de intentos, TOTP de un uso, huellas/alteraciones del archivo/destino/estructura, backup obligatorio, ejecución individual, fallos parciales, caducidad, interrupciones y mantenimiento. Número exacto en la salida de la suite.
- `php tests/mysql.php`:22 comprobaciones con permisos limitados a una BD sintética; metadata sin defaults/filas, bloqueo real de MySQL, multisentencias PDO deshabilitadas, backup mediante `mariadb-dump`, restauración en una segunda BD, aplicación real, fallo parcial y ausencia de reintentos.
- Panel Playwright en1366px y390px: descubre estructura, sube sin ejecutar, muestra SQL como texto, requiere confirmación/código, evita doble envío y borra el código del formulario. Sin desborde horizontal.
- Composer audit inicial: sin avisos de seguridad ni paquetes abandonados reportados por el servicio en la consulta. No equivale a una auditoría de seguridad independiente.
- PHP8.3/MariaDB10.11 en GitHub Actions: comprobar el resultado del commit publicado; no atribuirle los resultados del entorno local.

Pendientes de aceptación de producción: adaptar la sesión y permiso global del anfitrión; comprobar que todos los escritores cooperan con mantenimiento; validar PHP/extensiones y mysqldump disponibles en cPanel; configurar factor/clave/rutas/retención por canal privado; ensayar restauración y ciclo completo en staging. Los callbacks de ejemplo no otorgan acceso por defecto.

GitHub Actions: commit157f3fc1884a691a58846bface4a070dd72319f4, ejecución52166251632, aprobada: PHP8.3/MariaDB10.11 (64 controles de unidad/API y22 de BD/backup/restore) y navegador PC/móvil. El primer intento detectó incompatibilidad del runner ubuntu-latest con Chromium1.56 y del cliente de backup; se fijó Ubuntu24.04 y se repitieron ambas tareas correctamente. Cambios posteriores deben revalidarse por su SHA.
