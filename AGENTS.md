# DB Manager

Paquete independiente para PHP8.3/MySQL/MariaDB. Nunca leer ni publicar config.php, claves, respaldos o SQL real de clientes. Nunca ejecutar una migración en producción como parte de desarrollo o QA. Los SQL de tests son sintéticos.

Separar autenticación del anfitrión, autorización global, TOTP, cola y ejecución CLI. El módulo no considera seguro un SQL por haber sido parseado. No aceptar PHP, comandos ni configuración de conexión desde HTTP. No prometer rollback de DDL MySQL. Ejecutar php tests/run.php y pruebas MariaDB aisladas antes de publicar una versión.
