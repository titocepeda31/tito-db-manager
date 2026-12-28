<?php
declare(strict_types=1);
// The host reuses config() DB parameters and the shared MaintenanceGate only.
// Authentication belongs to Runtime TechnicalAccess, never authUser()/POS users.
// Set technical_principals in the private factory, then:
// $runtime = new \TitoLabs\DbManager\Runtime($privateConfig);
// $runtime->api()->register($app, '/ops/db');
// CLI uses the SAME private configuration and technical actors.
// No commercial menu, tenant role or session grants access. See docs/technical-auth.md.
