<?php

// One-off operator CLI, inside the existing Payments container only.
// Default is dry-run. No credentials are printed, even after successful apply.
declare(strict_types=1);

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Support\Facades\DB;

use function MidoriVPN\Deployment\registerPaymentVpnService;

$step = 'bootstrap';
try {
    require '/var/www/html/vendor/autoload.php';
    $app = require '/var/www/html/bootstrap/app.php';
    $app->make(Kernel::class)->bootstrap();
    require __DIR__.'/payment-vpn-registration.php';

    $step = 'production target verification';
    if (DB::connection()->getDriverName() !== 'pgsql'
        || DB::connection()->getDatabaseName() !== 'paydb') {
        throw new RuntimeException('Unexpected database target');
    }
    $mode = getenv('MVPN_REGISTRATION_MODE') ?: 'dry-run';
    if (! in_array($mode, ['dry-run', 'apply'], true)) {
        throw new RuntimeException('Invalid execution mode');
    }
    if ($mode === 'apply') {
        $step = 'explicit registration and restore-test authorization';
        if (getenv('MVPN_REGISTRATION_CONFIRMATION') !== 'REGISTER_ONLY_MIDORI_VPN_SERVICE'
            || ! preg_match('/\A[0-9a-f]{64}\z/D', (string) getenv('MVPN_VERIFIED_BACKUP_SHA256'))) {
            throw new RuntimeException('Missing explicit confirmation or verified backup receipt');
        }
    }
    $step = 'single-service registration transaction';
    echo json_encode(registerPaymentVpnService($mode === 'apply'), JSON_THROW_ON_ERROR)."\n";
} catch (Throwable $error) {
    // Never print framework exceptions/connection strings or credential values.
    fwrite(STDERR, 'VPN service registration failed at '.$step.". Inspect privately; do not retry blindly.\n");
    exit(1);
}
