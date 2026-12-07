<?php

// Run only inside the existing Payments application container. Stdout is a
// secret stream unless MVPN_SECRET_EXPORT_AUDIT=1; always encrypt/redirect it.
// This tool never rotates credentials, updates a service or reads user data.

declare(strict_types=1);

use App\Models\Service;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Support\Facades\DB;

if (stream_isatty(STDOUT)) {
    fwrite(STDERR, "Refusing secret output to an interactive terminal.\n");
    exit(1);
}

$step = 'bootstrap';
try {
    require '/var/www/html/vendor/autoload.php';
    $app = require '/var/www/html/bootstrap/app.php';
    $app->make(Kernel::class)->bootstrap();

    $step = 'read-only database setup';
    if (DB::connection()->getDriverName() !== 'pgsql') {
        throw new RuntimeException('PostgreSQL required');
    }
    DB::beginTransaction();
    DB::statement('SET TRANSACTION READ ONLY');

    $step = 'single active VPN service lookup';
    $services = Service::query()->where('slug', 'midori-vpn')->get([
        'slug', 'is_active', 'api_key', 'internal_api_key',
    ]);
    $step = sprintf('single active VPN service lookup (count=%d, active=%s)',
        $services->count(), $services->count() === 1 && $services->first()->is_active ? 'yes' : 'no');
    if ($services->count() !== 1 || !$services->first()->is_active) {
        if (getenv('MVPN_SECRET_EXPORT_AUDIT') === '1') {
            $candidates = Service::query()->where(function ($query) {
                $query->where('slug', 'ilike', '%vpn%')->orWhere('slug', 'ilike', '%midori%');
            })->limit(20)->get(['slug', 'is_active']);
            fwrite(STDERR, 'VPN-like service metadata only: '.json_encode($candidates->toArray(), JSON_THROW_ON_ERROR)."\n");
        }
        throw new RuntimeException('Expected one active service');
    }
    $service = $services->first();
    $step = 'existing credential validation';
    $lookup = $service->internal_api_key;
    $notification = $service->api_key;
    foreach ([$lookup, $notification] as $secret) {
        if (!is_string($secret) || !preg_match('/\A[A-Za-z0-9+\/_=-]{32,512}\z/D', $secret)) {
            throw new RuntimeException('Unsupported or missing credential');
        }
    }
    if (hash_equals($lookup, $notification)) {
        throw new RuntimeException('Lookup and notification credentials must differ');
    }
    DB::rollBack();

    if (getenv('MVPN_SECRET_EXPORT_AUDIT') === '1') {
        echo "PASS: existing active VPN lookup/notification credentials are valid and distinct; read-only transaction rolled back.\n";
    } else {
        echo "ASTIAN_PAYMENT_URL=https://payments.astian.org\n";
        echo "ASTIAN_PAYMENT_INTERNAL_TOKEN=".$lookup."\n";
        echo "ASTIAN_PAYMENT_WEBHOOK_SECRET=".$notification."\n";
    }
} catch (Throwable $error) {
    // Database/framework exception strings may contain sensitive connection
    // information. Fail explicitly with the safe step, never raw exceptions.
    fwrite(STDERR, "VPN credential export failed at: ".$step.". No credentials changed.\n");
    exit(1);
}
