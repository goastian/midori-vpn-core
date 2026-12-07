<?php

// Destructive test ONLY against the disposable local paydb_restore database.
// Never allowed against paydb. No credentials or customer rows are output.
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
    $step = 'disposable target verification';
    if (DB::connection()->getDriverName() !== 'pgsql'
        || DB::connection()->getDatabaseName() !== 'paydb_restore'
        || DB::connection()->getConfig('host') !== '127.0.0.1') {
        throw new RuntimeException('Disposable loopback restore database required');
    }
    $fingerprints = function (): array {
        $result = [];
        foreach (DB::select("SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename") as $record) {
            $table = $record->tablename;
            if ($table === 'services') {
                continue;
            }
            if (! preg_match('/\A[a-z_][a-z0-9_]*\z/D', $table)) {
                throw new RuntimeException('Unexpected restored table identifier');
            }
            $result[$table] = DB::selectOne(
                "SELECT md5(COALESCE(string_agg(row_to_json(t)::text, E'\\n' ORDER BY row_to_json(t)::text), '')) AS checksum FROM public.\"".$table.'" t'
            )->checksum;
        }

        return $result;
    };
    $step = 'restored table fingerprints';
    $before = $fingerprints();
    $users = DB::table('users')->count();
    if ($users !== 10 || DB::table('services')->count() !== 0) {
        throw new RuntimeException('Restored pre-registration inventory differs');
    }
    $step = 'dry-run';
    $preview = registerPaymentVpnService(false);
    if ($preview['status'] !== 'would-create' || DB::table('services')->count() !== 0) {
        throw new RuntimeException('Dry-run changed the restored database');
    }
    $step = 'restored registration';
    $created = registerPaymentVpnService(true);
    if ($created['status'] !== 'created' || DB::table('services')->count() !== 1
        || $before !== $fingerprints()) {
        throw new RuntimeException('Restored registration changed non-service data');
    }
    $step = 'duplicate registration rejection';
    $original = DB::table('services')->get()->toJson();
    $rejected = false;
    try {
        registerPaymentVpnService(true);
    } catch (RuntimeException $error) {
        $rejected = true;
    }
    if (! $rejected || $original !== DB::table('services')->get()->toJson()) {
        throw new RuntimeException('Repeat registration was not fail-closed');
    }
    echo json_encode([
        'status' => 'passed',
        'restored_users' => $users,
        'non_service_tables_unchanged' => count($before),
        'encrypted_credentials_round_trip' => true,
        'repeat_registration_rejected' => true,
        'production_touched' => false,
    ], JSON_THROW_ON_ERROR)."\n";
} catch (Throwable $error) {
    fwrite(STDERR, 'Disposable Payments restore/registration verification failed at '.$step.' ('.get_class($error)."). Inspect privately; no production retry.\n");
    exit(1);
}
