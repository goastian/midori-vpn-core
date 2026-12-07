<?php

declare(strict_types=1);

use App\Models\Service;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

use function MidoriVPN\Deployment\registerPaymentVpnService;

require_once __DIR__.'/payment-vpn-registration.php';

class PaymentVpnRegistrationTest extends TestCase
{
    use RefreshDatabase;

    public function test_dry_run_writes_nothing(): void
    {
        $result = registerPaymentVpnService(false);
        $this->assertSame('would-create', $result['status']);
        $this->assertDatabaseCount('services', 0);
    }

    public function test_creation_encrypts_distinct_credentials_without_changing_business_data(): void
    {
        User::factory()->create(['is_admin' => false]);
        $tables = ['users', 'products', 'plans', 'subscriptions', 'service_credentials', 'invoices'];
        $before = [];
        foreach ($tables as $table) {
            $before[$table] = DB::table($table)->orderBy('id')->get()->toJson();
        }
        $result = registerPaymentVpnService(true);
        $this->assertSame('created', $result['status']);
        $this->assertFalse($result['credentials_exported']);
        $this->assertArrayNotHasKey('api_key', $result);
        $this->assertArrayNotHasKey('internal_api_key', $result);
        $this->assertDatabaseCount('services', 1);
        $service = Service::where('slug', 'midori-vpn')->sole();
        $this->assertTrue($service->is_active);
        $this->assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $service->api_key);
        $this->assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $service->internal_api_key);
        $this->assertNotSame($service->api_key, $service->internal_api_key);
        $this->assertNotSame($service->api_key, $service->getRawOriginal('api_key'));
        $this->assertNotSame($service->internal_api_key, $service->getRawOriginal('internal_api_key'));
        $this->assertSame('https://vpn.astian.org/api/v1/billing/notifications', $service->getProvisioningUrl());
        foreach ($tables as $table) {
            $this->assertSame($before[$table], DB::table($table)->orderBy('id')->get()->toJson(), $table);
        }
    }

    public function test_existing_registration_is_not_replaced_or_rotated(): void
    {
        registerPaymentVpnService(true);
        $original = DB::table('services')->get()->toJson();
        try {
            registerPaymentVpnService(true);
            $this->fail('Duplicate creation should be refused.');
        } catch (RuntimeException $error) {
            $this->assertStringContainsString('refusing creation', $error->getMessage());
        }
        $this->assertSame($original, DB::table('services')->get()->toJson());
    }

    public function test_other_vpn_like_slug_is_not_repurposed(): void
    {
        Service::create(['slug' => 'legacy-vpn', 'name' => 'Existing', 'is_active' => false]);
        $this->expectException(RuntimeException::class);
        registerPaymentVpnService(true);
    }
}
