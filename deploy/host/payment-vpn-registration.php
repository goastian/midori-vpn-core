<?php

declare(strict_types=1);

namespace MidoriVPN\Deployment;

use App\Models\Service;
use Illuminate\Support\Facades\DB;
use RuntimeException;

/**
 * Register exactly one technical service. No catalog, customer or provider API.
 * False is always dry-run; existing or ambiguous registrations are never reused.
 */
function registerPaymentVpnService(bool $apply): array
{
    return DB::transaction(function () use ($apply): array {
        if (DB::connection()->getDriverName() === 'pgsql') {
            DB::select("SELECT pg_advisory_xact_lock(hashtextextended('midori-vpn-service-registration', 0))");
        }
        $candidates = Service::query()->where(function ($query) {
            $query->whereRaw('lower(slug) LIKE ?', ['%vpn%'])
                ->orWhereRaw('lower(slug) LIKE ?', ['%midori%']);
        })->count();
        if ($candidates !== 0) {
            throw new RuntimeException('Existing VPN/Midori service found; refusing creation or key rotation.');
        }
        if (! $apply) {
            return ['status' => 'would-create', 'slug' => 'midori-vpn', 'credentials_exported' => false];
        }

        $lookup = bin2hex(random_bytes(32));
        $notification = bin2hex(random_bytes(32));
        if (hash_equals($lookup, $notification)) {
            throw new RuntimeException('Credential generation did not produce distinct keys.');
        }
        $service = Service::create([
            'name' => 'MidoriVPN',
            'slug' => 'midori-vpn',
            'description' => 'Technical VPN entitlement lookup and signed notification service. No paid catalog configured.',
            'api_base_url' => 'https://vpn.astian.org',
            'internal_api_key' => $lookup,
            'api_key' => $notification,
            'provisioning_endpoint' => '/api/v1/billing/notifications',
            'deprovisioning_endpoint' => '/api/v1/billing/notifications',
            'is_active' => true,
        ]);
        $service->refresh();
        if (! hash_equals($lookup, (string) $service->internal_api_key)
            || ! hash_equals($notification, (string) $service->api_key)
            || $service->getRawOriginal('api_key') === $notification
            || $service->getRawOriginal('internal_api_key') === $lookup) {
            throw new RuntimeException('Encrypted credential round-trip failed; registration rolled back.');
        }

        // Deliberately return no credentials: handoff is a separate protected
        // read-only operation after this transaction has committed.
        return [
            'status' => 'created',
            'id' => $service->id,
            'slug' => $service->slug,
            'is_active' => $service->is_active,
            'credentials_exported' => false,
        ];
    });
}
