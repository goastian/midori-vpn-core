"""Run via Authentik's `ak shell` after the separately approved cutover gates.

Default: rollback-only dry run. UUID_SUBJECT_APPLY=1 explicitly commits.
UUID_SUBJECT_ROLLBACK=1 reverses only the two reviewed modes, with preconditions.
Changes only the two reviewed provider modes and revokes their tokens/codes.
No client secrets or per-user identities are printed.
"""

import hashlib
import json
import os

from django.db import transaction

from authentik.core.models import Application
from authentik.providers.oauth2.models import (
    AccessToken,
    AuthorizationCode,
    OAuth2Provider,
    RefreshToken,
)


def preserved_settings(provider):
    fields = {
        field.attname: str(getattr(provider, field.attname))
        for field in provider._meta.fields
        if field.name != "sub_mode"
    }
    return hashlib.sha256(
        json.dumps(fields, sort_keys=True).encode()
    ).hexdigest()


apply = os.environ.get("UUID_SUBJECT_APPLY") == "1"
rollback = os.environ.get("UUID_SUBJECT_ROLLBACK") == "1"
expected = {"payment": "user_email", "midori-vpn": "user_username"}
report = []
with transaction.atomic():
    providers = []
    for slug, old_mode in expected.items():
        app = Application.objects.get(slug=slug)
        provider = OAuth2Provider.objects.select_for_update().get(pk=app.provider_id)
        if provider.sub_mode != ("user_uuid" if rollback else old_mode):
            raise RuntimeError("Provider mode changed; repeat the reviewed preflight.")
        providers.append((slug, provider, preserved_settings(provider)))
    if len({p.pk for _, p, _ in providers}) != len(expected):
        raise RuntimeError("Providers must be distinct.")
    for slug, provider, before in providers:
        target = expected[slug] if rollback else "user_uuid"
        provider.sub_mode = target
        provider.save(update_fields=["sub_mode"])
        counts = {}
        for model in (AccessToken, RefreshToken, AuthorizationCode):
            counts[model.__name__] = model.objects.filter(
                provider=provider, revoked=False
            ).update(revoked=True)
        provider.refresh_from_db()
        if provider.sub_mode != target or preserved_settings(provider) != before:
            raise RuntimeError("Unexpected provider settings change.")
        report.append({"application": slug, "revoked": counts})
    if not apply:
        transaction.set_rollback(True)
print("UUID_MODE_RESULT:" + json.dumps({
    "status": "committed" if apply else "dry-run-rolled-back",
    "direction": "rollback" if rollback else "forward",
    "providers": report,
}))
