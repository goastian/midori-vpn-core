"""Apply only through `ak shell`, with reviewed expression files in /tmp.

Default is a rollback-only integration test. VPN_FREE_ADMISSION_APPLY=1 commits.
No users or real group memberships are created/changed. Snapshot metadata is
printed without secrets or individual user identities; keep the raw log private.
"""

import copy
import hashlib
import json
import os
from pathlib import Path

from django.contrib.auth.models import AnonymousUser
from django.db import transaction
from django.http import HttpRequest

from authentik.core.models import Application, User
from authentik.policies.engine import PolicyEngine
from authentik.policies.expression.models import ExpressionPolicy
from authentik.policies.models import PolicyBinding
from authentik.providers.oauth2.models import OAuth2Provider, ScopeMapping


def settings_hash(provider):
    values = {
        f.attname: str(getattr(provider, f.attname))
        for f in provider._meta.fields
    }
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def evaluate_mapping(mapping, user):
    request = HttpRequest()
    request.user = user
    return mapping.evaluate(user, request)


def admitted(app, user):
    engine = PolicyEngine(app, user)
    engine.request.debug = True  # Test fresh decisions, not cached outcomes.
    return engine.build().result.passing


apply = os.environ.get("VPN_FREE_ADMISSION_APPLY") == "1"
profile_expression = Path("/tmp/vpn-profile.expression").read_text()
admission_expression = Path("/tmp/vpn-admission.expression").read_text()
with transaction.atomic():
    app = Application.objects.select_for_update().get(slug="midori-vpn")
    provider = OAuth2Provider.objects.select_for_update().get(pk=app.provider_id)
    if provider.pk != 14 or provider.sub_mode != "user_uuid":
        raise RuntimeError("Reviewed provider identity/mode changed.")
    if str(app.policy_engine_mode) != "all":
        raise RuntimeError("Reviewed policy engine mode changed.")
    bindings = list(PolicyBinding.objects.select_for_update().filter(target=app))
    if len(bindings) != 1:
        raise RuntimeError("Application bindings changed.")
    binding = bindings[0]
    if (
        str(binding.pk) != "12d78a47-d213-428f-ac8e-df16f093f7f8"
        or not binding.enabled or binding.negate or binding.policy_id
        or binding.user_id or not binding.group_id
        or binding.group.name != "vpn-users" or binding.failure_result
    ):
        raise RuntimeError("Reviewed admission binding changed.")
    profiles = list(ScopeMapping.objects.filter(
        pk__in=provider.property_mappings.values_list("pk", flat=True),
        scope_name="profile",
    ))
    if len(profiles) != 1 or str(profiles[0].pk) != "42cc7fd5-b218-4223-a846-be398ab98581":
        raise RuntimeError("Reviewed profile mapping changed.")
    original_profile = profiles[0]
    original_mapping_ids = set(provider.property_mappings.values_list("pk", flat=True))
    before = settings_hash(provider)
    snapshot = {
        "application": str(app.pk),
        "provider": provider.pk,
        "binding": str(binding.pk),
        "old_group": str(binding.group_id),
        "old_profile": str(original_profile.pk),
        "original_mapping_ids": sorted(str(x) for x in original_mapping_ids),
        "provider_settings_hash": before,
    }
    mapping_name = "Astian MidoriVPN free-admission profile"
    policy_name = "Astian MidoriVPN active-account admission"
    if ScopeMapping.objects.filter(name=mapping_name).exists() or ExpressionPolicy.objects.filter(name=policy_name).exists():
        raise RuntimeError("Named objects already exist; inspect rather than overwrite.")
    candidates = User.objects.filter(is_active=True).exclude(
        groups__name="vpn-users",
    ).exclude(groups__name="vpn-admins")
    test_user = next((user for user in candidates.iterator() if not user.is_superuser), None)
    if not test_user or admitted(app, test_user):
        raise RuntimeError("Cannot reproduce original denial for an active nonmember.")
    profile = ScopeMapping.objects.create(
        name=mapping_name, scope_name="profile", expression=profile_expression,
    )
    policy = ExpressionPolicy.objects.create(
        name=policy_name, expression=admission_expression, execution_logging=False,
    )
    provider.property_mappings.remove(original_profile)
    provider.property_mappings.add(profile)
    binding.group = None
    binding.policy = policy
    binding.save(update_fields=["group", "policy"])

    # Real installed policy engine + mapping evaluator, without persisting users.
    app.refresh_from_db()
    if not admitted(app, test_user):
        raise RuntimeError("Active nonmember is still denied.")
    groups_before = [group.name for group in test_user.groups.all()]
    claims = evaluate_mapping(profile, test_user)
    if set(claims["groups"]) != set(groups_before) | {"vpn-users"}:
        raise RuntimeError("Unexpected group claims.")
    if claims["groups"].count("vpn-users") != 1 or "vpn-admins" in claims["groups"]:
        raise RuntimeError("Duplicate admission or administrative claim granted.")
    for group_name in ("vpn-users", "vpn-admins"):
        member = User.objects.filter(is_active=True, groups__name=group_name).first()
        if member:
            real_groups = [group.name for group in member.groups.all()]
            member_claims = evaluate_mapping(profile, member)["groups"]
            if set(member_claims) != set(real_groups) | {"vpn-users"}:
                raise RuntimeError("Existing group claims were changed.")
            if member_claims.count("vpn-users") != 1:
                raise RuntimeError("Existing admission membership was duplicated.")
    inactive = copy.copy(test_user)
    inactive.is_active = False
    if admitted(app, inactive) or evaluate_mapping(profile, inactive) != {}:
        raise RuntimeError("Inactive user was admitted.")
    anonymous = AnonymousUser()
    if admitted(app, anonymous) or evaluate_mapping(profile, anonymous) != {}:
        raise RuntimeError("Anonymous user was admitted.")
    if list(test_user.groups.values_list("name", flat=True)) != groups_before:
        raise RuntimeError("Real group memberships changed.")
    provider.refresh_from_db()
    if settings_hash(provider) != before:
        raise RuntimeError("Provider scalar settings changed.")
    expected_ids = original_mapping_ids - {original_profile.pk} | {profile.pk}
    if set(provider.property_mappings.values_list("pk", flat=True)) != expected_ids:
        raise RuntimeError("Unexpected scope mapping change.")
    snapshot.update({"new_profile": str(profile.pk), "new_policy": str(policy.pk)})
    print("VPN_FREE_SNAPSHOT:" + json.dumps(snapshot))
    if not apply:
        transaction.set_rollback(True)
print("VPN_FREE_RESULT:" + json.dumps({
    "status": "committed" if apply else "dry-run-rolled-back",
    "checks": [
        "original active nonmember denied", "active nonmember admitted",
        "virtual vpn-users exactly once", "no vpn-admins granted",
        "inactive denied", "anonymous denied", "no real membership changes",
        "provider scalar settings and other scopes preserved",
    ],
}))
