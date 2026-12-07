"""Contract checks for the Authentik expression; no live provider mutations."""
from pathlib import Path
from types import SimpleNamespace
import textwrap
import unittest


def evaluate(groups=(), active=True, authenticated=True):
    user = SimpleNamespace(
        is_active=active, is_authenticated=authenticated,
        groups=SimpleNamespace(all=lambda: [SimpleNamespace(name=g) for g in groups]),
        avatar="data:image/svg+xml,example", name="VPN User", username="vpn-user",
    )
    scope = {
        "request": SimpleNamespace(user=user),
        "delete_none_values": lambda data: {k: v for k, v in data.items() if v is not None},
        "ak_obj_attr": lambda obj, name, fallback=None: getattr(obj, name, getattr(obj, fallback, None) if fallback else None),
    }
    expression = Path(__file__).with_name("vpn-profile.expression").read_text()
    exec("def mapping():\n" + textwrap.indent(expression, "    "), scope)
    return scope["mapping"]()


class ProfileContract(unittest.TestCase):
    def test_registration_gets_free_not_admin(self):
        claims = evaluate()
        self.assertEqual(claims["groups"], ["vpn-users"])
        self.assertEqual(claims["preferred_username"], "vpn-user")
        self.assertNotIn("picture", claims)

    def test_paid_plan_groups_do_not_grant_administration(self):
        self.assertEqual(evaluate(["plan-pro"])["groups"], ["plan-pro", "vpn-users"])

    def test_real_administrator_membership_is_preserved(self):
        self.assertEqual(evaluate(["vpn-users", "vpn-admins"])["groups"], ["vpn-users", "vpn-admins"])

    def test_anonymous_and_inactive_users_are_not_enrolled(self):
        self.assertEqual(evaluate(active=False), {})
        self.assertEqual(evaluate(authenticated=False), {})


if __name__ == "__main__":
    unittest.main()
