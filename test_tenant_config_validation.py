import unittest

from config import TenantConfigurationError, validate_tenant_configuration


def _tenant(tenant_id="", client_id="", client_secret=""):
    return {
        "tenant_id": tenant_id,
        "client_id": client_id,
        "client_secret": client_secret,
        "allowed_states": ["Texas"],
        "allowed_countries": ["US"],
    }


class TestValidateTenantConfiguration(unittest.TestCase):
    def test_valid_multiple_tenants_passes(self):
        companies = {
            "Customer_1": _tenant("tenant-a", "client-a", "secret-a"),
            "Customer_2": _tenant("tenant-b", "client-b", "secret-b"),
            "Customer_3": _tenant("tenant-c", "client-c", "secret-c"),
        }

        validate_tenant_configuration(companies)  # should not raise

    def test_unconfigured_customers_are_skipped(self):
        companies = {
            "Customer_1": _tenant("tenant-a", "client-a", "secret-a"),
            "Customer_2": _tenant(),
            "Customer_3": _tenant(),
        }

        validate_tenant_configuration(companies)  # should not raise

    def test_duplicate_tenant_id_raises(self):
        companies = {
            "Customer_1": _tenant("shared-tenant", "client-a", "secret-a"),
            "Customer_2": _tenant("shared-tenant", "client-b", "secret-b"),
        }

        with self.assertRaises(TenantConfigurationError) as ctx:
            validate_tenant_configuration(companies)

        message = str(ctx.exception)
        self.assertIn("Customer_1", message)
        self.assertIn("Customer_2", message)

    def test_blank_tenant_id_with_other_credentials_raises(self):
        companies = {
            "Customer_1": _tenant("", "client-a", "secret-a"),
        }

        with self.assertRaises(TenantConfigurationError) as ctx:
            validate_tenant_configuration(companies)

        self.assertIn("Customer_1", str(ctx.exception))

    def test_missing_tenant_id_key_with_other_credentials_raises(self):
        companies = {
            "Customer_1": {
                "client_id": "client-a",
                "client_secret": "secret-a",
                "allowed_states": ["Texas"],
                "allowed_countries": ["US"],
            },
        }

        with self.assertRaises(TenantConfigurationError):
            validate_tenant_configuration(companies)

    def test_error_messages_never_contain_secrets(self):
        secret_value = "super-secret-do-not-leak"
        companies = {
            "Customer_1": _tenant("shared-tenant", "client-a", secret_value),
            "Customer_2": _tenant("shared-tenant", "client-b", secret_value),
        }

        with self.assertRaises(TenantConfigurationError) as ctx:
            validate_tenant_configuration(companies)

        self.assertNotIn(secret_value, str(ctx.exception))
        self.assertNotIn("client-a", str(ctx.exception))
        self.assertNotIn("client-b", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
