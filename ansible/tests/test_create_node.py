import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "create_node", ROOT / "ansible/scripts/create_node.py"
)
CREATE_NODE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CREATE_NODE)


class NodeScaffoldTests(unittest.TestCase):
    def test_base_host_vars_include_module_schema_with_blank_values(self):
        files = CREATE_NODE.base_host_vars(
            "test01",
            {
                "name": "test01",
                "tier": 1,
                "region": 1,
                "node_id": 1,
                "geo": {"region": "ASIA_EAST", "country": "CHINA"},
                "wireguard": {"public_key": "public-key"},
                "node_token": "abcd",
            },
            local=True,
        )
        node = files["node.yml"]["node"]
        self.assertEqual(node["peering"]["display_name"], "")
        self.assertEqual(node["peering"]["exporters"], {"wireguard": "", "bird": "", "node": ""})
        self.assertEqual(files["deploy.yml"]["deploy"]["network_backend"], "systemd-networkd")
        self.assertEqual(files["intra.yml"]["intra"]["explicit_confed_peers"], [])
        self.assertEqual(files["dn42.yml"]["dn42"]["own_ipv6"], "")
        self.assertEqual(files["iana.yml"]["iana"]["router_id"], "")
        self.assertEqual(files["wireguard.yml"]["wireguard"]["default_private_key_ref"], "test01/default")

    def test_wireguard_endpoint_is_omitted_when_not_publicly_reachable(self):
        self.assertEqual(
            CREATE_NODE.node_wireguard_config("public-key", ""),
            {"public_key": "public-key"},
        )
        self.assertEqual(
            CREATE_NODE.node_wireguard_config("public-key", "vpn.example.net"),
            {"public_key": "public-key", "endpoint_host": "vpn.example.net"},
        )

    def test_tinc_identity_keys_use_native_rsa_pem_formats(self):
        private, public = CREATE_NODE.generate_tinc_key()
        self.assertTrue(private.startswith("-----BEGIN RSA PRIVATE KEY-----"))
        self.assertTrue(public.startswith("-----BEGIN RSA PUBLIC KEY-----"))

    def test_geo_choices_are_constrained_by_internal_region_and_geo_region(self):
        geo = {
            "geo_region": {"EUROPE": 41, "ASIA_EAST": 52},
            "geo_country": {"FRANCE": 1250, "JAPAN": 1392, "GERMANY": 1276},
        }
        options = {"geo_by_internal_region": {
            1: {"regions": {"ASIA_EAST": {"countries": ["JAPAN"]}}},
            2: {"regions": {"EUROPE": {"countries": ["FRANCE", "GERMANY"]}}},
        }}
        regions, countries = CREATE_NODE.geo_choices_for_region(options, geo, 1)
        self.assertEqual(regions, ["ASIA_EAST"])
        self.assertEqual(countries, ["JAPAN"])

    def test_geo_option_names_are_validated(self):
        with self.assertRaisesRegex(ValueError, "Unknown geo.region"):
            CREATE_NODE.geo_choices_for_region(
                {"geo_by_internal_region": {1: {"regions": {"MARS": {}}}}},
                {"geo_region": {}, "geo_country": {}},
                1,
            )

    def test_numeric_options_keep_ids_and_show_configured_labels(self):
        choices, values = CREATE_NODE.labeled_numeric_choices(
            {1: "Asia", 2: "Europe"}, {1, 2, 4}
        )
        self.assertEqual(choices, ["1 (Asia)", "2 (Europe)", "4 (Region 4)"])
        self.assertEqual(values["1 (Asia)"], 1)

    def test_token_is_selected_from_unused_address(self):
        prefix = "2001:db8:1::/48"
        used = {"2001:db8:1::1", "2001:db8:1::2"}
        self.assertEqual(CREATE_NODE.make_token(prefix, used, "0003"), "0003")

    def test_duplicate_token_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicates an existing"):
            CREATE_NODE.make_token(
                "2001:db8:1::/48", {"2001:db8:1::2"}, "2"
            )

    def test_invalid_token_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "hexadecimal"):
            CREATE_NODE.make_token("2001:db8:1::/48", set(), "xyz")


if __name__ == "__main__":
    unittest.main()
