"""Contract tests for public metadata and a synthetic platform record."""
import copy
import json
from pathlib import Path
import sys
import unittest
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parents[1] / "app-settings/parity"
before = sys.path[:]
sys.path.insert(0, str(ROOT))
try:
    import verify as v
finally:
    sys.path[:] = before


class SettingsParity(unittest.TestCase):
    def setUp(self):
        self.layout, self.profiles, self.hashes, self.sources = [v.load(ROOT / name) for name in (
            "settings.json", "profiles.json", "paas-sha256.json", "sources.json")]
        self.xml = ET.Element("odoo")
        self.mapping = {}
        self.data = {}
        self.expected = {}
        for service, rows in self.layout.items():
            record = ET.SubElement(self.xml, "record", id="cloud_app_" + service.replace("-", "_"))
            element = ET.SubElement(record, "field", name="helm_value_specs")
            values = []
            self.mapping[service] = {}
            self.expected[service] = {}
            self.data[service] = (element, values)
            for row in rows:
                name = row["key"]
                alias = "arg." + name
                self.mapping[service][name] = alias
                field = {"key": alias, "label": row["label"], "type": "text"}
                if row.get("edit") == "create":
                    field["create_only"] = True
                values.append(field)
                profile = v.defs.shape(
                    field, row["label"], "text", when="create" if field.get("create_only") else None)
                profile["policy"] = v.fingerprint([False, len(values) - 1, field])
                self.expected[service][name] = v.fingerprint(profile)

    def check(self):
        v.validate(self.layout, self.profiles, self.hashes, self.sources)

    def platform(self):
        for element, values in self.data.values():
            element.text = json.dumps({"optional": values})
        return v.check_paas(self.layout, self.expected, ET.tostring(self.xml), self.mapping)

    def test_coverage_and_local_ui(self):
        self.check()
        v.check_omnigent(self.profiles)
        self.assertEqual(self.platform(), [])

    def test_missing_keys_and_old_labels_reported_together(self):
        for service, key in (("litellm", "ui_session_duration"), ("litellm", "password_breach_check"),
                             ("hermes-agent", "github_token"), ("code-server", "log_level"),
                             ("tailscale", "log_level")):
            rows = self.data[service][1]
            rows[:] = [f for f in rows if f["key"] != "arg." + key]
        for service in ("woowtechbot", "litellm"):
            self.data[service][1][0]["label"] = "old"
        results = self.platform()
        self.assertEqual(sum(x.endswith(" missing") for x in results), 5)
        self.assertEqual(sum(x.endswith(" label") for x in results), 2)

    def test_initial_only_is_enforced_on_both_families(self):
        for f in self.data["headscale"][1]:
            f.pop("create_only", None)
        self.assertEqual(sum(x.endswith(" editable") for x in self.platform()), 2)
        self.profiles["headscale"]["podman"]["ipv4_prefix"]["when"] = "install"
        with self.assertRaises(ValueError):
            self.check()

    def test_secret_cannot_receive_a_default(self):
        self.profiles["hermes-agent"]["podman"]["github_token"]["default"] = "example"
        with self.assertRaises(ValueError):
            self.check()

    def test_string_create_flag_does_not_bypass_lock(self):
        for f in self.data["headscale"][1]:
            if f.get("create_only"):
                f["create_only"] = "false"
        self.assertEqual(sum(x.endswith(" editable") for x in self.platform()), 2)

    def test_validation_and_confirmation_changes_are_detected(self):
        field = self.data["hermes-agent"][1][0]
        for k, value in (("secret_ref", {"key": "example"}), ("confirm_change", "confirm"),
                         ("format", "email"), ("min", 1), ("max", 2), ("integer", True),
                         ("description", "new"), ("min_chart", "1.0.0")):
            with self.subTest(k=k):
                field[k] = value
                self.assertEqual(len(self.platform()), 1)
                del field[k]

    def test_required_group_and_order_cannot_change_silently(self):
        sample = self.data["emqx"][1]
        sample.reverse()
        self.assertEqual(len(self.platform()), 2)
        sample.reverse()
        self.assertEqual(self.platform(), [])
        self.data["emqx"][0].text = json.dumps({"required": sample[:1], "optional": sample[1:]})
        errors = v.check_paas(self.layout, self.expected, ET.tostring(self.xml), self.mapping)
        self.assertEqual(len(errors), 1)

    def test_n8n_log_level_option_order(self):
        options = self.profiles["n8n"]["podman"]["log_level"]["options"]
        self.assertEqual(options, ["error", "warn", "info", "debug"])
        # CI has no private template. Pin the independently verified profile digest.
        self.assertEqual(self.hashes["n8n"]["log_level"],
                         "6f4be152d744fe674c52382775153db9893c3c056d3d641c8c44879c053e01cf")
        fields = self.data["n8n"][1]
        field = next(f for f in fields if f["key"] == "arg.log_level")
        field.update(type="select", options=options)
        profile = v.defs.shape(field, field["label"], "select", options)
        profile["policy"] = v.fingerprint([False, fields.index(field), field])
        self.expected["n8n"]["log_level"] = v.fingerprint(profile)
        self.assertEqual(self.platform(), [])

        for changed in (["info", "warn", "error", "debug"], options[::-1]):
            with self.subTest(order=changed):
                field["options"] = changed
                self.assertEqual(self.platform(), ["paas/n8n/log_level definition"])

    def test_secret_input_default_rejected_before_projection(self):
        with self.assertRaises(ValueError):
            v.defs.shape({"default": "example"}, "token", "password")

    def test_duplicate_key_rejected(self):
        prefs = self.data["emqx"][1]
        prefs.append(prefs[0])
        with self.assertRaises(ValueError):
            self.platform()

    def test_changed_control_options_default_or_type(self):
        original = self.profiles["litellm"]["podman"]
        for key, prop, new in (("log_level", "options", ["DEBUG"]), ("api_docs", "default", 1),
                               ("ui_session_duration", "type", "text"), ("log_level", "default", "ERROR")):
            clone = copy.deepcopy(original)
            clone[key][prop] = new
            self.assertEqual(v.compare(original, clone, "candidate"), [f"candidate/{key} {prop}"])

    def test_optional_label_does_not_relax_the_install_requirement(self):
        self.profiles["tailscale"]["podman"]["hostname"]["required"] = False
        with self.assertRaises(ValueError):
            self.check()

    def test_hourly_choice_parity_preserves_the_full_legacy_range(self):
        hours = [f"{n}h" for n in range(1, 25)]
        for platform in ("ha", "podman"):
            field = self.profiles["litellm"][platform]["ui_session_duration"]
            self.assertEqual(field["type"], "select")
            self.assertEqual(field["options"], hours)
        self.assertEqual(self.profiles["litellm"]["ha"]["ui_session_duration"]["default"], "4h")

    def test_form_defaults_are_the_new_install_values(self):
        # Woow_podman_litellm: config/settings.json defaults equal config/litellm.env.example; an older env file's
        # missing keys are filled by its installer (scripts/render-args.sh), never by the form default.
        defaults = {r["key"]: r["freshTarget"] for r in self.layout["litellm"] if "freshTarget" in r}
        self.assertEqual(defaults, {"api_docs": False, "ui_session_duration": "4h",
                                    "log_level": "WARNING", "spend_logs_retention": "30d"})
        podman = self.profiles["litellm"]["podman"]
        self.assertEqual({k: podman[k]["default"] for k in defaults}, defaults)

    def test_litellm_log_levels_match_paas_and_ha(self):
        # PaaS offers ERROR and WARNING, the HA add-on error and warning (accepted: case only).
        self.assertEqual(self.profiles["litellm"]["podman"]["log_level"]["options"], ["ERROR", "WARNING"])
        self.assertEqual(self.profiles["litellm"]["ha"]["log_level"]["options"], ["error", "warning"])


    def test_podman_headscale_does_not_offer_trace(self):
        # At trace headscale writes pre-auth keys into its log: Podman offers what PaaS does (Woow_podman_vpn_headscale_package#17).
        self.assertEqual(self.profiles["headscale"]["podman"]["log_level"]["options"], ["debug", "info", "warn", "error"])


if __name__ == "__main__":
    unittest.main()
