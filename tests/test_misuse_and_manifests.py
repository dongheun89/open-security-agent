"""Signals a name inventory cannot see, data-surface filtering, and directory manifest review."""
import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from open_security_agent import crypto_inventory, crypto_misuse, manifests, review
from open_security_agent.inputs import _final_path, read_scoped

ROOT = Path(__file__).resolve().parents[1]


def der(tag, body):
    length = len(body)
    head = bytes([length]) if length < 0x80 else bytes([0x80 | len(length.to_bytes(4, "big").lstrip(b"\0"))]) + length.to_bytes(4, "big").lstrip(b"\0")
    return bytes([tag]) + head + body


def rsa_public_pem(bits, pkcs1=False):
    modulus = (1 << (bits - 1)) | 1
    key = der(0x30, der(0x02, b"\0" + modulus.to_bytes(bits // 8, "big")) + der(0x02, b"\x01\x00\x01"))
    if pkcs1:
        label, body = "RSA PUBLIC KEY", key
    else:
        oid = der(0x06, bytes.fromhex("2a864886f70d010101"))
        label, body = "PUBLIC KEY", der(0x30, der(0x30, oid + der(0x05, b"")) + der(0x03, b"\0" + key))
    text = base64.encodebytes(body).decode()
    return f"-----BEGIN {label}-----\n{text}-----END {label}-----\n"


def signals(text):
    return [(row.get("signal"), row["line"]) for row in crypto_inventory.inventory(text.encode())["misuse_signals"]]


class MisuseSignalTest(unittest.TestCase):
    def test_weak_key_sizes_need_an_asymmetric_context(self):
        self.assertEqual(signals("crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })"), [("weak-key-size", 1)])
        self.assertEqual(signals("key = rsa.generate_private_key(65537, 1024)"), [("weak-key-size", 1)])
        self.assertEqual(signals("openssl req -newkey rsa:1024 -nodes"), [("weak-key-size", 1)])
        self.assertEqual(signals("ssh-keygen -t rsa -b 1024"), [("weak-key-size", 1)])
        self.assertEqual(signals("rsa_key_size = 1024"), [("weak-key-size", 1)])
        for strong_or_symmetric in ("modulusLength: 4096", "key_size = 256  aes", "AESGCM.generate_key(bit_length=256)",
                                    "rsa.generate_private_key(65537, 2048)", "# RSA.generate(1024) was removed"):
            with self.subTest(text=strong_or_symmetric):
                self.assertEqual(signals(strong_or_symmetric), [])

    def test_disabled_verification_and_confusable_jwt(self):
        cases = {
            "https.request({ rejectUnauthorized: false })": "tls-verification-disabled",
            "requests.get(url, verify=False)": "tls-verification-disabled",
            "tls.Config{InsecureSkipVerify: true}": "tls-verification-disabled",
            "ctx.verify_mode = ssl.CERT_NONE": "tls-verification-disabled",
            "curl -k https://internal.example/health": "tls-verification-disabled",
            'jwt.decode(token, key, algorithms=["none"])': "jwt-none-algorithm",
            'jwt.verify(token, key, { algorithms: ["HS256", "RS256"] })': "jwt-mixed-algorithms",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual([name for name, _ in signals(text)], [expected])
        for safe in ("requests.get(url, verify=True)", 'algorithms=["RS256"]', "rejectUnauthorized: true",
                     "// requests.get(url, verify=False) is forbidden here"):
            with self.subTest(text=safe):
                self.assertEqual(signals(safe), [])

    def test_pem_public_key_size_and_private_key_position(self):
        for pkcs1 in (False, True):
            weak = crypto_misuse.key_material("header\n" + rsa_public_pem(1024, pkcs1))
            self.assertEqual(weak, [{"line": 2, "key": "RSA public key", "bits": 1024,
                                     "signal": "weak-public-key", "cwe": "CWE-326"}])
            self.assertEqual(crypto_misuse.key_material(rsa_public_pem(3072, pkcs1)),
                             [{"line": 1, "key": "RSA public key", "bits": 3072}])
        secret = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
        text = f"x = 1\n-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n"
        report = crypto_inventory.inventory(text.encode(), "src/keys.py")
        self.assertEqual(report["misuse_signals"], [{"line": 2, "signal": "private-key-material", "cwe": "CWE-321"}])
        self.assertNotIn(secret, json.dumps(report))
        self.assertEqual(crypto_misuse.key_material("-----BEGIN PUBLIC KEY-----\nnot base64!\n-----END PUBLIC KEY-----"), [])


class SurfaceTest(unittest.TestCase):
    def test_translations_lockfiles_and_built_output_are_not_production(self):
        cases = {
            "data/static/i18n/pt_BR.json": "generated-or-data", "locales/en/common.json": "generated-or-data",
            "package-lock.json": "generated-or-data", "services/api/poetry.lock": "generated-or-data",
            "web/dist/app.js": "generated-or-data", "vendor/lib/crypto.go": "generated-or-data",
            "static/app.min.js": "generated-or-data", "tests/test_keys.py": "test-or-doc", "README.md": "test-or-doc",
            "lib/insecurity.ts": "production", "config/default.yml": "production", "requirements.txt": "production",
        }
        for path, expected in cases.items():
            self.assertEqual(crypto_inventory.classify_surface(path), expected, path)

    def test_production_only_skips_data_and_reports_misuse(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "i18n").mkdir()
            (root / "lib").mkdir()
            (root / "i18n/en.json").write_text('{"hint": "RSA is used here", "more": "md5"}')
            (root / "package-lock.json").write_text('{"integrity": "sha1-abc"}')
            (root / "lib/auth.ts").write_text("const k = generate('rsa', { modulusLength: 1024 })\nfetch(u, { rejectUnauthorized: false })\n")
            everything = crypto_inventory.inventory_directory(root)
            self.assertEqual(everything["files_with_candidates"], 3)
            report = crypto_inventory.inventory_directory(root, production_only=True)
            self.assertEqual([row["path"] for row in report["files"]], ["lib/auth.ts"])
            self.assertEqual(report["files_skipped"], {"generated-or-data": 2})
            self.assertEqual(report["misuse_summary"], {"tls-verification-disabled": 1, "weak-key-size": 1})
            self.assertEqual(set(report["misuse_notes"]), {"tls-verification-disabled", "weak-key-size"})


POD = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"},
       "spec": {"containers": [{"name": "app", "image": "example.invalid/app:1", "securityContext": {"privileged": True}}]}}
BINDING = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": "everyone-admin"},
           "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
           "subjects": [{"kind": "Group", "name": "system:authenticated", "apiGroup": "rbac.authorization.k8s.io"}]}


class ManifestDirectoryTest(unittest.TestCase):
    def tree(self, temp):
        root = Path(temp)
        (root / "k8s").mkdir()
        (root / "k8s/pod.json").write_text(json.dumps(POD))
        (root / "k8s/binding.json").write_text(json.dumps(BINDING))
        (root / "k8s/namespace.json").write_text(json.dumps({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "x"}}))
        (root / "k8s/package.json").write_text('{"name": "not-kubernetes"}')
        (root / "k8s/broken.json").write_text('{"kind": not json')
        (root / "chart.yaml").write_text("kind: Pod\nmetadata:\n  name: {{ .Release.Name }}\n")
        return root

    def test_json_objects_are_routed_and_counted_without_yaml(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(manifests, "_yaml", return_value=None):
            report = manifests.review_directory(self.tree(temp))
        self.assertEqual(report["objects_reviewed"], 2)
        self.assertEqual({obj["resource"] for obj in report["objects"]},
                         {"default/Pod/web", "cluster/ClusterRoleBinding/everyone-admin"})
        self.assertEqual(report["unsupported_kinds"], {"Namespace": 1})
        self.assertEqual(report["files_skipped"], {"yaml-needs-pyyaml": 1, "unparseable": 1, "not-kubernetes": 1})
        self.assertFalse(report["complete"])
        self.assertFalse(report["yaml_support"])
        self.assertGreaterEqual(report["by_rule"]["K01"]["review"], 1)
        self.assertGreater(report["checks"]["review"], 0)
        self.assertNotIn("example.invalid", json.dumps(report))

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "install the yaml extra")
    def test_multi_document_yaml_and_templates(self):
        import yaml
        with tempfile.TemporaryDirectory() as temp:
            root = self.tree(temp)
            (root / "bundle.yaml").write_text(yaml.safe_dump_all([POD | {"metadata": {"name": "second"}}, BINDING]))
            report = manifests.review_directory(root)
        self.assertTrue(report["yaml_support"])
        self.assertTrue(report["complete"])
        self.assertEqual(report["objects_reviewed"], 4)
        self.assertEqual(report["files_skipped"], {"template": 1, "unparseable": 1, "not-kubernetes": 1})

    def test_scope_must_be_a_real_directory(self):
        with self.assertRaises(ValueError):
            manifests.review_directory(ROOT / "README.md")


class ImageDigestRuleTest(unittest.TestCase):
    def pod(self, *images):
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"},
                "spec": {"containers": [{"name": f"c{index}", "image": image}
                                        for index, image in enumerate(images)]}}

    def rule_rows(self, pod, **kwargs):
        report = review.audit(json.dumps(pod).encode(), **kwargs)
        return [row for row in report["observations"] if row["rule"] == review.IMAGE_DIGEST_RULE]

    def test_rule_is_opt_in(self):
        self.assertEqual(self.rule_rows(self.pod("app:1")), [])
        rows = self.rule_rows(self.pod("app:1"), image_digests=True)
        self.assertEqual([row["state"] for row in rows], ["review"])
        self.assertEqual(rows[0]["at"], "/spec/containers/0/image")

    def test_tag_bare_name_and_port_registry_are_flagged(self):
        pod = self.pod("app:1", "app", "host:5000/name:tag")
        rows = self.rule_rows(pod, image_digests=True)
        self.assertEqual([row["state"] for row in rows], ["review", "review", "review"])
        self.assertEqual([row["observed"] for row in rows], ["app:1", "app", "name:tag"])

    def test_digest_pin_passes(self):
        digest = "a" * 64
        rows = self.rule_rows(self.pod(f"app@sha256:{digest}"), image_digests=True)
        self.assertEqual([row["state"] for row in rows], ["pass"])

    def test_credentials_and_registry_are_not_observed(self):
        rows = self.rule_rows(self.pod("user:secret@registry.example:5000/team/app:1"), image_digests=True)
        self.assertEqual(rows[0]["observed"], "team/app:1")
        self.assertNotIn("secret", json.dumps(rows))
        self.assertNotIn("registry.example", json.dumps(rows))

    def test_init_and_ephemeral_containers_are_checked(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"}, "spec": {
            "containers": [{"name": "app", "image": "app@sha256:" + "b" * 64}],
            "initContainers": [{"name": "init", "image": "init:1"}],
            "ephemeralContainers": [{"name": "debug", "image": "debug"}],
        }}
        rows = self.rule_rows(pod, image_digests=True)
        self.assertEqual([row["state"] for row in rows], ["pass", "review", "review"])
        self.assertTrue(rows[1]["at"].startswith("/spec/initContainers/0/image"))

    def test_directory_review_reports_the_rule_when_asked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pod.json").write_text(json.dumps(self.pod("app:1")))
            plain = manifests.review_directory(root)
            opted = manifests.review_directory(root, image_digests=True)
        self.assertNotIn(review.IMAGE_DIGEST_RULE, plain["by_rule"])
        self.assertEqual(opted["by_rule"][review.IMAGE_DIGEST_RULE], {"pass": 0, "review": 1})
        self.assertTrue(opted["image_digests"])


class SingleManifestTest(unittest.TestCase):
    """The single-file commands read one named manifest, not a directory tree."""

    def test_json_bytes_and_hash_pass_through_untouched(self):
        raw = json.dumps(POD, indent=2).encode("utf-8")
        manifest, digest = manifests.read_manifest(raw, ".json")
        self.assertEqual(manifest, raw)
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        report = review.audit(manifest, source_sha256=digest)
        self.assertEqual(report["input_sha256"], hashlib.sha256(raw).hexdigest())

    def test_any_other_suffix_keeps_the_json_default(self):
        raw = json.dumps(POD).encode("utf-8")
        for suffix in (".manifest", "", ".txt"):
            with self.subTest(suffix=suffix):
                manifest, digest = manifests.read_manifest(raw, suffix)
                self.assertEqual(manifest, raw)
                self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
                self.assertEqual(review.audit(manifest)["resource"], "default/Pod/web")

    def test_yaml_manifest_is_reviewed_like_json(self):
        if importlib.util.find_spec("yaml") is None:
            self.skipTest("install the yaml extra")
        import yaml
        raw = yaml.safe_dump(POD).encode("utf-8")
        manifest, digest = manifests.read_manifest(raw, ".yaml")
        report = review.audit(manifest, source_sha256=digest)
        from_json = review.audit(json.dumps(POD).encode("utf-8"))
        self.assertEqual(report["resource"], "default/Pod/web")
        self.assertEqual(report["observations"], from_json["observations"])
        self.assertEqual(report["input_sha256"], hashlib.sha256(raw).hexdigest())

    def test_yaml_without_the_extra_names_what_to_install(self):
        with mock.patch.object(manifests, "_yaml", return_value=None):
            with self.assertRaises(ValueError) as raised:
                manifests.read_manifest(b"kind: Pod\n", ".yaml")
        self.assertIn("open-security-agent[yaml]", str(raised.exception))

    def test_multi_document_yaml_is_refused_whole(self):
        if importlib.util.find_spec("yaml") is None:
            self.skipTest("install the yaml extra")
        import yaml
        raw = yaml.safe_dump_all([POD, POD]).encode("utf-8")
        with self.assertRaises(ValueError) as raised:
            manifests.read_manifest(raw, ".yml")
        self.assertIn("exactly one document", str(raised.exception))

    def test_template_yaml_is_refused_without_partial_result(self):
        if importlib.util.find_spec("yaml") is None:
            self.skipTest("install the yaml extra")
        with self.assertRaises(ValueError) as raised:
            manifests.read_manifest(b'kind: Pod\nmetadata:\n  name: {{ .Release.Name }}\n', ".yaml")
        self.assertIn("template", str(raised.exception))

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "open_security_agent", *args], cwd=ROOT,
                              capture_output=True, text=True, encoding="utf-8")

    def test_review_hashes_the_named_extensionless_manifest(self):
        raw = json.dumps(POD, indent=2).encode("utf-8")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "pod.manifest"
            path.write_bytes(raw)
            result = self.run_cli("review", str(path))
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["resource"], "default/Pod/web")
        self.assertEqual(data["input_sha256"], hashlib.sha256(raw).hexdigest())

    def test_retest_hashes_the_named_files(self):
        before = json.dumps(POD).encode("utf-8")
        after = json.dumps({**POD, "spec": {"containers": [
            {"name": "app", "image": "example.invalid/app:1",
             "securityContext": {"privileged": False}}]}}).encode("utf-8")
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "before.manifest").write_bytes(before)
            (Path(temp) / "after.manifest").write_bytes(after)
            result = self.run_cli("retest-manifests", "before.manifest", "after.manifest",
                                  "--scope", temp)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["before_sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(data["after_sha256"], hashlib.sha256(after).hexdigest())
class ReadOnlyRootRuleTest(unittest.TestCase):
    def pod(self, *contexts):
        return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"},
                "spec": {"containers": [{"name": f"c{index}", "image": "app@sha256:" + "a" * 64,
                                         **({"securityContext": context} if context is not None else {})}
                                        for index, context in enumerate(contexts)]}}

    def rule_rows(self, pod, **kwargs):
        report = review.audit(json.dumps(pod).encode(), **kwargs)
        return [row for row in report["observations"] if row["rule"] == review.READONLY_ROOT_RULE]

    def test_rule_is_opt_in_for_every_profile(self):
        for profile in review.PROFILES:
            with self.subTest(profile=profile):
                self.assertEqual(self.rule_rows(self.pod({}), profile=profile), [])
                self.assertEqual(len(self.rule_rows(self.pod({}), profile=profile, readonly_root=True)), 1)

    def test_declared_true_passes_and_points_at_the_container_context(self):
        rows = self.rule_rows(self.pod({"readOnlyRootFilesystem": True}), readonly_root=True)
        self.assertEqual([row["state"] for row in rows], ["pass"])
        self.assertEqual(rows[0]["at"], "/spec/containers/0/securityContext/readOnlyRootFilesystem")
        self.assertEqual(rows[0]["observed"], "true")

    def test_false_and_missing_are_reviewed(self):
        rows = self.rule_rows(self.pod({"readOnlyRootFilesystem": False}, {}), readonly_root=True)
        self.assertEqual([row["state"] for row in rows], ["review", "review"])
        self.assertEqual([row["observed"] for row in rows], ["false", "unset"])
        self.assertEqual(rows[1]["at"], "/spec/containers/1/securityContext/readOnlyRootFilesystem")

    def test_init_and_ephemeral_containers_are_checked(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web"}, "spec": {
            "containers": [{"name": "app", "image": "app:1", "securityContext": {"readOnlyRootFilesystem": True}}],
            "initContainers": [{"name": "init", "image": "init:1"}],
            "ephemeralContainers": [{"name": "debug", "image": "debug"}],
        }}
        rows = self.rule_rows(pod, readonly_root=True)
        self.assertEqual([row["state"] for row in rows], ["pass", "review", "review"])
        self.assertTrue(rows[2]["at"].startswith("/spec/ephemeralContainers/0/securityContext/"))

    def test_a_non_boolean_value_is_refused(self):
        with self.assertRaises(ValueError):
            self.rule_rows(self.pod({"readOnlyRootFilesystem": "true"}), readonly_root=True)

    def test_directory_review_reports_the_rule_when_asked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "pod.json").write_text(json.dumps(self.pod({})))
            plain = manifests.review_directory(root)
            opted = manifests.review_directory(root, readonly_root=True)
        self.assertNotIn(review.READONLY_ROOT_RULE, plain["by_rule"])
        self.assertEqual(opted["by_rule"][review.READONLY_ROOT_RULE], {"pass": 0, "review": 1})
        self.assertTrue(opted["readonly_root"])
        self.assertFalse(opted["image_digests"])


class WindowsHandleTest(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows handle path")
    def test_opened_handle_resolves_to_the_file_read(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "a.json"
            path.write_text("[]")
            with open(path, "rb") as source:
                self.assertEqual(_final_path(source.fileno()), os.path.realpath(path))
            self.assertEqual(read_scoped(temp, "a.json"), b"[]")


if __name__ == "__main__":
    unittest.main()
