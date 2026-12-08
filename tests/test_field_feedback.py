"""Regressions from the first real-project run (monorepo, agent harness, production VPS).

Each test pins one problem found in that run: completeness limits that hid confirmed fixes, a vague
"0 fixed" headline, false positives in application code, unstable IDs across per-part scans, and the
missing plan-and-approval step.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from open_security_agent import assess, crypto_inventory, html_reports, host_evidence, manifests, remediation, skill_audit
from open_security_agent import taint_slice

ROOT = Path(__file__).resolve().parents[1]


def write(root, files):
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())


HARNESS = {".claude/settings.json": json.dumps({"permissions": {"allow": ["Bash(*)"]}})}


class CompletenessTest(unittest.TestCase):
    def test_non_kubernetes_json_never_counts_toward_the_manifest_cap(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write(root, {f"i18n/{n}.json": json.dumps({"hello": "olá", "n": n}) for n in range(30)})
            write(root, {"packages/a/package.json": '{"name": "a"}'})
            report = manifests.review_directory(root, max_files=5)
        self.assertTrue(report["complete"])
        self.assertEqual(report["files_skipped"].get("not-kubernetes"), 31)
        self.assertEqual(report["limits_reached"], [])

    def test_kubernetes_cap_is_named_when_reached(self):
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}, "spec": {"containers": [{"name": "c", "image": "i"}]}}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write(root, {f"k8s/p{n}.json": json.dumps(pod) for n in range(3)})
            report = manifests.review_directory(root, max_files=2)
        self.assertFalse(report["complete"])
        self.assertEqual(report["limits_reached"], ["kubernetes-files>2"])

    def test_large_skill_file_is_a_finding_not_an_incomplete_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write(root, {"skills/book/SKILL.md": "# Book\n", "skills/book/book.md": "x" * 4096,
                         "skills/book/.DS_Store": b"\x00\x00\x00\x01Bud1"})
            report = skill_audit.audit_skills_directory(root, max_file_bytes=1024)
        self.assertTrue(report["complete"])
        by_signal = {f["signal"]: f for f in report["findings"]}
        self.assertEqual(by_signal["unaudited-large-file"]["severity"], "medium")
        self.assertIn("4 KB", by_signal["unaudited-large-file"]["guidance"])
        self.assertEqual(by_signal["os-metadata-file"]["severity"], "low")
        self.assertNotIn("bundled-binary-artifact", by_signal)


class CompareTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        write(self.root, HARNESS)
        self.before = assess.assess(self.root, name="app")

    def tearDown(self):
        self.temp.cleanup()

    def fixed_after(self, **analyzer_overrides):
        write(self.root, {".claude/settings.json": json.dumps({"permissions": {"allow": ["Bash(npm test)"]}})})
        after = assess.assess(self.root, name="app")
        for entry in after["analyzers"]:
            if entry["analyzer"] in analyzer_overrides:
                entry.update(complete=False, limits_reached=[analyzer_overrides[entry["analyzer"]]])
                after["complete"] = False
        return after

    def test_incomplete_analyzer_without_findings_no_longer_hides_fixes(self):
        self.assertGreater(self.before["summary"]["actionable"], 0)
        after = self.fixed_after(discover="files>3000")
        result = assess.compare(self.before, after)
        self.assertGreater(result["counts"]["fixed"], 0)
        self.assertEqual(result["fix_rate"], 100.0)
        self.assertEqual(result["verification"]["state"], "verified")
        self.assertIn("incomplete-scan", result["warnings"])

    def test_incomplete_analyzer_with_findings_is_reported_as_not_verifiable(self):
        after = self.fixed_after(**{"agent-config": "files>500"})
        result = assess.compare(self.before, after)
        self.assertEqual(result["counts"]["fixed"], 0)
        self.assertIsNone(result["fix_rate"])
        self.assertTrue(all(f["fix_evidence"] == "analyzer-incomplete" for f in result["fixed_unverified"]))
        self.assertEqual(result["incomplete_analyzers"][0]["limits_reached"], ["files>500"])
        page = html_reports.fixes_report(result, "pt")
        self.assertIn("Não verificável: a varredura ficou incompleta", page)
        self.assertIn("agent-config (files&gt;500)", page)
        self.assertNotIn(">0%<", page)

    def test_info_items_are_not_counted_as_still_open(self):
        finding = {"id": "x", "analyzer": "crypto-inventory", "category": "post-quantum-migration", "severity": "info",
                   "path": "a.py", "line": 1}
        base = dict(self.before, findings=[finding])
        result = assess.compare(base, dict(base, generated_at="later"))
        self.assertEqual(result["counts"]["still_open"], 1)
        self.assertEqual(result["counts"]["still_open_actionable"], 0)


class FalsePositiveTest(unittest.TestCase):
    def slice(self, files):
        with tempfile.TemporaryDirectory() as temp:
            write(Path(temp), files)
            return taint_slice.slice_repository(temp)

    def test_regexp_exec_is_not_command_injection(self):
        report = self.slice({"auth.ts": (
            "router.get('/me', (req, res) => {\n"
            "  const header = req.headers.authorization\n"
            "  const m = /^Bearer (.+)$/.exec(header)\n"
            "  const pattern = new RegExp('x')\n"
            "  pattern.exec(req.query.q)\n"
            "})\n")})
        self.assertEqual([f for f in report["findings"] if f["category"] == "command-injection"], [])

    def test_child_process_alias_is_still_command_injection(self):
        report = self.slice({"run.js": (
            "const cp = require('node:child_process')\n"
            "router.post('/run', (req, res) => {\n"
            "  cp.exec('ls ' + req.query.dir)\n"
            "})\n")})
        self.assertEqual([(f["category"], f["sink"]["line"]) for f in report["findings"]], [("command-injection", 3)])

    def test_cipher_exclusions_are_not_weak_algorithm_use(self):
        for line in (b"ssl_ciphers HIGH:!aNULL:!MD5:!3DES;\n", b"Ciphers -3des-cbc,aes256-gcm@openssh.com\n",
                     b"SSLCipherSuite ECDHE+AESGCM:!RC4:!MD5\n"):
            weak = [c for c in crypto_inventory.inventory(line, "nginx.conf")["candidates"] if c["class"] == "classically-weak"]
            self.assertEqual(weak, [], line)
        self.assertEqual([c["algorithm"] for c in crypto_inventory.inventory(b"ssl_ciphers MD5:HIGH;\n", "n.conf")["candidates"]],
                         ["MD5"])

    def test_hibp_sha1_and_ignore_lists_do_not_become_findings(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write(root, {"src/pwned.js": "const h = sha1(pw)\nfetch('https://api.pwnedpasswords.com/range/' + h.slice(0, 5))\n",
                         "src/hash.js": "const d = crypto.createHash('md5')\n",
                         ".gitignore": "id_rsa\n*.pem\nmd5sums\n"})
            report = assess.assess(root)
        weak = {(f["path"], f["subject"]) for f in report["findings"] if f["category"] == "weak-algorithm"}
        self.assertEqual(weak, {("src/hash.js", "MD5")})
        self.assertFalse(any(f["path"] == ".gitignore" for f in report["findings"]))


class PartsTest(unittest.TestCase):
    def tree(self, temp):
        root = Path(temp)
        write(root, {"apps/api/src/hash.js": "const d = crypto.createHash('md5')\n",
                     "apps/web/src/ok.js": "export const ok = 1\n",
                     "packages/core/util.py": "import hashlib\nhashlib.sha1(b'x')\n", **HARNESS})
        return root

    def test_prefixed_part_scan_keeps_the_whole_repository_ids(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.tree(temp)
            whole = {f["id"]: f["path"] for f in assess.assess(root)["findings"] if f["path"].startswith("apps/api/")}
            part = assess.assess(root / "apps/api", prefix="apps/api")
            with self.assertRaises(ValueError):
                assess.assess(root / "apps/api", prefix="../escape")
        self.assertEqual({f["id"]: f["path"] for f in part["findings"]}, whole)
        self.assertEqual(part["target"]["path_prefix"], "apps/api")
        self.assertTrue(all(path.startswith("apps/api/") for path in part["files"]))

    def test_split_merges_parts_and_keeps_limits_per_part(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.tree(temp)
            report = assess.assess_split(root, ["apps/*", "packages"])
            whole = assess.assess(root)
            again = assess.assess_split(root, ["apps/*", "packages"])
        self.assertEqual(report["target"]["parts"], ["apps/api", "apps/web", "packages", "(root)"])
        self.assertEqual({f["id"] for f in report["findings"]}, {f["id"] for f in whole["findings"]})
        self.assertEqual({f["part"] for f in report["findings"]}, {"apps/api", "packages", "(root)"})
        self.assertTrue(report["complete"])
        self.assertEqual(assess.compare(report, again)["warnings"], [])

    def test_split_rejects_overlap_and_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.tree(temp)
            for specs in (["apps", "apps/api"], ["../x"], ["missing/*"]):
                with self.assertRaises(ValueError):
                    assess.split_parts(root, specs)


class PlanTest(unittest.TestCase):
    def test_plan_lists_every_finding_delivery_targets_and_asks_for_approval(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            write(root, {**HARNESS, ".github/workflows/deploy.yml": "on: push\n", "Dockerfile": "FROM node:22\n",
                         "infra/nginx/site.conf": "server {}\n", "scripts/deploy.sh": "echo\n"})
            report = assess.assess(root, name="shop")
        for lang, approve in (("en", "approve"), ("pt", "pode seguir")):
            plan = remediation.plan_markdown(report, lang)
            self.assertIn(approve, plan)
            for f in report["findings"]:
                if f["severity"] != "info":
                    self.assertIn(f["id"], plan)
            for target in ("github-actions", "docker", "nginx", "deploy-scripts"):
                self.assertIn(f"**{target}:**", plan)

    def test_assess_cli_writes_the_plan_next_to_the_reports(self):
        with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as out:
            root = Path(temp)
            write(root, {**HARNESS, "apps/api/a.js": "const d = crypto.createHash('md5')\n"})
            result = subprocess.run([sys.executable, "-m", "open_security_agent", "assess", "--scope", str(root),
                                     "--out", out, "--split", "apps/*", "--lang", "pt"],
                                    capture_output=True, text=True, cwd=ROOT, check=True)
            data = json.loads(result.stdout)
            plan = Path(data["plan"]).read_text(encoding="utf-8")
        self.assertTrue(data["complete"])
        self.assertIn("Plano", plan)
        self.assertIn("apps/api/a.js", plan)


class HostEvidenceTest(unittest.TestCase):
    SSHD = "port 22\npermitrootlogin yes\npasswordauthentication yes\nx11forwarding no\nmaxauthtries 6\n"
    UFW = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"
    LISTEN = ("LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:*\nLISTEN 0 511 0.0.0.0:443 0.0.0.0:*\n"
              "LISTEN 0 511 0.0.0.0:6379 0.0.0.0:*\n")

    def test_parsers_flag_password_ssh_and_exposed_redis_only(self):
        doc = host_evidence.collect({"sshd": self.SSHD.encode(), "ufw": self.UFW.encode(),
                                     "listening": self.LISTEN.encode()}, host="vps")
        rules = sorted((f["source"], f["rule"], f["line"]) for f in doc["findings"])
        self.assertEqual(rules, [("listening", "service-on-all-interfaces", 3),
                                 ("sshd", "ssh-password-login", 3), ("sshd", "ssh-root-password-login", 2)])
        with self.assertRaises(ValueError):
            host_evidence.collect({"sshd": b"hello world\n"})

    def test_host_findings_close_only_when_the_collected_output_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            before_doc = host_evidence.collect({"sshd": self.SSHD.encode()}, host="vps")
            before = assess.assess(temp, host_reports=[before_doc])
            hardened = self.SSHD.replace("permitrootlogin yes", "permitrootlogin no").replace(
                "passwordauthentication yes", "passwordauthentication no")
            after = assess.assess(temp, host_reports=[host_evidence.collect({"sshd": hardened.encode()}, host="vps")])
        result = assess.compare(before, after)
        self.assertEqual(result["counts"]["fixed"], 2)
        self.assertEqual({f["category"] for f in result["fixed"]}, {"host-configuration"})


if __name__ == "__main__":
    unittest.main()
