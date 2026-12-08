"""Static source-to-sink slicing, and keyed SOC entity pseudonyms."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from open_security_agent import soc_fusion, taint_slice


def run(files):
    with tempfile.TemporaryDirectory() as temp:
        for rel, body in files.items():
            path = Path(temp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return taint_slice.slice_repository(temp)


def flows(report):
    return {(f["category"], f["sink"]["path"], f["sanitized"]) for f in report["findings"]}


class PythonSliceTest(unittest.TestCase):
    def test_interprocedural_sql_and_command_injection(self):
        report = run({
            "app.py": (
                "import sqlite3\nfrom flask import Flask, request\nfrom helpers import build, run\n"
                "app = Flask(__name__)\n"
                "@app.route('/s')\ndef s():\n    q = build(request.args.get('q'))\n"
                "    return sqlite3.connect('x').execute(q)\n"
                "@app.route('/p')\ndef p():\n    run(request.form['host'])\n"
            ),
            "helpers.py": (
                "import subprocess\n"
                "def build(t):\n    return \"SELECT * FROM t WHERE a = '\" + t + \"'\"\n"
                "def run(h):\n    subprocess.run('ping ' + h, shell=True)\n"
            ),
        })
        self.assertIn(("sql-injection", "app.py", False), flows(report))
        self.assertIn(("command-injection", "helpers.py", False), flows(report))
        chains = [f["chain"] for f in report["findings"] if f["sink"]["path"] == "helpers.py"]
        self.assertIn(["p", "run"], chains)
        self.assertGreaterEqual(report["interprocedural_count"], 1)

    def test_parameterized_query_is_not_reported(self):
        report = run({"app.py": (
            "import sqlite3\nfrom flask import request\n"
            "def f():\n    sqlite3.connect('x').execute('SELECT 1 WHERE a = ?', (request.args['a'],))\n"
        )})
        self.assertEqual(report["findings"], [])

    def test_sanitizer_only_counts_for_the_category_it_neutralises(self):
        report = run({"app.py": (
            "import yaml\nfrom flask import request\nfrom werkzeug.utils import secure_filename\n"
            "def up():\n    f = request.files['file']\n    name = secure_filename(f.filename)\n"
            "    path = '/files/' + name\n    data = open(path).read()\n    return yaml.load(data)\n"
        )})
        self.assertIn(("path-traversal", "app.py", True), flows(report))
        self.assertIn(("unsafe-deserialization", "app.py", False), flows(report))

    def test_class_method_resolution_does_not_cross_classes(self):
        report = run({
            "views.py": "from flask import request\nfrom dao import Safe\ndef v():\n    Safe.create(request.args['x'])\n",
            "dao.py": (
                "class Safe:\n    def create(x):\n        cur.execute('INSERT INTO t VALUES (%s)', (x,))\n"
                "class Unsafe:\n    def create(x):\n        cur.execute('INSERT INTO t VALUES (' + x + ')')\n"
            ),
        })
        self.assertEqual(report["findings"], [])

    def test_route_and_mcp_tool_parameters_are_sources(self):
        report = run({"api.py": (
            "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n"
            "@app.get('/d/{name}')\ndef d(name: str):\n    os.system('rm ' + name)\n"
            "@app.get('/n/{n}')\ndef n(n: int):\n    os.system('echo ' + str(n))\n"
            "@mcp.tool()\ndef read(path: str) -> str:\n    return open(path).read()\n"
        )})
        kinds = {(f["source"]["kind"], f["category"], f["sanitized"]) for f in report["findings"]}
        self.assertIn(("route-parameter", "command-injection", False), kinds)
        self.assertIn(("route-parameter", "command-injection", True), kinds)
        self.assertIn(("tool-parameter", "path-traversal", False), kinds)

    def test_syntax_error_is_counted(self):
        report = run({"bad.py": "def (:\n"})
        self.assertEqual(report["files_skipped"].get("syntax-error"), 1)


    def test_ldap_search_filter_injection(self):
        report = run({"ldap.py": (
            "import ldap\n"
            "from flask import request\n"
            "def login():\n"
            "    u = request.args['user']\n"
            "    c = ldap.initialize('ldap://x')\n"
            "    return c.search_s('dc=x', ldap.SCOPE_SUBTREE, '(uid=' + u + ')')\n"
        )})
        self.assertIn(("ldap-injection", "ldap.py", False), flows(report))

    def test_generic_search_is_not_ldap(self):
        # re.search and a non-connection receiver must not be read as an LDAP filter.
        report = run({"q.py": (
            "import re\nfrom flask import request\n"
            "def h(index, results):\n"
            "    q = request.args['q']\n"
            "    re.search(q, 'data')\n"
            "    index.search('base', q)\n"
            "    results.search(q, 5)\n"
        )})
        self.assertEqual([f for f in report["findings"] if f["category"] == "ldap-injection"], [])

    def test_ldap3_connection_search_is_reported(self):
        report = run({"d.py": (
            "from flask import request\n"
            "def h(connection):\n"
            "    u = request.args['u']\n"
            "    connection.search('dc=x', '(uid=' + u + ')')\n"
        )})
        self.assertIn(("ldap-injection", "d.py", False), flows(report))

    def test_same_name_in_two_modules_does_not_fabricate_a_chain(self):
        # One module's assess() only measures length; another's opens a path. A tool calling the
        # first by its import alias must not reach the second's file-open sink.
        report = run({
            "srv.py": ("from flask import request\nimport worka as a\n"
                       "def tool():\n    p = request.args['p']\n    return a.assess(p)\n"),
            "worka.py": "def assess(v):\n    return len(v)\n",
            "workb.py": "def assess(path):\n    open(path).read()\n",
        })
        self.assertEqual(report["findings"], [])

    def test_two_modules_share_a_basename(self):
        # pkg1/util.py and pkg2/util.py both define read(); the alias picks the right file.
        report = run({
            "srv.py": ("from flask import request\nfrom pkg1 import util\n"
                       "def tool():\n    p = request.args['p']\n    return util.read(p)\n"),
            "pkg1/__init__.py": "",
            "pkg1/util.py": "def read(v):\n    return v.upper()\n",
            "pkg2/__init__.py": "",
            "pkg2/util.py": "def read(path):\n    open(path).read()\n",
        })
        self.assertEqual(report["findings"], [])

    def test_relative_location_is_a_path_sanitizer(self):
        report = run({"c.py": (
            "from flask import request\nfrom open_security_agent import finding\n"
            "def h():\n    p = request.args['p']\n    rel = finding.relative_location(p)\n    open(rel).read()\n"
        )})
        traversal = [f for f in report["findings"] if f["category"] == "path-traversal"]
        self.assertEqual([f["severity"] for f in traversal], ["review"])


class JavaScriptSliceTest(unittest.TestCase):
    def test_express_sql_command_and_parameterized(self):
        report = run({"routes.ts": (
            "router.post('/login', (req, res) => {\n"
            "  let criteria: any = req.query.q ?? ''\n"
            "  models.sequelize.query(`SELECT * FROM P WHERE name LIKE '%${criteria}%'`)\n"
            "  models.sequelize.query('SELECT * FROM U WHERE e = ?', { replacements: [criteria] })\n"
            "  exec('ls ' + req.query.dir)\n"
            "  const id = parseInt(req.params.id)\n"
            "  fs.readFile('/data/' + id)\n"
            "})\n"
        )})
        found = {(f["category"], f["sink"]["line"], f["sanitized"]) for f in report["findings"]}
        self.assertIn(("sql-injection", 3, False), found)
        self.assertNotIn(("sql-injection", 4, False), found)
        self.assertIn(("command-injection", 5, False), found)
        self.assertIn(("path-traversal", 7, True), found)

    def test_js_spawn_execfile_shell_and_execa_sinks(self):
        report = run({"routes.js": (
            "router.post('/run', (req, res) => {\n"
            "  const cmd = req.query.cmd\n"
            "  spawn(cmd, ['--help'])\n"
            "  spawn(cmd, { shell: true })\n"
            "  execFile(cmd, { shell: false })\n"
            "  execFile(cmd, { shell: true })\n"
            "  child_process.spawnSync(cmd, { shell: true })\n"
            "  spawnSync(cmd)\n"
            "  execaCommand(req.query.cmd)\n"
            "  execa(req.query.cmd)\n"
            "  $(req.query.cmd)\n"
            "})\n"
        )})
        found = {(f["category"], f["sink"]["line"], f["sanitized"]) for f in report["findings"]}
        self.assertIn(("command-injection", 4, False), found)
        self.assertIn(("command-injection", 6, False), found)
        self.assertIn(("command-injection", 7, False), found)
        self.assertIn(("command-injection", 9, False), found)
        self.assertIn(("command-injection", 10, False), found)
        self.assertIn(("command-injection", 11, False), found)
        self.assertNotIn(("command-injection", 3, False), found)
        self.assertNotIn(("command-injection", 5, False), found)
        self.assertNotIn(("command-injection", 8, False), found)


    def test_js_xss_sinks(self):
        report = run({"views.js": (
            "router.get('/p', (req, res) => {\n"
            "  const name = req.query.name\n"
            "  el.innerHTML = name\n"
            "  el.outerHTML = `<b>${req.query.name}</b>`\n"
            "  el.insertAdjacentHTML('beforeend', req.query.html)\n"
            "  document.write(req.query.body)\n"
            "  res.send(`<h1>${req.query.title}</h1>`)\n"
            "  res.send(JSON.stringify(req.query.data))\n"
            "  el.textContent = 'static'\n"
            "})\n"
        )})
        found = {(f["category"], f["sink"]["line"], f["sanitized"]) for f in report["findings"]}
        self.assertIn(("xss", 3, False), found)
        self.assertIn(("xss", 4, False), found)
        self.assertIn(("xss", 5, False), found)
        self.assertIn(("xss", 6, False), found)
        self.assertIn(("xss", 7, False), found)
        self.assertNotIn(("xss", 8, False), found)
        self.assertNotIn(("xss", 9, False), found)
        self.assertEqual({f["cwe"] for f in report["findings"] if f["category"] == "xss"}, {"CWE-79"})

    def test_jsx_prop_and_sanitizer(self):
        report = run({"page.jsx": (
            "export function Page({ req }) {\n"
            "  const body = req.query.body\n"
            "  return <div dangerouslySetInnerHTML={{ __html: body }} />\n"
            "}\n"
            "function safe(req, el) {\n"
            "  el.innerHTML = DOMPurify.sanitize(req.query.html)\n"
            "}\n"
        )})
        found = {(f["category"], f["sink"]["line"], f["sanitized"], f["severity"]) for f in report["findings"]}
        self.assertIn(("xss", 3, False, "high"), found)
        self.assertIn(("xss", 6, True, "review"), found)


class EntityPseudonymTest(unittest.TestCase):
    def test_entity_pseudonym_is_keyed_per_run(self):
        alert = json.dumps({"timestamp": "2026-12-07T10:01:00Z", "rule": {"id": "5710", "level": 5},
                            "data": {"dstip": "10.20.30.40"}}).encode()
        first = soc_fusion.fuse_alerts("wazuh", alert)["cases"][0]["target_entity_hashes"][0]
        second = soc_fusion.fuse_alerts("wazuh", alert)["cases"][0]["target_entity_hashes"][0]
        self.assertNotEqual(first, second)
        unkeyed = hashlib.sha256(b"osa-entity-v1:target:10.20.30.40").hexdigest()[:16]
        self.assertNotIn(unkeyed, (first, second))

    def test_same_entity_matches_within_one_report(self):
        lines = "\n".join(json.dumps({"timestamp": "2026-12-07T10:01:00Z", "rule": {"id": "5710", "level": 5},
                                      "data": {"dstip": "10.20.30.40"}}) for _ in range(3)).encode()
        case = soc_fusion.fuse_alerts("wazuh", lines)["cases"][0]
        self.assertEqual(case["distinct_targets"], 1)


if __name__ == "__main__":
    unittest.main()
