"""Precision and honesty fixes driven by the second production pilot.

Each test pins one false-positive root cause the pilot surfaced (84% of findings were false on
that run) or the silent-incompleteness the report hid, so a later change cannot quietly bring it
back. Fixtures are synthetic; no target source is included.
"""
import tempfile
import unittest
from pathlib import Path

from open_security_agent import crypto_inventory, skill_audit, taint_slice


def _taint(files):
    with tempfile.TemporaryDirectory() as temp:
        for rel, body in files.items():
            path = Path(temp) / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return taint_slice.slice_repository(temp)


def _sql(report):
    return [f for f in report["findings"] if f["category"] == "sql-injection" and not f["sanitized"]]


class SqlAlchemyBoundParametersTest(unittest.TestCase):
    """SQLAlchemy Core/ORM statement objects bind their parameters; `execute(update(...).values(x))`
    is not raw SQL. The pilot reported these `update()`/`insert().values()` calls as injection."""

    def test_core_construct_in_execute_is_not_raw_sql(self):
        report = _taint({"svc.py":
            "from sqlalchemy import update, select, insert\n"
            "async def h(request, conn):\n"
            "    name = request.query_params['name']\n"
            "    await conn.execute(update(Model).where(Model.id == 1).values(name=name))\n"
            "    await conn.execute(select(Model).where(Model.name == name))\n"
            "    await conn.execute(insert(Model).values(name=name).on_conflict_do_nothing())\n"})
        self.assertEqual(_sql(report), [])

    def test_raw_string_concatenation_is_still_reported(self):
        report = _taint({"raw.py":
            "def view(request, cursor):\n"
            "    q = request.GET['q']\n"
            "    cursor.execute(\"SELECT * FROM t WHERE a = '\" + q + \"'\")\n"})
        self.assertEqual(len(_sql(report)), 1)

    def test_dbapi_execute_with_bound_params_is_not_raw(self):
        report = _taint({"p.py":
            "def f(request, cur):\n"
            "    cur.execute('SELECT * FROM t WHERE a = ?', (request.args['a'],))\n"})
        self.assertEqual(_sql(report), [])


class NameCollisionResolutionTest(unittest.TestCase):
    """A method call on a receiver that resolves to no known class or imported module must not
    fabricate a chain into every like-named function in the repository. Generic verbs such as
    `executar`/`encerrar` on unknown receivers produced 50 phantom SQL flows in the pilot."""

    def test_ambiguous_receiver_method_does_not_chain_across_modules(self):
        report = _taint({
            "web/portal.py":
                "from flask import request\n"
                "class Portal:\n"
                "    def handle(self):\n"
                "        v = request.args['q']\n"
                "        self.service.executar(v)\n",
            "a/billing.py":
                "def executar(value):\n"
                "    cur.execute('SELECT * FROM t WHERE x = ' + value)\n",
            "b/other.py":
                "def executar(value):\n"
                "    cur.execute('DELETE FROM t WHERE x = ' + value)\n",
        })
        self.assertEqual(_sql(report), [])

    def test_unambiguous_cross_module_call_is_still_followed(self):
        # A direct call to a function imported from one module stays resolvable: the precision fix
        # only withholds a chain when the receiver is unresolved and the name is ambiguous.
        report = _taint({
            "web/portal.py":
                "from flask import request\n"
                "from a.only import run_only\n"
                "def handle():\n"
                "    v = request.args['q']\n"
                "    run_only(v)\n",
            "a/only.py":
                "def run_only(value):\n"
                "    cur.execute('SELECT * FROM t WHERE x = ' + value)\n",
        })
        self.assertEqual(len(_sql(report)), 1)


class TaintIncompletenessIsSurfacedTest(unittest.TestCase):
    """When the analysis budget is exhausted the report must declare it in `limits_reached`, not go
    silently incomplete: the pilot's dataflow stopped at an internal limit with nothing recorded."""

    def test_budget_exhaustion_lands_in_limits_reached(self):
        original = taint_slice.MAX_WORK
        taint_slice.MAX_WORK = 1
        try:
            report = _taint({"a.py":
                "from flask import request\n"
                "def v():\n    x = request.args['q']\n    helper(x)\n"
                "def helper(y):\n    cur.execute('SELECT ' + y)\n"})
        finally:
            taint_slice.MAX_WORK = original
        self.assertFalse(report["complete"])
        self.assertTrue(report["limits_reached"])
        self.assertTrue(any("analysis-budget" in limit for limit in report["limits_reached"]))


class NpxLocalDevToolTest(unittest.TestCase):
    """`npx tsc`/`npx eslint`/`npx next` run a local devDependency, not a remote download; the pilot
    flagged 11 of these. A scoped or otherwise unknown package is still an unpinned remote runner."""

    def test_bare_local_tools_are_not_flagged(self):
        self.assertFalse(skill_audit._has_unpinned_runner("npx tsc --noEmit"))
        self.assertFalse(skill_audit._has_unpinned_runner("npx eslint . && npx prettier -w ."))
        self.assertFalse(skill_audit._has_unpinned_runner("npx next build"))

    def test_scoped_or_unknown_package_still_flagged(self):
        self.assertTrue(skill_audit._has_unpinned_runner("npx @acme/secret-tool --run"))
        self.assertTrue(skill_audit._has_unpinned_runner("npx some-random-cli"))
        self.assertTrue(skill_audit._has_unpinned_runner("npx tsc then npx @acme/x"))


class AgentConfigIsNotCryptoCodeTest(unittest.TestCase):
    """AI-agent instruction files hold prose, not crypto code. Scanning an auditor agent's own
    instructions flagged `tls-verification-disabled` from the phrase it is told to detect."""

    def test_agent_config_dirs_are_doc_surface(self):
        self.assertEqual(crypto_inventory.classify_surface(".codex/agents/auditor.toml"), "test-or-doc")
        self.assertEqual(crypto_inventory.classify_surface(".claude/agents/x.toml"), "test-or-doc")
        self.assertEqual(crypto_inventory.classify_surface("backend/app/oidc.py"), "production")

    def test_no_misuse_signal_from_agent_instructions(self):
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / ".codex/agents/auditor.toml"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('instructions = "Flag code where TLS verification is disabled, e.g. '
                         'verify=False or ssl._create_unverified_context()."\n', encoding="utf-8")
            report = crypto_inventory.inventory_directory(temp, production_only=True)
        self.assertEqual(report["misuse_summary"], {})


if __name__ == "__main__":
    unittest.main()
