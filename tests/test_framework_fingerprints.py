"""Phase 0 discovery must fingerprint Spring Boot, Rails, Laravel, Gin and Axum from synthetic fixtures."""
import tempfile
import unittest
from pathlib import Path

from open_security_agent import discover

FIXTURES = {
    "spring-boot": {
        "pom.xml": "<project><dependencies><dependency>"
                   "<groupId>org.springframework.boot</groupId>"
                   "<artifactId>spring-boot-starter-web</artifactId>"
                   "</dependency></dependencies></project>\n",
        "src/main/java/demo/App.java": "@SpringBootApplication\npublic class App {}\n",
    },
    "rails": {
        "Gemfile": "source 'https://rubygems.org'\ngem 'rails', '~> 7.1'\n",
        "config/routes.rb": "Rails.application.routes.draw do\n  get '/home', to: 'home#index'\nend\n",
    },
    "laravel": {
        "composer.json": '{"require": {"laravel/framework": "^10.0"}}\n',
        "routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/', fn () => 'ok');\n",
    },
    "gin": {
        "go.mod": "module demo\n\ngo 1.22\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
        "main.go": "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() { gin.Default().Run() }\n",
    },
    "axum": {
        "Cargo.toml": "[package]\nname = \"demo\"\n\n[dependencies]\naxum = \"0.7\"\n",
        "src/main.rs": "use axum::Router;\nfn app() -> axum::Router { Router::new() }\n",
    },
}


class FrameworkFingerprintTest(unittest.TestCase):
    def test_each_framework_fixture_is_reported_in_discovery_output(self):
        for framework, files in FIXTURES.items():
            with self.subTest(framework=framework), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel, text in files.items():
                    target = root / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(text, encoding="utf-8")
                report = discover.discover_repository(root)
                self.assertIn(framework, report["stacks"])

    def test_plain_python_does_not_report_framework_fingerprints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
            report = discover.discover_repository(root)
            for framework in FIXTURES:
                self.assertNotIn(framework, report["stacks"])


if __name__ == "__main__":
    unittest.main()
