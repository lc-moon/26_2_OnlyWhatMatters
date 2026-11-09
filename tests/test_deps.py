"""① 의존성 파일 읽기 테스트. 실행: python -m unittest discover tests"""

import tempfile
import unittest
from pathlib import Path

from onlywhatmatters.deps import LOCKED, PINNED, UNPINNED, collect, normalize


def project(files):
    """임시 폴더에 파일들을 만들고 경로를 돌려준다."""
    tmp = tempfile.TemporaryDirectory()
    for name, text in files.items():
        p = Path(tmp.name) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp


def as_dict(root):
    deps, _ = collect(root)
    return {d.name: d for d in deps}


class Requirements(unittest.TestCase):
    def test_pinned_and_unpinned(self):
        with project({"requirements.txt": "Werkzeug==3.1.3\nflask>=2.0\npyyaml\n# 주석\n\n-e .\n--index-url x\n"}) as root:
            d = as_dict(root)
        self.assertEqual((d["werkzeug"].version, d["werkzeug"].accuracy), ("3.1.3", PINNED))
        self.assertEqual((d["flask"].version, d["flask"].accuracy), (None, UNPINNED))
        self.assertEqual(d["pyyaml"].note, "버전 미기재")
        self.assertEqual(len(d), 3)                     # 주석·-e·옵션 줄은 무시

    def test_specifier_kept(self):
        with project({"requirements.txt": "flask>=2.0\npyyaml\n"}) as root:
            d = as_dict(root)
        self.assertEqual(d["flask"].specifier, ">=2.0")
        self.assertIsNone(d["pyyaml"].specifier)

    def test_conflicting_ranges_drop_specifier(self):
        # 한쪽 범위만 보고 "해당 없음"이라 하면 다른 파일로 설치된 취약 버전을 놓친다
        with project({"requirements.txt": "flask>=2.0\n", "requirements-dev.txt": "flask>=3.2\n"}) as root:
            self.assertIsNone(as_dict(root)["flask"].specifier)

    def test_wildcard_is_unpinned(self):
        with project({"requirements.txt": "django==4.2.*\n"}) as root:
            self.assertIsNone(as_dict(root)["django"].version)

    def test_marker_and_inline_comment(self):
        with project({"requirements.txt": 'requests==2.32.5 ; python_version >= "3.8"  # 메모\n'}) as root:
            self.assertEqual(as_dict(root)["requests"].version, "2.32.5")

    def test_include(self):
        with project({"requirements.txt": "-r base.txt\nflask==3.0.0\n", "base.txt": "jinja2==3.1.4\n"}) as root:
            d = as_dict(root)
        self.assertEqual(d["jinja2"].version, "3.1.4")

    def test_include_cycle(self):
        with project({"requirements.txt": "-r requirements.txt\nflask==3.0.0\n"}) as root:
            self.assertEqual(as_dict(root)["flask"].version, "3.0.0")


class Locks(unittest.TestCase):
    UV = '''version = 1
[[package]]
name = "me"
version = "0.1.0"
source = { editable = "." }
[[package]]
name = "Jinja2"
version = "3.1.4"
source = { registry = "https://pypi.org/simple" }
[[package]]
name = "internal"
version = "1.0.0"
source = { git = "https://github.com/x/internal" }
'''
    POETRY = '''[[package]]
name = "anyio"
version = "4.15.1"
optional = false
'''
    PYLOCK = '''lock-version = "1.0"
created-by = "test"
[[packages]]
name = "attrs"
version = "25.1.0"
[[packages]]
name = "local-thing"
[packages.directory]
path = "./local"
'''

    def test_uv(self):
        with project({"uv.lock": self.UV}) as root:
            d = as_dict(root)
        self.assertNotIn("me", d)                       # 프로젝트 자신은 제외
        self.assertEqual((d["jinja2"].version, d["jinja2"].accuracy), ("3.1.4", LOCKED))
        self.assertIsNone(d["internal"].version)        # git에서 온 것은 버전 미확정

    def test_poetry(self):
        with project({"poetry.lock": self.POETRY}) as root:
            self.assertEqual(as_dict(root)["anyio"].version, "4.15.1")

    def test_pylock(self):
        with project({"pylock.toml": self.PYLOCK}) as root:
            d = as_dict(root)
        self.assertEqual(d["attrs"].version, "25.1.0")
        self.assertIsNone(d["local-thing"].version)

    def test_lock_wins_over_range(self):
        with project({"requirements.txt": "jinja2>=3.0\n", "uv.lock": self.UV}) as root:
            d = as_dict(root)
        self.assertEqual((d["jinja2"].version, d["jinja2"].source), ("3.1.4", "uv.lock"))


class Pyproject(unittest.TestCase):
    PEP621 = '''[project]
name = "me"
dependencies = ["requests==2.32.5", "flask>=2.0"]
[project.optional-dependencies]
gui = ["gradio==5.5.0", "me[cli]"]
[dependency-groups]
test = ["pytest>7", {include-group = "docs"}]
docs = ["sphinx"]
'''
    POETRY = '''[tool.poetry.dependencies]
python = "^3.12"
Werkzeug = "^3.1"
[tool.poetry.group.dev.dependencies]
black = "24.1.0"
'''

    def test_pep621_and_groups(self):
        with project({"pyproject.toml": self.PEP621}) as root:
            d = as_dict(root)
        self.assertEqual(d["requests"].version, "2.32.5")
        self.assertIsNone(d["flask"].version)
        self.assertEqual(d["gradio"].version, "5.5.0")       # optional-dependencies
        self.assertIn("pytest", d)                            # dependency-groups
        self.assertIn("sphinx", d)
        self.assertNotIn("me", d)                             # 자기 자신을 가리키는 extras 표기 제외

    def test_poetry_names_only(self):
        with project({"pyproject.toml": self.POETRY}) as root:
            d = as_dict(root)
        self.assertNotIn("python", d)
        self.assertIsNone(d["werkzeug"].version)              # 버전 제약은 해석하지 않는다
        self.assertIsNone(d["black"].version)

    def test_lock_wins_over_pyproject(self):
        with project({"pyproject.toml": self.PEP621, "uv.lock": Locks.UV.replace("Jinja2", "flask")}) as root:
            self.assertEqual(as_dict(root)["flask"].version, "3.1.4")


class Misc(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize("Foo_Bar.baz"), "foo-bar-baz")

    def test_venv_skipped(self):
        with project({".venv/requirements.txt": "x==1\n", "requirements.txt": "y==2\n"}) as root:
            self.assertEqual(set(as_dict(root)), {"y"})

    def test_no_files(self):
        with project({"main.py": "print(1)\n"}) as root:
            self.assertEqual(collect(root), ([], []))


if __name__ == "__main__":
    unittest.main()
