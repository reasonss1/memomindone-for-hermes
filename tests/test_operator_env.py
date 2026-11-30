import os
import secrets
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class OperatorEnvTests(unittest.TestCase):
    def test_documented_shell_helper_does_not_export_any_token(self):
        script = r'''
set -ae
_memo_admin=inherited
_memo_read=inherited
set +a
source examples/local-credentials.bash
[[ -n "$_memo_admin" && -n "$_memo_read" && "$_memo_admin" != "$_memo_read" ]]
probe='import os,sys; a=os.getenv("MEMOMIND_ADMIN_TOKEN"); r=os.getenv("MEMOMIND_READ_TOKEN"); assert (a is not None, r is not None)==tuple(n=="1" for n in sys.argv[1:]); assert "_memo_admin" not in os.environ and "_memo_read" not in os.environ'
"$MEMOMIND_PYTHON" -I -B -c "$probe" 0 0
memo_read_run "$MEMOMIND_PYTHON" -I -B -c "$probe" 0 1
export MEMOMIND_ADMIN_TOKEN=inherited
memo_read_run "$MEMOMIND_PYTHON" -I -B -c "$probe" 0 1
'''
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", script], cwd=ROOT,
            env={"PATH": os.defpath, "MEMOMIND_PYTHON": sys.executable,
                 "MEMOMIND_ADMIN_TOKEN": secrets.token_urlsafe(32), "MEMOMIND_READ_TOKEN": secrets.token_urlsafe(32)},
            capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual((result.stdout, result.stderr), (b"", b""))
