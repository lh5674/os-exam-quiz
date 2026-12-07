"""WSGI entry point for a checkout at ~/os-exam-quiz on PythonAnywhere."""

import os
import sys
from pathlib import Path

home = Path.home()
sys.path.insert(0, str(home / "os-exam-quiz"))
os.environ.setdefault("QUIZ_DB_PATH", str(home / ".os-exam-quiz" / "quiz.sqlite3"))
os.environ.setdefault("QUIZ_HTTPS", "1")

from app import app as application
