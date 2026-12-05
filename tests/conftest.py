import sys
from pathlib import Path

# Make the project root importable (app.py, deadline.py, ...)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
