"""
Shared primitives: the Function record, the file walker, and the skip lists.

(Method B parses code with Opengrep in multilang_loader.py; the Python-`ast`
function splitter from Method A is not part of the winner.)
"""
import os
from dataclasses import dataclass

# Folders that are not "our" code (libraries, caches, git history)
SKIP_DIRS = {".git", "venv", ".venv", "env", "node_modules", "__pycache__",
             "site-packages", "build", "dist"}

# Large data/media folders: scanning thousands of images wastes time and holds
# no source code. Skipped by the file walkers (names are specific to avoid
# hiding config folders like "data/" which may contain config.yaml).
MEDIA_DIRS = {"images", "imgs", "img", "dataset", "datasets", "frames",
              "annotations", "labels", "checkpoints", "weights", "runs"}


@dataclass
class Function:
    file: str        # path of the source file
    name: str        # e.g. "load_model", "Trainer.fit", or "<module>"
    start_line: int
    end_line: int
    code: str


def find_python_files(folder: str) -> list[str]:
    """Walk the folder and return all .py files, skipping SKIP_DIRS."""
    if os.path.isfile(folder):  # a single file is also accepted
        return [folder] if folder.endswith(".py") else []
    files = []
    for root, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]  # don't go inside these
        for name in names:
            if name.endswith(".py"):
                files.append(os.path.join(root, name))
    return sorted(files)
