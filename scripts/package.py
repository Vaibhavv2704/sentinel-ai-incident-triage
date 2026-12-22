"""Create the reviewer ZIP from an explicit allowlist after the production build."""

from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

root = Path(__file__).resolve().parents[1]
files = [
    ".env.example",
    ".gitignore",
    ".dockerignore",
    "Dockerfile",
    "README.md",
    "pyproject.toml",
    "backend/__init__.py",
    "backend/app/*.py",
    "backend/tests/*.py",
    "backend/requirements.txt",
    "data/*.json",
    "docs/AI_USE_NOTE.md",
    "docs/DEMO_SCRIPT.md",
    "docs/DESIGN_NOTE.md",
    "docs/ENGINEERING_DECISIONS.md",
    "docs/SECURITY_REVIEW.md",
    "docs/VERIFICATION.md",
    "evaluations/*.py",
    "evaluations/cases.json",
    "evaluations/results-offline.json",
    "evaluations/results-offline.md",
    "frontend/package.json",
    "frontend/pnpm-lock.yaml",
    "frontend/pnpm-workspace.yaml",
    "frontend/tsconfig.json",
    "frontend/vite.config.ts",
    "frontend/index.html",
    "frontend/src/*.ts",
    "frontend/src/*.tsx",
    "frontend/src/*.css",
    "frontend/public/mark.svg",
    "frontend/dist/index.html",
    "frontend/dist/mark.svg",
    "frontend/dist/assets/*",
    "scripts/package.py",
]
licenses = ["react", "react-dom", "@fontsource-variable/inter", "lucide-react", "tailwindcss"]
with ZipFile(root / "Sentinel.zip", "w", ZIP_DEFLATED) as archive:
    for pattern in files:
        paths = sorted(root.glob(pattern))
        if not paths:
            raise FileNotFoundError(pattern)
        for path in paths:
            archive.write(path, "Sentinel/" + path.relative_to(root).as_posix())
    for library in licenses:
        archive.write(
            root / "frontend/node_modules" / library / "LICENSE",
            "Sentinel/licenses/" + library.replace("/", "-") + ".txt",
        )
    print(f"Packaged {len(archive.namelist())} files")
