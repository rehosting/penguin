"""
SphinxGenerator Plugin
======================

Generates Sphinx documentation for multiple Python packages
(pyplugins, penguin, events) with Markdown + MyST integration.

- Fixes duplicate menu entries in the TOC
- Includes Markdown files directly via :parser: myst_parser.sphinx_
- Produces static HTML output with optional dark mode
"""

import os
import shutil
import subprocess
import zipfile
from pathlib import Path
from penguin import Plugin, VERSION
from penguin.common import record_end
from sphinx.cmd import build as sphinx_build


class SphinxGenerator(Plugin):
    def __init__(self, panda):
        self.panda = panda
        self.outdir = Path(self.get_arg("outdir"))
        self.logger.info("Initializing SphinxGenerator plugin...")

        # Base paths
        self.source_dir = self.outdir / "sphinx_source"
        self.html_dir = self.outdir / "sphinx" / "html"
        self.docs_dir = Path("/docs")

        # Modules to document. Resolve the package source dirs from their
        # install location rather than hardcoding /pkg/* -- under the Nix image
        # penguin/pengutils live in the store env, not an editable /pkg tree.
        import penguin as _penguin
        import pengutils as _pengutils
        self.module_specs = {
            "pyplugins": Path("/pyplugins"),
            "penguin": Path(_penguin.__file__).resolve().parent,
            "pengutils": Path(_pengutils.__file__).resolve().parent,
        }

        # Prepare directories
        self.source_dir.mkdir(parents=True, exist_ok=True)
        (self.outdir / "sphinx").mkdir(exist_ok=True)

        # Copy documentation files
        self._copy_docs()

        # Generate conf.py dynamically
        self._generate_conf_py()

        # Generate API docs for each module
        self._generate_api_docs()

        # Build HTML
        self._build_html()

        # Build PDF
        self._build_pdf()

        # Zip result
        zip_path = self._zip_html()
        self.logger.info(f"Zipped documentation at: {zip_path}")

        # Done without booting a guest: say so, or the run counts as failed.
        record_end(self.outdir, "plugin_request")
        os._exit(0)

    # -------------------------------------------------------------------------
    def _zip_html(self):
        """Zip the rendered HTML tree.

        Not `shutil.make_archive(..., "zip", ...)`: ZIP stores timestamps in
        MS-DOS format, which cannot represent anything before 1980, and
        `ZipFile.write` raises `ValueError: ZIP does not support timestamps
        before 1980` on such a file. Under the Nix image plenty of files are
        exactly that -- store paths are normalised to the epoch, and the theme
        and `_static` assets Sphinx copies in keep their source mtime -- so
        this raised for every file it reached. It raised from `__init__`,
        before the `os._exit(0)` below, so the inner penguin run exited 1 and
        logged "the run was not successful" *after* the HTML and PDF had
        already been written correctly. (The old Dockerfile pip-installed the
        theme, so its files had real mtimes and this never fired.)

        `strict_timestamps=False` is the documented way to accept them: it
        clamps anything out of range to the 1980 epoch, which is the right
        trade for a convenience archive of generated files.
        """
        zip_path = self.html_dir.with_suffix(".zip")
        with zipfile.ZipFile(
            zip_path, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False
        ) as zf:
            for path in sorted(self.html_dir.rglob("*")):
                if path.is_file() or path.is_symlink():
                    zf.write(path, path.relative_to(self.html_dir))
        return str(zip_path)

    # -------------------------------------------------------------------------
    # Step 1: Copy /docs and module sources into Sphinx source tree
    # -------------------------------------------------------------------------
    def _copy_docs(self):
        self.logger.info(f"Copying {self.docs_dir} → {self.source_dir / 'docs'}")
        dst_docs = self.source_dir / "docs"
        if dst_docs.exists():
            shutil.rmtree(dst_docs)
        shutil.copytree(self.docs_dir, dst_docs)
        # /docs is in the Nix store, so the copied directory is read-only.
        dst_docs.chmod(0o755)

        # Generate the plugin-arguments reference from plugins' declared Args.
        # Done here, inside a live run, so introspection imports bind the real
        # `plugins` manager + panda (kernel-FFI enums etc. resolve) and coverage
        # is complete. The page is then picked up by the Markdown glob in index.
        from penguin import plugins as live_manager
        from penguin.penguin_config.gen_docs import gen_all_plugin_args_docs
        md = gen_all_plugin_args_docs(manager=live_manager, panda=self.panda)
        (dst_docs / "plugin_args.md").write_text(md)
        self.logger.info("✅ Generated docs/plugin_args.md from declared plugin Args")

        for name, path in self.module_specs.items():
            dst = self.source_dir / name
            self.logger.info(f"✅ Found module '{name}' at {path}")
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(path, dst)

    # -------------------------------------------------------------------------
    # Step 2: Generate Sphinx configuration
    # -------------------------------------------------------------------------
    def _generate_conf_py(self):
        conf_path = self.source_dir / "conf.py"
        conf_path.write_text(
            f"""
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

project = "Penguin Documentation"
author = "Penguin Team"
release = "{VERSION}"
extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.autosummary",
    "sphinx.ext.viewcode",
    "sphinx.ext.todo",
    "myst_parser",
    'notfound.extension',
    'sphinx_copybutton',
    'sphinxemoji.sphinxemoji',
    'sphinx_last_updated_by_git',
]
autosummary_generate = True
templates_path = ["_templates"]
exclude_patterns = []
html_theme = "furo"
html_static_path = ["_static"]
html_title = "Penguin Docs"
html_theme_options = {{
    "sidebar_hide_name": False,
    "navigation_with_keys": True,
}}

# --- MyST configuration ----------------------------------------------------
myst_enable_extensions = [
    "colon_fence",
    "deflist",
    "fieldlist",
    "attrs_inline",
    "substitution",
    "linkify",
    "smartquotes",
    "replacements",
    "tasklist",
    "html_image",
]
myst_heading_anchors = 3
myst_update_mathjax = False

# Map file suffixes to parser types
source_suffix = {{
    ".rst": "restructuredtext",
    ".md": "markdown",
}}

# Prefer first TOC entry, avoid duplicates
toc_object_entries_show_parents = "hide"

suppress_warnings = [
    "misc.highlighting_failure",
    "myst.header",
    "myst.xref_missing",
    "myst.xref_ambiguous",
    "docstring",
    "autodoc.import_object",
    "ref.ref",
]

autodoc_default_options = {{
    "members": True,
    "undoc-members": True,
    "show-inheritance": True,
}}
autodoc_docstring_signature = True
autodoc_typehints = "description"


# pdflatex exits 1 on any LaTeX error, which fails the docs build.
latex_elements = {{
    # LaTeX allows 6 nested lists. Class, method, field list and entry are
    # levels too, so a list in a docstring can need more.
    "maxlistdepth": "10",
    # Characters that LaTeX has no definition for.
    "preamble": r"\\DeclareUnicodeCharacter{{2194}}{{\\ensuremath{{\\leftrightarrow}}}}",
}}

master_doc = "index"
language = "en"

# --- Ensure MyST parser is registered globally -----------------------------
def setup(app):
    try:
        from myst_parser.parsers.docutils_ import Parser
        # Only register if not already registered (avoid ExtensionError)
        if "markdown" not in app.registry.source_parsers:
            app.add_source_parser(Parser)
    except Exception as e:
        print(f"⚠️ Skipping parser registration: {{e}}")

"""
        )
        self.logger.info(f"✅ Wrote patched Sphinx conf.py to {conf_path}")

    # -------------------------------------------------------------------------
    # Step 3: Generate .rst files for each module
    # -------------------------------------------------------------------------
    def _generate_api_docs(self):
        self.logger.info(f"Generating API docs for modules: {list(self.module_specs.keys())}")

        for name, path in self.module_specs.items():
            cmd = [
                "sphinx-apidoc",
                "-e",  # Separate pages per module
                "-M",  # Put top-level modules in main TOC
                "-o", str(self.source_dir),
                str(path),
            ]
            self.logger.debug(f"Running: {' '.join(cmd)}")
            subprocess.run(cmd, check=True)

        self._generate_index()

    # -------------------------------------------------------------------------
    # Step 4: Build hierarchical index.rst including Markdown docs
    # -------------------------------------------------------------------------
    def _generate_index(self):
        index_path = self.source_dir / "index.rst"
        self.logger.info("Generating index.rst with Markdown documentation...")

        top_level_modules = sorted(self.module_specs.keys())

        # Find all top-level Markdown files inside /docs (ignore hidden / nested)
        docs_dir = self.source_dir / "docs"
        md_files = [
            md for md in sorted(docs_dir.glob("*.md"))
            if not md.name.startswith("_")
        ]

        # Header
        lines = [
            "Penguin Documentation",
            "=================================\n",
            ".. toctree::",
            "   :maxdepth: 3",
            "   :caption: Documentation\n",
        ]

        # Add Markdown docs (relative paths so Sphinx finds them)
        for md in md_files:
            rel = md.relative_to(self.source_dir)
            lines.append(f"   {rel.as_posix()}")

        # Section divider
        lines.extend([
            "",
            "API Reference",
            "--------------",
            "",
            ".. toctree::",
            "   :maxdepth: 3",
            "   :caption: Packages\n",
        ])

        # Add top-level modules (pyplugins, penguin, events)
        for mod in top_level_modules:
            lines.append(f"   {mod}")

        # Write index file
        index_path.write_text("\n".join(lines))
        self.logger.info(f"✅ Wrote combined index.rst including Markdown docs: {index_path}")

    # -------------------------------------------------------------------------
    # Step 5: Build HTML output
    # -------------------------------------------------------------------------
    def _sphinx_build(self, builder, out_dir):
        status = sphinx_build.main(["-b", builder, str(self.source_dir), str(out_dir)])
        if status:
            raise RuntimeError(f"sphinx-build -b {builder} failed with status {status}")

    def _build_html(self):
        self.logger.info("Building Sphinx documentation...")
        self._sphinx_build("html", self.html_dir)
        self.logger.info(f"Sphinx documentation built successfully at: {self.html_dir}")

    def _build_pdf(self):
        self.logger.info("Building Sphinx PDF documentation...")

        latex_dir = self.outdir / "sphinx" / "latex"

        # Step 1: Build LaTeX source files
        self._sphinx_build("latex", latex_dir)
        self._sphinx_build("latex", latex_dir)

        # Step 2: Find the main .tex file (usually named after the project)
        tex_files = list(latex_dir.glob("*.tex"))
        if not tex_files:
            raise RuntimeError("No .tex file found after LaTeX build.")
        main_tex = tex_files[0]

        # Step 3: Run pdflatex (twice for references)
        self.logger.info(f"Compiling {main_tex.name} to PDF...")
        subprocess.run(["pdflatex", "-interaction=nonstopmode", str(main_tex)], cwd=latex_dir, check=True)
        subprocess.run(["pdflatex", "-interaction=nonstopmode", str(main_tex)], cwd=latex_dir, check=True)

        pdf_path = main_tex.with_suffix(".pdf")
        if not pdf_path.exists():
            raise RuntimeError(f"pdflatex finished but did not write {pdf_path}")
        self.logger.info(f"✅ PDF documentation built successfully: {pdf_path}")
