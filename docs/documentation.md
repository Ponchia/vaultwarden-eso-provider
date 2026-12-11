---
description: "Build and maintain the Vaultwarden ESO Provider documentation with pinned MkDocs dependencies and the same Markdown reviewed in Git."
---

# Documentation maintenance

The public site builds the Markdown in `docs/`; there is no separate copy to
edit. It follows `main`, so keep published release behavior separate from
unreleased changes and preserve release qualification boundaries.

## Build locally

Use Python 3.12 and the hash-locked build dependencies:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r scripts/requirements-docs.txt
just docs-site
```

The strict build writes to the ignored `.site/` directory. Run
`python -m mkdocs serve` for a local preview. The regular `just docs` checks
continue to validate the Markdown and examples in Git.

Add new pages to `mkdocs.yml`. Use relative Markdown links for other documentation
pages. Repository-relative links outside `docs/` are checked and rendered as
GitHub source links by `scripts/docs_site.py`. Fenced blocks and inline code
remain unchanged.
Use page front matter for a specific search-engine description where the page
needs more context than its title.

## Publishing

Pull requests build the site with strict link and navigation validation. The
Pages deployment job runs only for a push to `main` or a manual run on `main`,
and uses the `github-pages` environment. Repository Pages must use GitHub Actions
as its build source. Publishing documentation does not publish a chart, image,
or software release.
