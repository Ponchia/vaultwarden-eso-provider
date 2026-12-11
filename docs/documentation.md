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

## Website audience and search ownership

The repository-owned Google file and Bing meta tag verify this documentation
property. They do not measure visitors. The reviewed public path manifest lives
in scripts/audience-config.json. Its explicit enabled setting selects both the
restricted browser client and the matching privacy notice in the same build.
Keep it false until the processor scope and production collector are qualified.

The privacy page and 404 are excluded from measurement; privacy still exposes
the objection control when measurement is active. The shared client sends only
a reviewed site/path and optional referrer hostname. Local search strings,
fragments, examples, credential contents and other GitHub Pages projects stay
outside the collector. No analytics cookies or persistent visitor ID are used.

The strict build checks ownership proofs, the public route manifest and the
active/inactive script and notice boundary. Review that manifest deliberately
when adding documentation routes. Browser qualification must intercept every
request when using a synthetic active build, so tests never enter real reports.

An inspection URL with metrics=off disables measurement for that document.
Do Not Track, Global Privacy Control and the visible site-specific objection
also stop collection. This website measurement is separate from the provider's
Kubernetes runtime and never handles vault or cluster data.

Numbered heading fragments remain compatible with existing links. The site hook
adds a section- heading ID for the table of contents and keeps the original
fragment as an anchor within that heading, so Bootstrap's navigation can use a
valid CSS selector.
