"""Keep repository-relative Markdown source links useful in the MkDocs site."""

from pathlib import Path
import re
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from mkdocs.exceptions import PluginError

REPOSITORY = Path(__file__).resolve().parents[1]
# Match Markdown links before inline code inside their labels. Code examples are
# consumed separately, so a link-shaped string inside backticks is not rewritten.
LINK_OR_CODE = re.compile(
    r"(?P<code>(?P<ticks>`+).*?(?P=ticks))"
    r"|(?P<prefix>!?\[[^\]\n]*\]\(|^ {0,3}\[[^\]\n]+\]:[ \t]*)"
    r"(?P<target><[^>\n]+>|[^\s)]+)",
    re.MULTILINE | re.DOTALL,
)
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def on_page_markdown(markdown, page, config, files):
    """Rewrite existing targets outside docs; leave docs URLs to MkDocs."""
    source = Path(page.file.abs_src_path)
    docs = Path(config.docs_dir).resolve()

    def replace_link(match):
        if match.group("code"):
            return match.group(0)
        target = match.group("target")
        parsed = urlsplit(target.strip("<>"))
        if parsed.scheme or parsed.netloc or not parsed.path:
            return match.group(0)
        destination = (source.parent / unquote(parsed.path)).resolve()
        if not destination.is_relative_to(REPOSITORY):
            raise PluginError(f"{page.file.src_uri}: link leaves the repository: {target}")
        if not destination.exists():
            raise PluginError(f"{page.file.src_uri}: missing repository link: {target}")
        if destination.is_relative_to(docs):
            return match.group(0)
        kind = "tree" if destination.is_dir() else "blob"
        path = quote(destination.relative_to(REPOSITORY).as_posix(), safe="/")
        url = urlunsplit(("https", "github.com", f"/Ponchia/vaultwarden-eso-provider/{kind}/main/{path}", parsed.query, parsed.fragment))
        if target.startswith("<"):
            url = f"<{url}>"
        return match.group("prefix") + url

    def rewrite_text(text):
        return LINK_OR_CODE.sub(replace_link, text)

    output = []
    prose = []
    fence = None
    for line in markdown.splitlines(keepends=True):
        marker = FENCE.match(line)
        if fence is None and marker:
            output.append(rewrite_text("".join(prose)))
            prose = []
            fence = marker.group(1)
            output.append(line)
        elif fence is not None:
            output.append(line)
            if marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence) and not line[marker.end():].strip():
                fence = None
        else:
            prose.append(line)
    output.append(rewrite_text("".join(prose)))
    return "".join(output)
