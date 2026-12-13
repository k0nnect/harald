"""The published quick start must reach the guides even without JavaScript."""

from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urldefrag, urljoin
from xml.etree import ElementTree

SITE = Path(__file__).resolve().parents[1] / "docs" / "site"
BASE = "https://k0nnect.github.io/harald/"


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = set()
        self.links = []
        self.canonical = None
        self.description = None
        self.feed(path.read_text(encoding="utf-8"))

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if "id" in attr:
            self.ids.add(attr["id"])
        if tag == "a":
            self.links.append(attr["href"])
        if tag == "link" and attr.get("rel") == "canonical":
            self.canonical = attr["href"]
        if tag == "meta" and attr.get("name") == "description":
            self.description = attr["content"]


def test_sitemap_and_guide_navigation():
    pages = {
        urljoin(BASE, path.parent.relative_to(SITE).as_posix() + "/"): Page(path)
        for path in SITE.rglob("index.html")
    }
    listed = ElementTree.parse(SITE / "sitemap.xml").findall(".//{*}loc")
    assert {node.text for node in listed} == set(pages)
    home_links = {urljoin(BASE, link) for link in pages[BASE].links}
    assert set(pages) - {BASE} <= home_links
    assert len({page.description for page in pages.values()}) == len(pages)
    for url, page in pages.items():
        assert page.canonical == url and page.description
        for link in page.links:
            destination, anchor = urldefrag(urljoin(url, link))
            if destination.startswith(BASE):
                assert destination in pages, (url, link)
                assert not anchor or anchor in pages[destination].ids, (url, link)
