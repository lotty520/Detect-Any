"""Keep legacy article paths discoverable after the offline pages are retired."""
from pathlib import Path

OFFLINE_REVISION = "edd31c4b707c5cab30c451e3e23eb3a043767bc8"
ARTICLES = ("accuracy", "challenge", "detection", "detection.zh-CN", "essay-oem-fp-forensics")


def on_post_build(config):
    for slug in ARTICLES:
        target = Path(config.site_dir) / slug / "index.html"
        if (Path(config.docs_dir) / f"{slug}.md").exists():
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        article = f"{config.repo_url.rstrip('/')}/blob/{OFFLINE_REVISION}/site/{slug}.md"
        target.write_text(
            '<!doctype html><html lang="en"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta name="robots" content="noindex"><title>Shark · Offline archive</title>'
            '<main><h1>Shark offline archive</h1>'
            '<p>This article documents the earlier offline version.</p>'
            f'<a href="{article}">Read the archived article</a> · '
            '<a href="../">Open the current documentation</a></main></html>',
            encoding="utf-8",
        )
