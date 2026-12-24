#!/usr/bin/env python3
"""Updates scripts/sources.txt to the newest upstream releases and their published SHA-256 digests.

Usage: scripts/update-sources.py [--check]

--check changes nothing and exits with 1 when a source is outdated. Errors exit with 2.
"""

import json
import os
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SOURCES = Path(__file__).with_name("sources.txt")

# Name, GitHub repository and asset name. OpenSSL stays on its 3.5 long-term support line.
GITHUB = {
    "openssl": ("openssl/openssl", r"openssl-(3\.5\.\d+)\.tar\.gz"),
    "gc": ("bdwgc/bdwgc", r"gc-(\d+(?:\.\d+)+)\.tar\.gz"),
    "pcre2": ("PCRE2Project/pcre2", r"pcre2-(\d+(?:\.\d+)+)\.tar\.gz"),
    "zlib": ("madler/zlib", r"zlib-(\d+(?:\.\d+)+)\.tar\.gz"),
}


def fetch(url):
    headers = {"User-Agent": "update-sources"}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
        return response.read().decode()


def version(text):
    return tuple(int(part) for part in text.split("."))


def github(repository, pattern):
    releases = json.loads(fetch(f"https://api.github.com/repos/{repository}/releases?per_page=100"))
    found = []
    for release in releases:
        if release["prerelease"] or release["draft"]:
            continue
        for asset in release["assets"]:
            match = re.fullmatch(pattern, asset["name"])
            digest = asset.get("digest") or ""
            if match and digest.startswith("sha256:"):
                found.append((version(match[1]), digest[7:], asset["browser_download_url"]))
    return max(found)[1:]


def zig():
    index = json.loads(fetch("https://ziglang.org/download/index.json"))
    newest = max((name for name in index if re.fullmatch(r"\d+(\.\d+)+", name)), key=version)
    build = index[newest]["x86_64-linux"]
    return build["shasum"], build["tarball"]


def cacert():
    page = fetch("https://curl.se/docs/caextract.html")
    name = max(re.findall(r"cacert-\d{4}-\d{2}-\d{2}\.pem", page))
    url = f"https://curl.se/ca/{name}"
    return fetch(f"{url}.sha256").split()[0], url


def newest(name):
    if name == "zig":
        return zig()
    if name == "cacert":
        return cacert()
    return github(*GITHUB[name])


def main(arguments):
    if arguments not in ([], ["--check"]):
        print(__doc__, file=sys.stderr)
        return 2
    pins = [line.split() for line in SOURCES.read_text().splitlines() if line.strip()]
    with ThreadPoolExecutor() as pool:
        latest = list(pool.map(lambda pin: newest(pin[0]), pins))
    lines = []
    outdated = False
    for (name, sha256, url), (new_sha256, new_url) in zip(pins, latest):
        if not re.fullmatch(r"[0-9a-f]{64}", new_sha256):
            raise ValueError(f"{name}: invalid digest {new_sha256!r}")
        if sha256 != new_sha256:
            outdated = True
            print(f"{name}: {url.rsplit('/', 1)[1]} -> {new_url.rsplit('/', 1)[1]}")
            sha256, url = new_sha256, new_url
        lines.append(f"{name} {sha256} {url}\n")
    if not outdated:
        print("All sources are current.")
    elif arguments:
        return 1
    else:
        SOURCES.write_text("".join(lines))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as error:
        print(f"update-sources: {error!r}", file=sys.stderr)
        sys.exit(2)
