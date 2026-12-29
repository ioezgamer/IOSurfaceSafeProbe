#!/usr/bin/env python3
"""Actualiza la fuente FlareStore con IPA oficiales (betas) de kolbicz/Cyanide-terminus.

Diferencias con el updater de GestaltX:
- Incluye prereleases (las entregas de Cyanide son betas = prerelease en GitHub).
- La version se lee del Info.plist del IPA, no del tag (los tags son "beta-N").
- Acepta tags tipo "beta-N" y, a futuro, semver estable "vX.Y.Z".
"""

import io
import json
import os
import plistlib
import re
import sys
from pathlib import Path
from urllib.request import Request, urlopen
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "cyanide.json"
API = "https://api.github.com/repos/kolbicz/Cyanide-terminus/releases?per_page=30"
BASE = "https://github.com/kolbicz/Cyanide-terminus/releases/download/"
BUNDLE_ID = "com.zeroxjf.ios-cyanide1"
TAG_RE = re.compile(r"(beta-\d+|v?\d+\.\d+\.\d+)", re.I)
ASSET_RE = re.compile(r"Cyanide.*\.ipa", re.I)


def get(url, binary=False):
    if url != API and not url.startswith(BASE):
        raise ValueError("La descarga no pertenece al GitHub oficial de Cyanide")
    headers = {"User-Agent": "ioezgamer-Cyanide-FlareStore/1.0"}
    if url == API and os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    with urlopen(Request(url, headers=headers), timeout=60) as response:
        data = response.read(100 * 1024 * 1024 + 1 if binary else 4 * 1024 * 1024)
    if binary and len(data) > 100 * 1024 * 1024:
        raise ValueError("IPA supera el limite de 100 MiB")
    return data


def ipa_metadata(blob):
    with ZipFile(io.BytesIO(blob)) as z:
        matches = [
            name for name in z.namelist()
            if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", name)
        ]
        if len(matches) != 1:
            raise ValueError("El IPA no contiene una app principal valida")
        info = plistlib.loads(z.read(matches[0]))
    return (
        str(info.get("CFBundleIdentifier", "")),
        str(info.get("CFBundleShortVersionString", "")),
        str(info.get("CFBundleVersion", "")),
        str(info.get("MinimumOSVersion", "")),
    )


def main():
    catalog = json.loads(SOURCE.read_text(encoding="utf-8"))
    app = catalog["apps"][0]
    if app["bundleIdentifier"] != BUNDLE_ID:
        raise ValueError("Bundle ID inesperado en el catalogo")
    releases = json.loads(get(API).decode("utf-8"))
    versions = app["versions"]
    latest_date = max((v["date"] for v in versions), default="")
    new = []
    for release in releases:
        if release.get("draft"):
            continue  # betas/prereleases SI se incluyen; solo saltamos borradores.
        tag = release.get("tag_name", "")
        if not TAG_RE.fullmatch(tag) or (release.get("published_at") or "") <= latest_date:
            continue
        assets = [
            asset for asset in release.get("assets", [])
            if ASSET_RE.fullmatch(asset.get("name", "")) and int(asset.get("size") or 0) > 0
        ]
        if len(assets) != 1:
            print(f"Omitido {tag}: se esperaba exactamente 1 IPA de Cyanide, hay {len(assets)}.", file=sys.stderr)
            continue  # No inventar IPA cuando el release no trae uno claro.
        asset = assets[0]
        link = asset["browser_download_url"]
        if not link.startswith(BASE + tag + "/"):
            print(f"Omitido {tag}: la URL del asset no corresponde al tag.", file=sys.stderr)
            continue
        if any(v["downloadURL"] == link for v in versions):
            continue
        blob = get(link, binary=True)
        if len(blob) != int(asset["size"]):
            raise ValueError("Tamano del IPA incompatible con GitHub")
        bundle, version, build, min_ios = ipa_metadata(blob)
        if not version:
            version = re.sub(r"^v", "", tag)  # Respaldo: usar el tag si falta la version.
        if bundle and bundle != BUNDLE_ID:
            # No abortamos todo por un release raro: lo saltamos y seguimos.
            print(f"Omitido {tag}: bundle id del IPA '{bundle}' != '{BUNDLE_ID}'.", file=sys.stderr)
            continue
        if any(v["version"] == version and v.get("buildVersion") == build for v in versions):
            continue
        body = (release.get("body") or "").replace(chr(96), "").strip()
        new.append({
            "version": version,
            "buildVersion": build or version,
            "date": release["published_at"],
            "localizedDescription": body[:1500] or "Detalles en el release oficial.",
            "downloadURL": link,
            "size": len(blob),
            "minOSVersion": min_ios or "27.0",
        })
    if not new:
        print("Sin versiones nuevas con IPA oficial.")
        return
    app["versions"] = sorted(
        versions + new, key=lambda v: (v["date"], v["version"]), reverse=True
    )
    SOURCE.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("Actualizadas:", ", ".join(f"{v['version']} ({v['buildVersion']})" for v in new))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Fallo:", exc, file=sys.stderr)
        sys.exit(1)
