#!/usr/bin/env python3
"""Validate content/industry-map/product_industry_map.yaml (schema + evidence rules).

Offline by default; not yet wired into CI (see PR). `--check-urls` additionally fetches every cited URL (not run in CI: sites rate-limit
and some block non-browser clients; use it manually before a review refresh).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
MAP = ROOT / "content" / "industry-map" / "product_industry_map.yaml"
SCHEMA = ROOT / "schemas" / "industry-map.schema.json"


def check(doc: dict) -> list[str]:
    errs: list[str] = []
    validator = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))
    for e in sorted(validator.iter_errors(doc), key=lambda x: list(x.absolute_path)):
        errs.append(f"schema: {'/'.join(map(str, e.absolute_path))}: {e.message}")
    if errs:
        return errs
    vocab = doc["vocabulary"]
    inds = {i["name"] for i in vocab["industries"]}
    cats = set(vocab["data_categories"])
    ids: set[str] = set()
    seen_cves: dict[str, str] = {}
    for p in doc["products"]:
        pid = p["id"]
        if pid in ids:
            errs.append(f"{pid}: duplicate id")
        ids.add(pid)
        for c in p["cves"]:
            if c in seen_cves:
                errs.append(f"{pid}: {c} also listed under {seen_cves[c]}")
            seen_cves[c] = pid
        if p["source_kind"] == "kev" and not (p["kev_vendor_project"] and p["kev_product"]):
            errs.append(f"{pid}: kev entries need kev_vendor_project and kev_product (exact CISA strings)")
        if p["source_kind"] == "exploited_not_in_kev" and (p["kev_vendor_project"] or p["kev_product"]):
            errs.append(f"{pid}: exploited_not_in_kev entries must have null kev_* fields")
        names = [i["name"] for i in p["industries"]]
        for i in p["industries"]:
            if i["name"] not in inds:
                errs.append(f"{pid}: industry {i['name']!r} not in vocabulary")
            if i["name"] != "unclassified" and not i["source_url"]:
                errs.append(f"{pid}: industry {i['name']!r} needs a source_url")
        if "unclassified" in names and names != ["unclassified"]:
            errs.append(f"{pid}: 'unclassified' cannot be mixed with other industries")
        for d in p["data_at_risk"]:
            if d["category"] not in cats:
                errs.append(f"{pid}: data category {d['category']!r} not in vocabulary")
        st = p["status"]
        if st == "unclassified" and names != ["unclassified"]:
            errs.append(f"{pid}: status unclassified requires industries == [unclassified]")
        if st in ("mapped", "partial") and "unclassified" in names:
            errs.append(f"{pid}: status {st} cannot have unclassified industries")
        if st == "mapped" and not p["data_at_risk"]:
            errs.append(f"{pid}: status mapped requires at least one sourced data_at_risk entry")
    return errs


def check_urls(doc: dict) -> list[str]:
    urls = set()
    for p in doc["products"]:
        urls.update(i["source_url"] for i in p["industries"] if i["source_url"])
        urls.update(d["source_url"] for d in p["data_at_risk"])
        urls.update(p["references"])
    bad = []
    for u in sorted(urls):
        req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                if r.status >= 400:
                    bad.append(f"{u}: HTTP {r.status}")
        except Exception as ex:  # noqa: BLE001
            bad.append(f"{u}: {ex}")
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-urls", action="store_true")
    args = ap.parse_args()
    doc = yaml.safe_load(MAP.read_text(encoding="utf-8"))
    errs = check(doc)
    if not errs and args.check_urls:
        errs = check_urls(doc)
    if errs:
        print("industry-map validation FAILED:")
        for e in errs:
            print(" -", e)
        return 1
    n = len(doc["products"])
    by = {s: sum(1 for p in doc["products"] if p["status"] == s) for s in doc["vocabulary"]["statuses"]}
    print(f"industry-map OK: {n} products {by}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
