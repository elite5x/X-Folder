#!/usr/bin/env python3
"""CI tanı yardımcısı: JUnit XML sonuçlarını ve Gradle günlüğündeki hataları
GitHub "error" annotation'ları olarak yayınlar.

Neden: Ham iş günlüğü ve artefakt indirmeleri bazı ortamlarda erişilemez; ama
check-run annotation'ları REST API üzerinden okunabilir. Bu betik başarısız
testlerin adlarını ve mesajlarını o kanala taşır (CI sonucunu DEĞİŞTİRMEZ —
çıkış kodu her zaman 0; kapı, asıl Gradle adımıdır).

Kullanım:
  python3 scripts/ci_annotate.py --results app/build/test-results/testDebugUnitTest \
      --log gradle-unit.log
"""
from __future__ import annotations

import argparse
import glob
import os
import re
import xml.etree.ElementTree as ET

# GitHub annotation mesajı: en çok ~4 KB; adım başına sınırlı sayıda annotation.
CHUNK_CHARS = 3500
MAX_ANNOTATIONS = 10


def _esc_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _esc_prop(s: str) -> str:
    return _esc_data(s).replace(":", "%3A").replace(",", "%2C")


def _junit_items(results_dir: str) -> tuple[list[str], dict[str, int]]:
    counts = {"toplam": 0, "basarisiz": 0, "hata": 0, "atlanan": 0}
    items: list[str] = []
    pattern = os.path.join(results_dir, "**", "*.xml")
    for path in sorted(glob.glob(pattern, recursive=True)):
        try:
            root = ET.parse(path).getroot()
        except ET.ParseError:
            continue
        for tc in root.iter("testcase"):
            counts["toplam"] += 1
            name = f"{tc.get('classname', '')}.{tc.get('name', '')}"
            if tc.find("skipped") is not None:
                counts["atlanan"] += 1
            for tag in ("failure", "error"):
                el = tc.find(tag)
                if el is None:
                    continue
                counts["basarisiz" if tag == "failure" else "hata"] += 1
                msg = (el.get("message") or "").strip()
                body = (el.text or "").strip().splitlines()
                head = " | ".join(body[:4])[:500]
                items.append(f"[TEST] {name}: {msg[:300]} {head}")
    return items, counts


def _gradle_items(log_path: str) -> list[str]:
    if not log_path or not os.path.exists(log_path):
        return []
    pat = re.compile(
        r"^(e: .*|.*\berror:.*|FAILURE: .*|What went wrong:.*|> Task .*FAILED.*"
        r"|> .*[Ee]xception.*|.*Execution failed for task.*)$"
    )
    out: list[str] = []
    with open(log_path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip()
            if pat.match(line):
                out.append(f"[GRADLE] {line[:600]}")
    return out


def _pack(items: list[str]) -> list[str]:
    chunks: list[str] = []
    cur = ""
    for it in items:
        if len(cur) + len(it) + 1 > CHUNK_CHARS and cur:
            chunks.append(cur)
            cur = ""
        cur = f"{cur}\n{it}" if cur else it
    if cur:
        chunks.append(cur)
    return chunks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", required=True, help="JUnit XML dizini")
    ap.add_argument("--log", default="", help="Gradle günlük dosyası")
    args = ap.parse_args()

    test_items, counts = _junit_items(args.results)
    gradle_items = _gradle_items(args.log)
    summary = (
        f"JUnit: toplam={counts['toplam']} basarisiz={counts['basarisiz']} "
        f"hata={counts['hata']} atlanan={counts['atlanan']}"
    )
    print(summary)
    print(f"Gradle hata satırı: {len(gradle_items)}")

    items = test_items + gradle_items
    if not items:
        if counts["toplam"] == 0:
            print("::warning title=Test sonucu yok::JUnit XML bulunamadı (derleme hatası olabilir)")
        return 0

    chunks = _pack(items)
    total = len(chunks)
    print(f"::notice title=Test özeti::{_esc_data(summary)}")
    for idx, chunk in enumerate(chunks[:MAX_ANNOTATIONS], start=1):
        title = _esc_prop(f"Test/derleme hatası ({idx}/{total})")
        print(f"::error title={title}::{_esc_data(chunk)}")
    if total > MAX_ANNOTATIONS:
        print(f"::warning title=Kırpıldı::{total - MAX_ANNOTATIONS} parça annotation sınırı nedeniyle atlandı")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
