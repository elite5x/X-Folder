#!/usr/bin/env python3
"""PRoot kaynağındaki XF: hata-ayıklama iletilerini kaldırır.

NEDEN: termux/proot'a eklenen tanı amaçlı iletiler (`XF: adim N/6`,
`XF:a1src`, `XF:E`, `XF:CHILD`, `XF:PTRACE`, `XF:PVMRV`) KULLANICININ
terminalinde görünüyordu — her komutta birkaç satır "abuk subuk" çıktı.
Bunlar yalnızca ARM64 TBI/MTE kök-neden araştırması için konmuştu; kök
neden bulunup cihazda doğrulandığı için artık gerekmiyor.

GÜVENLİLİK: yalnızca tanı iletilerini ve onların boşalmış yardımcılarını
siler. DAVRANIŞ düzeltmelerine DOKUNMAZ:
  - xf_untag() (ARM64 TBI/MTE etiket sıyırma) KORUNUR,
  - read_string'in dürüst errno dönüşü KORUNUR,
  - prctl(PR_SET_DUMPABLE, 1) KORUNUR,
  - statx / PT_TLS / x32-SIGSYS düzeltmeleri KORUNUR.

Kullanım: strip_proot_diagnostics.py <kaynak-kök-dizini>
Çıkış: 0 (her zaman); kaldırılan sayaçları stdout'a yazar.
"""

import io
import os
import re
import sys

FPRINTF = re.compile(r'^\s*fprintf\s*\(\s*stderr\s*,\s*"XF:')
NOTE = re.compile(r'^\s*note\s*\(\s*tracee\s*,\s*WARNING\s*,\s*INTERNAL\s*,\s*"XF:')
UID_FUNC = re.compile(r'^static\s+const\s+char\s+\*xf_uid_of\s*\(')
REPORT_CALL = re.compile(r'^\s*xf_report_peek_fail\s*\(')
REPORT_FUNC = re.compile(r'^static\s+void\s+xf_report_peek_fail\s*\(')

STATS = {'fprintf': 0, 'note': 0, 'xe_block': 0, 'uid_func': 0,
         'report_call': 0, 'report_func': 0}


def match_brace(lines, open_idx):
    """`lines[open_idx]` içeren satırdan başlayıp eşleşen `}` satırını bulur."""
    depth = 0
    for k in range(open_idx, len(lines)):
        for ch in lines[k]:
            if ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return k
    return None


def drop_statement(lines, i):
    """`;` ile biten ifadeyi (çok satırlı olabilir) tamamen atar."""
    j = i
    while j < len(lines) and not lines[j].rstrip().endswith(';'):
        j += 1
    return j + 1


def drop_function(lines, i):
    """`i` satırındaki fonksiyonu (kdoc dahil) tamamen atar."""
    k = i
    while k < len(lines) and '{' not in lines[k]:
        k += 1
    if k >= len(lines):
        return i + 1
    end = match_brace(lines, k)
    if end is None:
        return i + 1
    return end + 1


def clean(path):
    text = io.open(path, encoding='utf-8', errors='surrogateescape').read()
    lines = text.split('\n')
    out = []
    i = 0
    changed = False

    while i < len(lines):
        ln = lines[i]

        # 1) fprintf(stderr, "XF:…")  2) note(…, "XF:…")
        if FPRINTF.search(ln) or NOTE.search(ln):
            key = 'fprintf' if FPRINTF.search(ln) else 'note'
            STATS[key] += 1
            i = drop_statement(lines, i)
            changed = True
            continue

        # 3) /* XF:E … */ yorumu + ardından gelen { … } bloğu (içindeki
        #    yerel değişkenler de kaldırılmalı; aksi halde kullanılmayan
        #    değişken uyarısı/ölü /proc okuması kalır).
        if '/* XF:E' in ln:
            k = i + 1
            while k < len(lines) and not lines[k].strip():
                k += 1
            if k < len(lines) and lines[k].lstrip().startswith('{'):
                end = match_brace(lines, k)
                if end is not None:
                    STATS['xe_block'] += 1
                    i = end + 1
                    changed = True
                    continue

        # 4) xf_report_peek_fail(…) çağrısı — tanı kaldırılınca içi boş kaldı.
        if REPORT_CALL.search(ln) and not REPORT_FUNC.match(ln):
            STATS['report_call'] += 1
            i = drop_statement(lines, i)
            changed = True
            continue

        # 5) xf_report_peek_fail tanımı.
        if REPORT_FUNC.match(ln):
            STATS['report_func'] += 1
            while out and (not out[-1].strip() or
                           out[-1].strip().startswith(('*', '/*', '//'))):
                out.pop()
            i = drop_function(lines, i)
            changed = True
            continue

        # 6) xf_uid_of tanımı (son çağrısı 2) ile gitti).
        if UID_FUNC.match(ln):
            STATS['uid_func'] += 1
            while out and (not out[-1].strip() or
                           out[-1].strip().startswith(('*', '/*', '//'))):
                out.pop()
            i = drop_function(lines, i)
            changed = True
            continue

        out.append(ln)
        i += 1

    if changed:
        io.open(path, 'w', encoding='utf-8', errors='surrogateescape').write('\n'.join(out))


def main():
    if len(sys.argv) != 2:
        sys.stderr.write('kullanım: strip_proot_diagnostics.py <kaynak-kök>\n')
        return 2
    root = sys.argv[1]
    if not os.path.isdir(root):
        sys.stderr.write('dizin yok: %s\n' % root)
        return 2

    files = []
    for dp, _d, fs in os.walk(root):
        for n in fs:
            if n.endswith(('.c', '.h')):
                files.append(os.path.join(dp, n))
    for p in files:
        clean(p)

    total = sum(STATS.values())
    print('XF: tanı iletisi kaldırıldı: %d %s' % (total, STATS))
    return 0


if __name__ == '__main__':
    sys.exit(main())
