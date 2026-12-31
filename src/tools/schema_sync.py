#!/usr/bin/env python3
"""NakedSB · sing-box 条件字段表离线同步工具。

作用（全程离线，不访问网络、不调用 sing-box）：
  1. 读取 `src/manager/internal/config/config.go` 里的两张匹配字段表
     routeConditionKeys / dnsConditionKeys（sing-box 条件字段的权威副本）。
  2. 与 `internal/config/testdata/singbox-1.14.10-condition-keys.json` 夹具比对：
     字段数量、排序后的 sha256、以及逐字段的新增 / 缺少。
  3. 与 `internal/config/conditionkeys_test.go` 里钉住的期望值比对（数量 + 摘要）。
  4. 支持 --update：只打印需要更新的摘要与夹具片段，不修改任何文件（由人核对后提交）。

用法：
  python3 src/tools/schema_sync.py                  # 报告 + 校验（不一致时退出码 1）
  python3 src/tools/schema_sync.py --update         # 额外打印建议更新的摘要/夹具
  python3 src/tools/schema_sync.py --json           # 报告输出为 JSON
  python3 src/tools/schema_sync.py --table routeConditionKeys
  python3 src/tools/schema_sync.py --root <repo>    # 指定源码树根（默认本文件上两级）

字段摘要定义（与 conditionkeys_test.go 一致）：
  sha256("\n".join(sorted(keys)) + "\n")
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

FIXTURE_REL = Path('src/manager/internal/config/testdata/singbox-1.14.10-condition-keys.json')
CONFIG_REL = Path('src/manager/internal/config/config.go')
TEST_REL = Path('src/manager/internal/config/conditionkeys_test.go')

# 夹具使用的表名、Go 变量名与上游类型（升级核对时人工确认，见 --update 输出与 conditionkeys_test.go）。
TABLES = (
    {'name': 'routeConditionKeys', 'go_name': 'routeConditionKeys', 'go_var': 'routeConditionKeys',
     'upstream': 'option.RawDefaultRule'},
    {'name': 'dnsConditionKeys', 'go_name': 'dnsConditionKeys', 'go_var': 'dnsConditionKeys',
     'upstream': 'option.RawDefaultDNSRule'},
)

KEY_LINE_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


class SyncError(Exception):
    """工具级错误（缺文件、无法解析表格）。"""


def digest(keys) -> str:
    return hashlib.sha256(('\n'.join(sorted(keys)) + '\n').encode('utf-8')).hexdigest()


def read_go_table(text: str, name: str) -> list:
    """从 config.go 中截出 `var <name> = keySet(...)` 里的字段名（按出现顺序）。"""
    anchor = re.search(r'(?m)^\s*var\s+' + re.escape(name) + r'\s*=\s*keySet\(', text)
    if not anchor:
        raise SyncError(f'config.go 里找不到表格 {name}')
    start = anchor.end()
    depth = 1
    i = start
    while i < len(text) and depth > 0:
        ch = text[i]
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
        elif ch == '"':
            # 跳过字符串字面量，避免里面的括号干扰配对
            i += 1
            while i < len(text) and text[i] != '"':
                i += 2 if text[i] == '\\' else 1
        i += 1
    if depth != 0:
        raise SyncError(f'{name} 的 keySet(...) 括号未闭合')
    body = text[start:i - 1]
    # 去掉注释再取字符串字面量
    body = re.sub(r'//[^\n]*', '', body)
    keys = [m.group(1) for m in KEY_LINE_RE.finditer(body)]
    if not keys:
        raise SyncError(f'{name} 里没有解析到任何字段')
    dup = sorted({k for k in keys if keys.count(k) > 1})
    if dup:
        raise SyncError(f'{name} 出现重复字段：{dup}')
    return keys


def read_fixture(path: Path) -> dict:
    if not path.is_file():
        raise SyncError(f'缺少夹具 {path}（先用 --update 打印建议内容并提交）')
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as exc:
        raise SyncError(f'夹具 JSON 解析失败：{exc}') from exc


def read_test_expectations(path: Path):
    """读取 conditionkeys_test.go 的期望来源。

    返回 (mode, expect)：
      - mode == 'literal'：用例里写死了 {"routeConditionKeys", routeConditionKeys, 44, "sha256"}；
      - mode == 'fixture'：用例改为从 testdata 夹具读取（v0.3.0 起的形态），没有内嵌数字；
      - mode == 'none'：文件缺失或两种形态都没识别到。
    """
    if not path.is_file():
        return 'none', {}
    text = path.read_text(encoding='utf-8')
    out = {}
    pattern = re.compile(
        r'\{\s*"([A-Za-z0-9_]+)"\s*,\s*([A-Za-z0-9_]+)\s*,\s*(\d+)\s*,\s*"([0-9a-f]{64})"\s*\}')
    for m in pattern.finditer(text):
        out[m.group(1)] = {'go_var': m.group(2), 'count': int(m.group(3)), 'sha256': m.group(4)}
    if out:
        return 'literal', out
    fixture_name = FIXTURE_REL.name
    if fixture_name in text and 'testdata/' in text and 'TestConditionKeyTablesPinnedToUpstream' in text:
        return 'fixture', {}
    return 'none', {}


def build_report(root: Path, tables_filter=None) -> dict:
    config_path = root / CONFIG_REL
    fixture_path = root / FIXTURE_REL
    test_path = root / TEST_REL
    if not config_path.is_file():
        raise SyncError(f'找不到 config.go：{config_path}')
    config_text = config_path.read_text(encoding='utf-8')
    fixture = read_fixture(fixture_path)
    fixture_tables = fixture.get('tables') or {}
    test_mode, test_expect = read_test_expectations(test_path)

    report = {
        'root': str(root),
        'singbox_fixture': fixture.get('singbox', ''),
        'config': str(config_path),
        'fixture': str(fixture_path),
        'test': str(test_path) if test_path.is_file() else '',
        'test_mode': test_mode,
        'tables': [],
        'ok': True,
    }
    for spec in TABLES:
        name = spec['name']
        if tables_filter and name not in tables_filter:
            continue
        keys = read_go_table(config_text, name)
        actual = {
            'name': name,
            'go_var': spec['go_var'],
            'upstream': spec['upstream'],
            'count': len(keys),
            'sha256': digest(keys),
            'keys': sorted(keys),
        }
        want_fixture = fixture_tables.get(name) or {}
        fixture_keys = sorted(set(want_fixture.get('keys') or []))
        added = sorted(set(actual['keys']) - set(fixture_keys))
        removed = sorted(set(fixture_keys) - set(actual['keys']))
        entry = {
            'name': name,
            'go_var': actual['go_var'],
            'upstream': actual['upstream'],
            'count': actual['count'],
            'sha256': actual['sha256'],
            'keys': actual['keys'],
            'fixture_count': want_fixture.get('count'),
            'fixture_sha256': want_fixture.get('sha256', ''),
            'fixture_keys': len(fixture_keys),
            'added': added,
            'removed': removed,
            'test_count': (test_expect.get(name) or {}).get('count'),
            'test_sha256': (test_expect.get(name) or {}).get('sha256', ''),
        }
        entry['fixture_matches'] = (
            entry['fixture_count'] == entry['count']
            and entry['fixture_sha256'] == entry['sha256']
            and not added and not removed
        )
        if test_mode == 'fixture':
            # 用例从夹具读取：夹具一致即单测钉住的就是当前表。
            entry['test_matches'] = entry['fixture_matches']
        else:
            entry['test_matches'] = (
                entry['test_count'] == entry['count']
                and entry['test_sha256'] == entry['sha256']
            )
        if not entry['fixture_matches'] or not entry['test_matches']:
            report['ok'] = False
        report['tables'].append(entry)
    return report


def fixture_snippet(report: dict) -> str:
    """按当前 config.go 生成建议的夹具片段（供人工核对后覆盖）。"""
    tables = {}
    for t in report['tables']:
        tables[t['name']] = {
            'go_name': t['go_var'],
            'upstream': t['upstream'],
            'count': t['count'],
            'sha256': t['sha256'],
            'keys': t['keys'],
        }
    doc = {
        'singbox': report['singbox_fixture'] or 'sing-box',
        'generated_by': 'src/tools/schema_sync.py',
        'note': '由 config.go 的 routeConditionKeys / dnsConditionKeys 生成的离线快照；升级 sing-box 后按 schema_sync.py --update 提示核对并更新。',
        'tables': tables,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + '\n'


def print_report(report: dict) -> None:
    print('NakedSB · sing-box 条件字段表离线同步报告')
    print(f'  源码树   : {report["root"]}')
    print(f'  夹具版本 : sing-box {report["singbox_fixture"] or "（未标注）"}')
    for t in report['tables']:
        print('')
        print(f'[{t["name"]}]  上游 {t["upstream"]}')
        print(f'  字段数 : {t["count"]}（夹具 {t["fixture_count"]}）   sha256 {t["sha256"]}')
        print(f'  夹具   : {"一致" if t["fixture_matches"] else "不一致"}' +
              ('' if t['fixture_matches'] else
               f'（夹具 count={t["fixture_count"]} sha256={t["fixture_sha256"] or "缺失"}）'))
        if report['test_mode'] == 'fixture':
            print(f'  单测   : {"一致" if t["test_matches"] else "不一致"}（conditionkeys_test.go 从夹具读取数量与摘要）')
        elif t['test_count'] is None:
            print('  单测   : 未在 conditionkeys_test.go 找到期望值')
        else:
            print(f'  单测   : {"一致" if t["test_matches"] else "不一致"}'
                  f'（count={t["test_count"]} sha256={t["test_sha256"]}）')
        if t['added']:
            print(f'  新增字段（config.go 有、夹具没有）: {", ".join(t["added"])}')
        if t['removed']:
            print(f'  缺少字段（夹具/keySet 里已不存在）: {", ".join(t["removed"])}')
        if not t['added'] and not t['removed'] and not t['fixture_matches']:
            print('  字段集合相同，但数量或摘要与夹具不一致（检查夹具 keys 顺序无关：摘要按排序计算）')
    print('')
    print('结论: ' + ('一致（无需更新）' if report['ok'] else '存在不一致，按 schema_sync.py --update 提示核对上游后更新夹具与单测'))


def print_update(report: dict) -> None:
    print('\n── 建议更新（--update 只打印，不修改文件） ──')
    for t in report['tables']:
        print(f'\n# {t["name"]}：{t["upstream"]}')
        print(f'  期望字段数 = {t["count"]}')
        print(f'  期望摘要   = {t["sha256"]}')
        if t['added']:
            print(f'  核对上游后新增到 keySet 的字段: {", ".join(t["added"])}')
        if t['removed']:
            print(f'  上游已移除、需从 keySet 删掉的字段: {", ".join(t["removed"])}')
        if report['test_mode'] == 'literal':
            print('  conditionkeys_test.go 用例（替换后运行 go test ./internal/config/）：')
            print(f'        {{"{t["name"]}", {t["go_var"]}, {t["count"]}, "{t["sha256"]}"}},')
        else:
            print('  单测从夹具读取，无需改 conditionkeys_test.go；只更新夹具并运行 go test ./internal/config/。')
    print('\n# testdata/singbox-1.14.10-condition-keys.json 建议内容（确认上游版本号与字段后再覆盖）：')
    print(fixture_snippet(report))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='NakedSB sing-box 条件字段表离线同步工具')
    parser.add_argument('--root', default=str(Path(__file__).resolve().parent.parent.parent),
                        help='源码树根目录（默认本文件上两级）')
    parser.add_argument('--update', action='store_true', help='打印建议更新的摘要与夹具片段（不写文件）')
    parser.add_argument('--json', action='store_true', help='以 JSON 输出报告')
    parser.add_argument('--table', action='append', default=None,
                        help='只检查指定表（可重复：routeConditionKeys / dnsConditionKeys）')
    args = parser.parse_args(argv)

    try:
        report = build_report(Path(args.root).resolve(), args.table)
    except SyncError as exc:
        print(f'schema_sync: {exc}', file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print_report(report)
        if args.update:
            print_update(report)
    return 0 if report['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
