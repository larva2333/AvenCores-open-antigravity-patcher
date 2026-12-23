#!/usr/bin/env python3
"""自研 Antigravity language_server 鉴权 gate 补丁（自动定位代码片段）。

不依赖任何第三方 fork，也不依赖固定版本字节签名。逻辑：
  结构化扫描: cmp byte [r+disp], 0 ; je <skip> ;
              mov reg, [rsp+disp] ; mov [r+disp], reg ; ... (可多组)
  覆写跳转前 6 字节: c6 40 08 01 90 90  (mov byte[rax+8],1 + nop nop)
  备份 .agybak -> 写入 -> 回读验证。
  新版本即使栈偏移/字段偏移/加载组数变化，只要代码结构仍是上述 gate 即可自动匹配；
  仅当全文件唯一匹配时才允许写入。
用法:
  my_patch.py <path> check     # 只读检查状态
  my_patch.py <path> patch     # 打补丁（自动备份）
  my_patch.py <path> restore   # 从 .agybak 还原
"""
import sys, os, shutil, re, hashlib

BAK_EXT = ".agybak"
REG_NAMES = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi")
MAX_PAIRS = 8

# cmp byte [r+disp8], 0 ; je/jne short 或 je/jne near
CMP_RE = re.compile(rb"\x80[\x78-\x7f].\x00(?:\x74|\x75|\x0f[\x84\x85])", re.S)
# 已补丁: mov byte [r+disp8], 1 ; nop*n  (原 cmp+je 被覆盖)
PATCHED_RE = re.compile(rb"\xc6[\x40-\x47].\x01\x90{2,}", re.S)


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def _parse_stack_load(b, i):
    """解析 mov r64, [rsp+disp8/32]；返回 (下一条指令偏移, 目标寄存器, 源栈偏移)。"""
    if i + 4 > len(b):
        return None
    rex = b[i]
    if (rex & 0xF8) != 0x48 or not (rex & 0x08):  # REX.W
        return None
    if b[i + 1] != 0x8B:
        return None
    modrm = b[i + 2]
    mod = modrm >> 6
    reg = ((modrm >> 3) & 7) | (8 if rex & 4 else 0)
    if (modrm & 7) != 4 or mod not in (1, 2) or b[i + 3] != 0x24:
        return None  # 必须是 [rsp+disp] 形式 (SIB base=rsp)
    if reg in (4, 12):  # 目标不能是 rsp/r12
        return None
    if mod == 1:
        if i + 5 > len(b):
            return None
        return i + 5, reg, int.from_bytes(b[i + 4:i + 5], "little", signed=True)
    if i + 8 > len(b):
        return None
    return i + 8, reg, int.from_bytes(b[i + 4:i + 8], "little", signed=True)


def _parse_store_base(b, i, base, reg):
    """解析 mov [base+disp8/32], reg；返回 (下一条指令偏移, 目标字段偏移)。"""
    if i + 4 > len(b):
        return None
    rex = b[i]
    if (rex & 0xF8) != 0x48 or not (rex & 0x08):
        return None
    if rex & 1:  # 仅支持低 8 个基址寄存器
        return None
    if b[i + 1] != 0x89:
        return None
    modrm = b[i + 2]
    mod = modrm >> 6
    sreg = ((modrm >> 3) & 7) | (8 if rex & 4 else 0)
    if (modrm & 7) != base or sreg != reg or mod not in (1, 2):
        return None
    if mod == 1:
        if i + 4 > len(b):
            return None
        return i + 4, int.from_bytes(b[i + 3:i + 4], "little", signed=True)
    if i + 7 > len(b):
        return None
    return i + 7, int.from_bytes(b[i + 3:i + 7], "little", signed=True)


def _parse_pairs(b, i, base):
    """连续解析若干组 stack-load -> [base+field] store。"""
    pairs = []
    while len(pairs) < MAX_PAIRS:
        load = _parse_stack_load(b, i)
        if not load:
            break
        j, reg, src_disp = load
        store = _parse_store_base(b, j, base, reg)
        if not store:
            break
        i, dst_disp = store
        pairs.append((src_disp, dst_disp))
    return pairs, i


def _valid_pairs(pairs):
    """过滤无关的 cmp/load/store 巧合，要求结构像鉴权 token 字段写入。"""
    if not pairs:
        return False
    # 源栈槽与目标字段不可能是同一偏移；目标字段位于结构体后半段且连续递增
    if any(src == dst for src, dst in pairs):
        return False
    if any(not (0x40 <= dst <= 0x1000) for _, dst in pairs):
        return False
    if any(pairs[k][1] >= pairs[k + 1][1] for k in range(len(pairs) - 1)):
        return False
    return True


def _label(info):
    base = REG_NAMES[info["base"]]
    pairs = ", ".join(
        f"[rsp+{src:#x}]->[{base}+{dst:#x}]" for src, dst in info["pairs"]
    )
    return f"auto({base}+{info['cmp_disp']:#x}; {pairs})"


def find_unpatched_gates(data):
    results = []
    for m in CMP_RE.finditer(data):
        i = m.start()
        base = data[i + 1] & 7
        cmp_disp = data[i + 2]
        jmp_off = i + 4
        if data[jmp_off] == 0x74:  # je short
            jmp_len = 2
            rel = int.from_bytes(data[jmp_off + 1:jmp_off + 2], "little", signed=True)
        elif data[jmp_off:jmp_off + 2] == b"\x0f\x84":  # je near
            if jmp_off + 6 > len(data):
                continue
            jmp_len = 6
            rel = int.from_bytes(data[jmp_off + 2:jmp_off + 6], "little", signed=True)
        else:  # jne 方向不符，不作为 gate
            continue
        j2 = jmp_off + jmp_len
        pairs, end = _parse_pairs(data, j2, base)
        if not _valid_pairs(pairs):
            continue
        # je 应跳过整段 token 写入（目标位于 stores 之后的一小段范围内）
        target = j2 + rel
        if not (end <= target <= end + 0x200):
            continue
        fix = bytes([0xC6, 0x40 | base, cmp_disp, 0x01]) + b"\x90" * jmp_len
        results.append({
            "offset": i,
            "base": base,
            "cmp_disp": cmp_disp,
            "jmp_len": jmp_len,
            "pairs": pairs,
            "fix": fix,
        })
    return results


def find_patched_gates(data):
    results = []
    for m in PATCHED_RE.finditer(data):
        i = m.start()
        base = data[i + 1] & 7
        cmp_disp = data[i + 2]
        pairs, end = _parse_pairs(data, m.end(), base)
        if not _valid_pairs(pairs):
            continue
        results.append({
            "offset": i,
            "base": base,
            "cmp_disp": cmp_disp,
            "pairs": pairs,
        })
    return results


def classify(data):
    """返回 (状态, info, 未补丁候选列表, 已补丁候选列表)。"""
    unpatched = find_unpatched_gates(data)
    patched = find_patched_gates(data)
    if len(unpatched) == 1 and not patched:
        return "unpatched", unpatched[0], unpatched, patched
    if len(patched) == 1 and not unpatched:
        return "patched", patched[0], unpatched, patched
    return "unknown", None, unpatched, patched


def check(path):
    data = open(path, "rb").read()
    state, info, unpatched, patched = classify(data)
    print(f"[*] 目标: {path}")
    print(f"[*] 大小: {len(data)}")
    print(f"[*] sha256: {sha(path)}")
    print(f"[*] 未补丁 gate 候选: {len(unpatched)}, 已补丁 gate 候选: {len(patched)}")
    for cand in unpatched:
        print(f"[*]   未补丁 @ {hex(cand['offset'])}: {_label(cand)}")
    for cand in patched:
        print(f"[*]   已补丁 @ {hex(cand['offset'])}: {_label(cand)}")
    if state == "unpatched":
        print(f"[+] 状态: 未补丁（{_label(info)} @ {hex(info['offset'])}），可打")
        return "unpatched"
    if state == "patched":
        print(f"[+] 状态: 已补丁（{_label(info)} @ {hex(info['offset'])}）")
        return "patched"
    print("[!] 状态: 签名不唯一/不匹配，拒绝操作")
    return "unknown"


def patch(path):
    data = open(path, "rb").read()
    state, info, unpatched, patched = classify(data)
    if state == "patched":
        print(f"[i] 已补丁（{_label(info)} @ {hex(info['offset'])}），无需操作")
        return
    if state != "unpatched":
        print(
            f"[!] gate 匹配异常（未补丁={len(unpatched)}, 已补丁={len(patched)}），拒绝写入"
        )
        sys.exit(2)
    off = info["offset"]
    fix = info["fix"]
    bak = path + BAK_EXT
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        print(f"[+] 备份: {bak}")
    else:
        print(f"[i] 备份已存在，保留: {bak}")
    before = sha(path)
    new = bytearray(data)
    new[off:off + len(fix)] = fix
    with open(path, "r+b") as f:
        f.seek(0)
        f.write(new)
        f.flush()
        os.fsync(f.fileno())
    after = open(path, "rb").read()
    state2, info2, _, _ = classify(after)
    if state2 == "patched" and info2["offset"] == off:
        print(f"[+] 补丁成功 @ {hex(off)}（{_label(info)}）")
        print(f"    before: {before}")
        print(f"    after : {sha(path)}")
    else:
        print("[!] 写入后验证失败，尝试自动回滚")
        shutil.copy2(bak, path)
        sys.exit(3)


def restore(path):
    bak = path + BAK_EXT
    if not os.path.exists(bak):
        print("[!] 无备份，无法还原")
        sys.exit(2)
    shutil.copy2(bak, path)
    print(f"[+] 已从 {bak} 还原")
    print(f"    sha256: {sha(path)}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(1)
    path, action = sys.argv[1], sys.argv[2]
    if not os.path.isfile(path):
        print(f"[!] 文件不存在: {path}")
        sys.exit(2)
    {"check": check, "patch": patch, "restore": restore}[action](path)
