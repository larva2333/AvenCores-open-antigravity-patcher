#!/usr/bin/env python3
"""交互式补丁工具 —— 双击运行，菜单操作（对标社区 Open AG Patcher）。

自动探测 Antigravity 的 language_server.exe，显示菜单：
  1 打补丁 / 2 还原 / 3 查状态 / 0 退出
"""
import os, sys

# 内嵌自研补丁核心（与 my_patch.py 同一套逻辑，打包时无需外部文件）
import re, shutil, hashlib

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
    if i + 4 > len(b):
        return None
    rex = b[i]
    if (rex & 0xF8) != 0x48 or not (rex & 0x08):
        return None
    if b[i + 1] != 0x8B:
        return None
    modrm = b[i + 2]
    mod = modrm >> 6
    reg = ((modrm >> 3) & 7) | (8 if rex & 4 else 0)
    if (modrm & 7) != 4 or mod not in (1, 2) or b[i + 3] != 0x24:
        return None
    if reg in (4, 12):
        return None
    if mod == 1:
        if i + 5 > len(b):
            return None
        return i + 5, reg, int.from_bytes(b[i + 4:i + 5], "little", signed=True)
    if i + 8 > len(b):
        return None
    return i + 8, reg, int.from_bytes(b[i + 4:i + 8], "little", signed=True)


def _parse_store_base(b, i, base, reg):
    if i + 4 > len(b):
        return None
    rex = b[i]
    if (rex & 0xF8) != 0x48 or not (rex & 0x08):
        return None
    if rex & 1:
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
    if not pairs:
        return False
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
        if data[jmp_off] == 0x74:
            jmp_len = 2
            rel = int.from_bytes(data[jmp_off + 1:jmp_off + 2], "little", signed=True)
        elif data[jmp_off:jmp_off + 2] == b"\x0f\x84":
            if jmp_off + 6 > len(data):
                continue
            jmp_len = 6
            rel = int.from_bytes(data[jmp_off + 2:jmp_off + 6], "little", signed=True)
        else:
            continue
        j2 = jmp_off + jmp_len
        pairs, end = _parse_pairs(data, j2, base)
        if not _valid_pairs(pairs):
            continue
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
    unpatched = find_unpatched_gates(data)
    patched = find_patched_gates(data)
    if len(unpatched) == 1 and not patched:
        return "unpatched", unpatched[0], unpatched, patched
    if len(patched) == 1 and not unpatched:
        return "patched", patched[0], unpatched, patched
    return "unknown", None, unpatched, patched


def detect_target():
    """自动探测已安装的 language_server.exe。"""
    roots = []
    la = os.environ.get("LOCALAPPDATA", "")
    if la:
        roots += [
            os.path.join(la, "Programs", "antigravity", "resources", "bin", "language_server.exe"),
            os.path.join(la, "Programs", "Antigravity IDE", "resources", "app", "out", "main.js"),
        ]
    for pf in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
        v = os.environ.get(pf, "")
        if v:
            roots.append(os.path.join(v, "Antigravity", "resources", "bin", "language_server.exe"))
    for p in roots:
        if os.path.isfile(p):
            return p
    return ""


def app_version(target):
    """从同级 app.asar 读版本号。"""
    try:
        asar = os.path.join(os.path.dirname(os.path.dirname(target)), "app.asar")
        if not os.path.isfile(asar):
            return ""
        import struct, json
        f = open(asar, "rb"); f.read(12)
        n = struct.unpack("<I", f.read(4))[0]
        j = json.loads(f.read(n)); hdr = 16 + n
        e = j["files"].get("package.json")
        if e and "offset" in e:
            f.seek(hdr + int(e["offset"]))
            b = f.read(e["size"]).decode("utf-8", "ignore")
            import re as _re
            m = _re.search(r'"version"\s*:\s*"([0-9.]+)"', b)
            return m.group(1) if m else ""
    except Exception:
        return ""
    return ""


def status(path):
    data = open(path, "rb").read()
    state, info, unpatched, patched = classify(data)
    if state == "unpatched" and len(unpatched) == 1:
        return state, _label(info), info["offset"]
    if state == "patched" and len(patched) == 1:
        return state, _label(info), info["offset"]
    return "unknown", "", -1


def do_patch(path):
    data = open(path, "rb").read()
    state, info, unpatched, patched = classify(data)
    if state == "patched":
        print(f"  [i] 已经打过补丁（{_label(info)} @ {hex(info['offset'])}），无需重复。")
        return
    if state != "unpatched":
        print("  [!] 签名不匹配或重复，拒绝操作（可能是未知版本）。")
        return
    off = info["offset"]
    fix = info["fix"]
    bak = path + BAK_EXT
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        print(f"  [+] 备份: {os.path.basename(bak)}")
    new = bytearray(data)
    new[off:off + len(fix)] = fix
    with open(path, "r+b") as f:
        f.seek(0); f.write(new); f.flush(); os.fsync(f.fileno())
    st2, gate2, off2 = status(path)
    if st2 == "patched" and off2 == off:
        print(f"  [+] 补丁完成 @ {hex(off)}（{_label(info)}）")
    else:
        shutil.copy2(bak, path)
        print("  [!] 验证失败，已自动从备份还原")


def do_restore(path):
    bak = path + BAK_EXT
    if not os.path.exists(bak):
        print("  [!] 没有备份，无法还原。")
        return
    shutil.copy2(bak, path)
    print(f"  [+] 已从 {os.path.basename(bak)} 还原")


def pause():
    try:
        input("\n  按回车退出...")
    except EOFError:
        pass


def main():
    print("=" * 56)
    print("  Open AG Patcher · 自研适配版 (larva2333)")
    print("  Antigravity 鉴权 gate 补丁  |  结构化自动识别")
    print("=" * 56)
    target = detect_target()
    if not target:
        print("\n  [!] 没找到 Antigravity 的 language_server.exe")
        print("      请确认已安装 Antigravity，或把本程序放到安装目录再运行。")
        pause(); return
    ver = app_version(target)
    st, gate, off = status(target)
    print(f"\n  目标: {target}")
    print(f"  版本: {ver or '未知'}    状态: {st}" + (f"  ({gate} @ {hex(off)})" if gate else ""))
    print(f"  sha256: {sha(target)[:16]}...")
    while True:
        print("\n  ---- MENU ----")
        print("  1  打补丁 (Patch)")
        print("  2  还原备份 (Restore)")
        print("  3  查看状态")
        print("  0  退出")
        try:
            c = input("\n  选择 > ").strip()
        except EOFError:
            break
        if c == "0":
            break
        elif c == "1":
            if st == "patched":
                print("  [i] 已是补丁状态。")
            else:
                do_patch(target)
                st, gate, off = status(target)
        elif c == "2":
            do_restore(target)
            st, gate, off = status(target)
        elif c == "3":
            st, gate, off = status(target)
            print(f"  状态: {st}" + (f"  ({gate} @ {hex(off)})" if gate else ""))
        else:
            print("  无效选择")
    pause()


if __name__ == "__main__":
    main()
