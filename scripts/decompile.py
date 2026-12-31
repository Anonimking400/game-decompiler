#!/usr/bin/env python3
"""Deteksi engine, unduh tool yang diperlukan saja, lalu dekompilasi."""
import hashlib, json, os, re, shutil, subprocess, sys, urllib.request, zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

GAME, OUT = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
TOOLS = Path("tools").resolve()
report = []

def run(cmd, timeout=3600):
    print("+", *map(str, cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, timeout=timeout)

def fetch(url):
    headers = {"User-Agent": "decompiler"}
    if url.startswith("https://api.github.com/"):
        if os.environ.get("GH_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120)

def release(repo, pattern=None):
    """Rilis terbaru yang umurnya minimal 14 hari (menghindari rilis yang belum teruji)."""
    limit = datetime.now(timezone.utc) - timedelta(days=14)
    for r in json.load(fetch(f"https://api.github.com/repos/{repo}/releases?per_page=30")):
        if r["draft"] or datetime.fromisoformat(r["published_at"].replace("Z", "+00:00")) > limit:
            continue
        if pattern is None:
            return r["zipball_url"], None
        for a in r["assets"]:
            if re.search(pattern, a["name"]):
                return a["browser_download_url"], a.get("digest")
    raise RuntimeError(f"Tidak ada rilis yang cocok: {repo}")

def download(name, repo, pattern=None):
    url, digest = release(repo, pattern)
    TOOLS.mkdir(exist_ok=True)
    file = TOOLS / (name + ".download")
    with fetch(url) as src, open(file, "wb") as dst:
        shutil.copyfileobj(src, dst)
    if digest:
        with open(file, "rb") as f:
            if "sha256:" + hashlib.file_digest(f, "sha256").hexdigest() != digest:
                raise RuntimeError(f"Checksum salah: {name}")
    if zipfile.is_zipfile(file) and not url.endswith(".jar"):
        dest = TOOLS / name
        run(["unzip", "-qo", file, "-d", dest])
        return dest
    return file

def executable(folder, pattern):
    path = next((p for p in folder.rglob(pattern) if p.is_file()), None)
    if path is None:
        raise RuntimeError(f"{pattern} tidak ada di paket tool")
    path.chmod(0o755)
    return path

def protected(path):
    """Berhenti pada file yang dilindungi/di-pack. Alat ini tidak membongkar DRM."""
    with open(path, "rb") as f:
        head = f.read(4096)
    return head[:2] == b"MZ" and any(s in head for s in (b".vmp0", b".themida", b".bind\0", b"UPX0", b".denuvo"))

def ilspy(dlls):
    tool = TOOLS / "ilspy/ilspycmd"
    if not tool.exists():
        run(["dotnet", "tool", "install", "ilspycmd", "--version", "9.1.0.7988",
             "--tool-path", tool.parent])
    for d in dlls:
        job(d.name, lambda d=d: run([tool, "-p", "-r", d.parent,
                                     "-o", OUT / "dotnet" / out_name(d), d]))

def job(label, func):
    try:
        func()
        report.append(f"OK    {label}")
    except Exception as e:
        report.append(f"GAGAL {label}: {e}")

def magic(p):
    with open(p, "rb") as f:
        return f.read(20)

def godot_pack(p):
    """PCK terpisah diawali GDPC; PCK tertanam di .exe diakhiri GDPC."""
    if p.suffix.lower() == ".pck":
        return magic(p)[:4] == b"GDPC"
    if p.suffix.lower() != ".exe" or p.stat().st_size < 4:
        return False
    with open(p, "rb") as f:
        f.seek(-4, os.SEEK_END)
        return f.read() == b"GDPC"

FRAMEWORK = re.compile(r"^(mscorlib|netstandard|System|Microsoft|Mono|Unity|UnityEngine|WindowsBase|"
                       r"PresentationCore|PresentationFramework)(\..*)?\.dll$", re.I)

def managed(p):
    """True jika file PE berisi kode .NET (punya header CLR). Ghidra tidak cocok untuk ini."""
    try:
        with open(p, "rb") as f:
            if f.read(2) != b"MZ":
                return False
            f.seek(0x3C)
            pe = int.from_bytes(f.read(4), "little")
            f.seek(pe)
            if f.read(4) != b"PE\0\0":
                return False
            optional = pe + 24
            f.seek(optional)
            plus = f.read(2) == b"\x0b\x02"  # PE32+
            f.seek(optional + (112 if plus else 96) + 14 * 8)
            return int.from_bytes(f.read(4), "little") != 0
    except OSError:
        return False

def out_name(p):
    """Nama keluaran unik, agar file bernama sama di folder berbeda tidak saling timpa."""
    rel = p.relative_to(GAME) if p.is_relative_to(GAME) else p.relative_to(OUT)
    short = hashlib.sha1(str(rel).encode(errors="replace")).hexdigest()[:6]
    return f"{p.stem}_{short}"

def unpack_discs():
    """Bongkar ISO, BIN/CUE (PS1), dan arsip di dalam arsip (satu tingkat)."""
    items = [p for p in GAME.rglob("*") if p.is_file() and not p.is_symlink()]
    for p in items:
        ext, dest = p.suffix.lower(), p.parent / (p.name + "_isi")
        if ext == ".rar" and re.search(r"\.part0*([2-9]|[1-9]\d+)\.rar$", p.name, re.I):
            continue  # lanjutan arsip multi-bagian, dibaca lewat part1
        if ext in (".iso", ".zip", ".7z", ".rar"):
            # -p kosong: arsip berpassword langsung gagal, tidak menunggu input
            job(f"Ekstrak {p.name}", lambda: run(["7z", "x", "-y", "-p", f"-o{dest}", p]))
        elif ext == ".cue":
            def cue():
                bins = re.findall(r'FILE\s+"([^"]+)"', p.read_text(errors="ignore"))
                run(["sudo", "apt-get", "update", "-qq"])
                run(["sudo", "apt-get", "install", "-y", "-qq", "bchunk"])
                dest.mkdir(exist_ok=True)
                run(["bchunk", p.parent / Path(bins[0]).name, p, dest / "track"])
                for iso in dest.glob("*.iso"):
                    run(["7z", "x", "-y", f"-o{dest / iso.stem}", iso])
            job(f"Ekstrak {p.name}", cue)

def scan(files):
    """Catat semua file beserta jenisnya; kembalikan executable konsol."""
    signs = [(b"MZ", "Windows PE"), (b"\x7fELF", "ELF"), (b"PS-X EXE", "PS1 EXE"),
             (b"~PSP", "PSP terenkripsi"), (b"SCE\0", "PS3 SELF terenkripsi"),
             (b"\x7fPKG", "Paket PS3/PSP terenkripsi"), (b"\x7fCNT", "Paket PS4 terenkripsi"),
             (b"GDPC", "Godot PCK")]
    rows, consoles = [], []
    for p in files:
        head = magic(p)
        kind = next((n for s, n in signs if head.startswith(s)), p.suffix.lower() or "?")
        rows.append(f"{kind}\t{p.stat().st_size}\t{p.relative_to(GAME)}")
        mips = kind == "ELF" and head[18:20] == b"\x08\x00"  # PS2/PSP
        if mips or kind == "PS1 EXE":
            consoles.append(p)
        if "terenkripsi" in kind:
            report.append(f"LEWAT {p.name}: {kind} (tidak didekripsi)")
    (OUT / "scan.txt").write_text("\n".join(rows) + "\n", errors="replace")
    return consoles

def ghidra_input(p):
    """PS1 EXE perlu dilepas header-nya dan diberi alamat muat."""
    if magic(p).startswith(b"PS-X EXE"):
        data = p.read_bytes()
        word = lambda o: int.from_bytes(data[o:o + 4], "little")
        raw = TOOLS / (p.name + ".raw")
        raw.write_bytes(data[0x800:])
        return raw, ["-processor", "MIPS:LE:32:default", "-loader", "BinaryLoader",
                     "-loader-baseAddr", hex(word(0x18))], [hex(word(0x10))]
    return p, [], []

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    unpack_discs()
    files = [p for p in GAME.rglob("*") if p.is_file() and not p.is_symlink()]
    locked = [p.name for p in files if p.suffix.lower() in (".exe", ".dll") and protected(p)]
    if locked:
        message = f"File terlindungi/di-pack, dihentikan: {locked}"
        (OUT / "laporan.txt").write_text(message + "\n", errors="replace")
        sys.exit(message)

    consoles = scan(files)
    if os.environ.get("SCAN_ONLY") == "true":
        (OUT / "laporan.txt").write_text("Hanya scan. Lihat scan.txt\n")
        return
    by = lambda *ext: [p for p in files if p.suffix.lower() in ext]
    found = False

    # Unity Mono / .NET
    dlls = [p for p in by(".dll") if p.name.startswith("Assembly-")]
    if not dlls:
        dlls = [d for p in files if p.name.endswith(".runtimeconfig.json")
                for d in [p.with_name(p.name.removesuffix(".runtimeconfig.json") + ".dll")]
                if d.is_file()]
    if not dlls:  # game .NET/XNA yang tidak memakai nama Assembly-*
        dlls = [p for p in by(".dll", ".exe") if not FRAMEWORK.match(p.name) and managed(p)]
    if dlls:
        found = True
        job("ILSpy", lambda: ilspy(dlls))

    # Unity IL2CPP
    if any(p.name == "global-metadata.dat" for p in files):
        found = True
        def il2cpp():
            tool = download("cpp2il", "SamboyCoding/Cpp2IL", r"-Linux$")
            tool.chmod(0o755)
            meta = next(p for p in files if p.name == "global-metadata.dat")
            root = meta.parents[3]  # <root>/<X>_Data/il2cpp_data/Metadata
            run([tool, f"--game-path={root}", "--output-as", "dll_il_recovery",
                 "--output-to", OUT / "il2cpp"])
            ilspy(list((OUT / "il2cpp").rglob("Assembly-*.dll")))
        job("Unity IL2CPP", il2cpp)

    # Godot
    packs = [p for p in by(".pck", ".exe") if godot_pack(p)]
    if packs:
        found = True
        def godot():
            exe = executable(download("gdre", "GDRETools/gdsdecomp", r"linux\.zip$"), "gdre_tools*x86_64")
            for p in packs:
                run([exe, "--headless", f"--recover={p}", f"--output={OUT / 'godot' / out_name(p)}"])
        job("Godot", godot)

    # Java
    if by(".jar"):
        found = True
        def java():
            jar = download("vineflower", "Vineflower/vineflower", r"^vineflower-[\d.]+\.jar$")
            for p in by(".jar"):
                job(p.name, lambda p=p: run(["java", "-jar", jar, p, OUT / "java" / out_name(p)]))
        job("Siapkan Vineflower", java)

    # Ren'Py
    if by(".rpa", ".rpyc"):
        found = True
        def renpy():
            run([sys.executable, "-m", "pip", "install", "-q", "unrpa==2.3.0"])
            work = OUT / "renpy"
            work.mkdir(exist_ok=True)
            for p in by(".rpa"):
                run([sys.executable, "-m", "unrpa", "-mp", work / out_name(p), p])
            for p in by(".rpyc"):
                t = work / "loose" / p.relative_to(GAME)
                t.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(p, t)
            script = next(download("unrpyc", "CensoredUsername/unrpyc").rglob("unrpyc.py"))
            run([sys.executable, script, work])
        job("Ren'Py", renpy)

    # GameMaker
    data = [p for p in files if p.name.lower() in ("data.win", "game.unx")]
    if data:
        found = True
        def gamemaker():
            exe = executable(download("utmt", "UnderminersTeam/UndertaleModTool",
                             r"CLI.*(Ubuntu|Linux).*\.zip$"), "UndertaleModCli")
            for i, p in enumerate(data):
                run([exe, "dump", p, "-o", OUT / f"gamemaker{i}", "-c", "UMT_DUMP_ALL", "-s"])
        job("GameMaker", gamemaker)

    # Android
    if by(".apk"):
        found = True
        def android():
            jadx = executable(download("jadx", "skylot/jadx", r"^jadx-[\d.]+\.zip$"), "jadx")
            for p in by(".apk"):
                job(p.name, lambda p=p: run([jadx, "-d", OUT / "android" / out_name(p), p]))
        job("Android", android)

    # Native (C++, Unreal, dll.)
    if os.environ.get("NATIVE") == "true" or consoles or not found:
        def native():
            ghidra = download("ghidra", "NationalSecurityAgency/ghidra", r"_PUBLIC_.*\.zip$")
            headless = executable(ghidra, "analyzeHeadless")
            for p in headless.parent.parent.rglob("*"):
                if p.is_file() and (p.suffix == ".sh" or "/os/linux" in str(p)):
                    p.chmod(0o755)
            skip = re.compile(r"unity|mono|steam|d3d|msvc|vcruntime|crash|unins|redist", re.I)
            targets = sorted((p for p in files
                              if (p.suffix.lower() in (".exe", ".dll") or ".so" in p.suffixes
                                  or magic(p)[:4] == b"\x7fELF") and not skip.search(p.name)
                              and not FRAMEWORK.match(p.name) and not managed(p)
                              # .exe dengan .pck senama = mesin Godot, bukan kode game
                              and not (p.suffix.lower() == ".exe" and p.with_suffix(".pck") in packs)),
                             key=lambda p: -p.stat().st_size)[:3]
            targets = consoles[:5] or targets
            if not targets:
                raise RuntimeError("Tidak ada binary untuk dianalisis")
            (OUT / "native").mkdir(exist_ok=True)
            (TOOLS / "proj").mkdir(exist_ok=True)
            for p in targets:
                def one(p=p):
                    src, options, entry = ghidra_input(p)
                    safe = TOOLS / "input" / re.sub(r"[^A-Za-z0-9._-]", "_", src.name)
                    safe.parent.mkdir(exist_ok=True)
                    shutil.copy(src, safe)
                    src = safe
                    result = OUT / "native" / (out_name(p) + ".c")
                    run([headless, TOOLS / "proj", "p", "-import", src, *options,
                    "-overwrite", "-scriptPath", Path(__file__).parent.resolve(),
                    "-postScript", "ExportC.java", result, *entry,
                    "-analysisTimeoutPerFile", "3600"], timeout=7200)
                    # analyzeHeadless bisa keluar 0 walau skrip gagal
                    if not result.is_file() or result.stat().st_size == 0:
                        raise RuntimeError("Ghidra tidak menghasilkan pseudo-C")
                job(p.name, one)
        job("Ghidra", native)

    text = "\n".join(report)
    (OUT / "laporan.txt").write_text(text + "\n")
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", errors="replace") as f:
            f.write(f"## Hasil dekompilasi\n```\n{text or 'Tidak ada catatan'}\n```\n")
    sys.exit(1 if any(line.startswith("GAGAL") for line in report) else 0)

main()
