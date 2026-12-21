#!/usr/bin/env python3
"""Extract and decompile a .NET single-file bundle (default: DemsV6.exe).

Examples:
    python decompile_demsv6.py
    python decompile_demsv6.py --force
    python decompile_demsv6.py --build
    python decompile_demsv6.py other_app.exe -o other_app_src --build
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
TOOL_DIR = SCRIPT_DIR / ".decompile_tools"
TYPE_NAMES = {1: "assembly", 2: "native", 3: "deps.json", 4: "runtimeconfig.json", 5: "symbols"}


@dataclass
class Entry:
    index: int
    offset: int
    size: int
    compressed_size: int
    file_type: int
    path: str


@dataclass
class Bundle:
    header_offset: int
    major: int
    minor: int
    bundle_id: str
    entries: list[Entry]


def u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def read_7bit_string(data: bytes, pos: int) -> tuple[bytes, int]:
    length = 0
    shift = 0
    for _ in range(5):
        if pos >= len(data):
            raise ValueError("truncated string length")
        b = data[pos]
        pos += 1
        length |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    else:
        raise ValueError("bad 7-bit string length")
    if length > 65536 or pos + length > len(data):
        raise ValueError("string out of range")
    return data[pos:pos + length], pos + length


def pe_overlay_start(data: bytes) -> int:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe_off = u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise ValueError("missing PE signature")
    section_count = u16(data, pe_off + 6)
    optional_size = u16(data, pe_off + 20)
    section_table = pe_off + 24 + optional_size
    end = 0
    for i in range(section_count):
        sec = section_table + i * 40
        raw_size = u32(data, sec + 16)
        raw_ptr = u32(data, sec + 20)
        end = max(end, raw_ptr + raw_size)
    if end <= 0 or end > len(data):
        raise ValueError("bad PE section table")
    return end


def valid_relative_path(path: str) -> bool:
    if not path or "\x00" in path or any(ord(c) < 32 for c in path):
        return False
    norm = path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return False
    parts = norm.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def try_bundle_at(data: bytes, header_offset: int, extra_size: int) -> Bundle | None:
    if header_offset + 12 > len(data):
        return None
    major, minor, count = struct.unpack_from("<III", data, header_offset)
    if not (1 <= major <= 20 and 0 <= minor <= 9 and 0 < count <= 200000):
        return None
    pos = header_offset + 12
    try:
        bundle_id_raw, pos = read_7bit_string(data, pos)
        bundle_id = bundle_id_raw.decode("ascii")
    except (ValueError, UnicodeDecodeError):
        return None
    if not bundle_id or any(ord(c) < 32 or ord(c) > 126 for c in bundle_id):
        return None
    if extra_size:
        if pos + extra_size > len(data):
            return None
        if extra_size == 40:
            deps_off, deps_size, rc_off, rc_size, _flags = struct.unpack_from("<QQQQQ", data, pos)
            for off, size in ((deps_off, deps_size), (rc_off, rc_size)):
                if size and (off > header_offset or off + size > header_offset):
                    return None
        pos += extra_size

    entries: list[Entry] = []
    seen: set[str] = set()
    for i in range(count):
        if pos + 25 > len(data):
            return None
        off, size, comp = struct.unpack_from("<QQQ", data, pos)
        pos += 24
        file_type = data[pos]
        pos += 1
        if file_type not in TYPE_NAMES:
            return None
        try:
            rel_raw, pos = read_7bit_string(data, pos)
            rel = rel_raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        if not valid_relative_path(rel):
            return None
        rel = rel.replace("\\", "/")
        key = rel.lower()
        if key in seen:
            return None
        seen.add(key)
        stored = comp if comp else size
        if off + stored > header_offset:
            return None
        entries.append(Entry(i, off, size, comp, file_type, rel))

    # A valid manifest for this format ends exactly at EOF.
    if pos != len(data):
        return None
    return Bundle(header_offset, major, minor, bundle_id, entries)


def find_bundle(data: bytes) -> Bundle:
    overlay = pe_overlay_start(data)
    pattern = re.compile(rb"[\x01-\x14]\x00\x00\x00[\x00-\x09]\x00\x00\x00")
    for match in pattern.finditer(data, overlay):
        for extra_size in (40, 32, 0):
            bundle = try_bundle_at(data, match.start(), extra_size)
            if bundle:
                return bundle
    raise ValueError("could not locate a valid .NET single-file bundle header")


def extract_bundle(data: bytes, bundle: Bundle, outdir: Path) -> list[list[object]]:
    rows: list[list[object]] = []
    for entry in bundle.entries:
        dest = outdir.joinpath(*entry.path.split("/"))
        dest.parent.mkdir(parents=True, exist_ok=True)
        if entry.compressed_size:
            dec = zlib.decompressobj(-15)
            raw = dec.decompress(data[entry.offset:entry.offset + entry.compressed_size]) + dec.flush()
            if len(raw) != entry.size or not dec.eof or dec.unused_data:
                raise ValueError(f"bad compressed entry {entry.index}: {entry.path}")
        else:
            raw = data[entry.offset:entry.offset + entry.size]
        dest.write_bytes(raw)
        rows.append([
            entry.index,
            TYPE_NAMES.get(entry.file_type, str(entry.file_type)),
            entry.path,
            hex(entry.offset),
            entry.size,
            entry.compressed_size,
            len(raw),
            hashlib.sha256(raw).hexdigest(),
        ])
    return rows


def download(url: str, dest: Path, label: str) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 decompile-script"})
    started = time.time()
    done = 0
    next_report = 0
    with urllib.request.urlopen(req, timeout=120) as response, open(dest, "wb") as out:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
            done += len(chunk)
            if done >= next_report:
                print(f"  {label}: {done / (1024 * 1024):.0f} MB ({time.time() - started:.0f}s)", flush=True)
                next_report += 50 * 1024 * 1024


def get_ilspycmd(dotnet_exe: str | None = None) -> Path:
    exe = TOOL_DIR / "ilspycmd.exe"
    if exe.exists():
        return exe
    print("Downloading ilspycmd...", flush=True)
    index_url = "https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/index.json"
    import json
    req = urllib.request.Request(index_url, headers={"User-Agent": "decompile-script"})
    versions = json.load(urllib.request.urlopen(req, timeout=60))["versions"]
    stable = [v for v in versions if "-" not in v]
    version = (stable or versions)[-1]
    pkg = TOOL_DIR / f"ilspycmd.win-x64.{version}.nupkg"
    if not pkg.exists():
        url = f"https://api.nuget.org/v3-flatcontainer/ilspycmd.win-x64/{version}/ilspycmd.win-x64.{version}.nupkg"
        download(url, pkg, "ilspycmd")
    with zipfile.ZipFile(pkg) as archive:
        member = "tools/any/win-x64/ilspycmd.exe"
        TOOL_DIR.mkdir(parents=True, exist_ok=True)
        with archive.open(member) as src, open(exe, "wb") as dst:
            shutil.copyfileobj(src, dst)
    print(f"Using ilspycmd {version}", flush=True)
    return exe


def sdk_available(dotnet: str) -> bool:
    try:
        proc = subprocess.run([dotnet, "--list-sdks"], capture_output=True, text=True, timeout=30)
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        return False


def download_dotnet_sdk() -> str:
    import json
    metadata_url = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/8.0/releases.json"
    req = urllib.request.Request(metadata_url, headers={"User-Agent": "decompile-script"})
    metadata = json.load(urllib.request.urlopen(req, timeout=60))
    sdk = metadata["releases"][0]["sdk"]
    file_info = next(f for f in sdk["files"] if f.get("rid") == "win-x64" and f["name"].endswith(".zip"))
    zip_path = TOOL_DIR / "downloads" / file_info["name"]
    if not zip_path.exists():
        print(f"Downloading .NET SDK {sdk['version']} (needed only for --build)...", flush=True)
        download(file_info["url"], zip_path, "dotnet-sdk")
    sdk_dir = TOOL_DIR / "dotnet8"
    if not (sdk_dir / "dotnet.exe").exists():
        print("Extracting .NET SDK...", flush=True)
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(sdk_dir)
    return str(sdk_dir / "dotnet.exe")


def find_dotnet(explicit: str | None) -> str:
    if explicit:
        if not sdk_available(explicit):
            raise RuntimeError(f"--dotnet does not have a usable SDK: {explicit}")
        return explicit
    candidates: list[str] = []
    if os.environ.get("DEMS_DOTNET"):
        candidates.append(os.environ["DEMS_DOTNET"])
    cache = TOOL_DIR / "dotnet_path.txt"
    if cache.exists():
        candidates.append(cache.read_text(encoding="utf-8").strip())
    candidates.append(str(TOOL_DIR / "dotnet8" / "dotnet.exe"))
    which = shutil.which("dotnet")
    if which:
        candidates.append(which)
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        candidates.append(str(Path(program_files) / "dotnet" / "dotnet.exe"))
    for candidate in candidates:
        if candidate and Path(candidate).exists() and sdk_available(candidate):
            return candidate
    downloaded = download_dotnet_sdk()
    if sdk_available(downloaded):
        cache.write_text(downloaded, encoding="utf-8")
        return downloaded
    raise RuntimeError("downloaded .NET SDK is not usable")


def find_in_tree(root: Path, name: str) -> Path | None:
    direct = root / name
    if direct.exists():
        return direct
    matches = sorted(root.rglob(name))
    return matches[0] if matches else None


def remove_generated_regex_attributes(cs_files: list[Path]) -> int:
    generated = False
    for path in cs_files:
        try:
            if "System.Text.RegularExpressions.Generated" in path.read_text(encoding="utf-8", errors="replace"):
                generated = True
                break
        except OSError:
            pass
    if not generated:
        return 0
    removed = 0
    for path in cs_files:
        if path.name.endswith((".g.cs", ".g.i.cs")):
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        kept = [line for line in lines if not line.lstrip().startswith("[GeneratedRegex")]
        if len(kept) != len(lines):
            path.write_text("".join(kept), encoding="utf-8", newline="")
            removed += len(lines) - len(kept)
    return removed


def add_native_asset(csproj: str, proj_dir: Path, extracted: Path, rel: str, link: str | None = None) -> tuple[str, bool]:
    src = extracted.joinpath(*rel.split("/"))
    if not src.exists():
        return csproj, False
    dst = proj_dir / "libs" / Path(rel.replace("\\", "/"))
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    link = link or rel.replace("/", "\\")
    include = "libs\\" + rel.replace("/", "\\")
    item = f'    <None Include="{include}" Link="{link}" CopyToOutputDirectory="PreserveNewest" />'
    if f'Include="{include}"' not in csproj:
        csproj = csproj.replace("</Project>", f"  <ItemGroup>\n{item}\n  </ItemGroup>\n</Project>")
    return csproj, True


def patch_project(proj_dir: Path, extracted: Path, logs: list[str]) -> int:
    cs_files = sorted(proj_dir.rglob("*.cs"))
    removed_regex = remove_generated_regex_attributes(cs_files)
    if removed_regex:
        logs.append(f"Removed {removed_regex} generated-regex attributes left on non-partial methods by ILSpy")

    csproj_path = proj_dir / "DemsV6.csproj"
    if not csproj_path.exists():
        projects = sorted(proj_dir.glob("*.csproj"))
        if not projects:
            raise RuntimeError("ILSpy did not create a .csproj")
        csproj_path = projects[0]
    csproj = csproj_path.read_text(encoding="utf-8")

    if "<LangVersion>14.0</LangVersion>" in csproj:
        csproj = csproj.replace("<LangVersion>14.0</LangVersion>", "<LangVersion>12.0</LangVersion>")
        logs.append("Set LangVersion from 14.0 to 12.0 for .NET 8 SDK")
    if "<Nullable>" not in csproj and re.search(r"\b\w+\?\s+\w+", "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in cs_files)):
        csproj = re.sub(r"(<TargetFramework>[^<]+</TargetFramework>)", r"\1\n    <Nullable>enable</Nullable>", csproj, count=1)
        logs.append("Enabled nullable annotations to match the decompiled source")
    if "<OutputType>" not in csproj and ("<UseWPF>True</UseWPF>" in csproj or "<UseWindowsForms>True</UseWindowsForms>" in csproj):
        csproj = re.sub(r"(<AssemblyName>[^<]+</AssemblyName>)", r"\1\n    <OutputType>WinExe</OutputType>", csproj, count=1)
        logs.append("Set OutputType to WinExe")

    libs: dict[str, Path] = {}
    hint_re = re.compile(r"<HintPath>([^<]+)</HintPath>")

    def replace_hint(match: re.Match[str]) -> str:
        original = match.group(1).strip()
        name = Path(original.replace("\\", "/")).name
        if name not in libs:
            src = find_in_tree(extracted, name)
            if not src:
                return match.group(0)
            libs[name] = src
        dst = proj_dir / "libs" / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if not dst.exists():
            shutil.copy2(libs[name], dst)
        return f"<HintPath>libs\\{name}</HintPath>"

    csproj = hint_re.sub(replace_hint, csproj)
    if libs:
        logs.append(f"Copied {len(libs)} managed reference DLL(s) into {proj_dir / 'libs'}")

    native_copied = 0
    for rel, link in (
        ("DemsDumper.dll", "DemsDumper.dll"),
        ("WebView2Loader.dll", "WebView2Loader.dll"),
        ("runtimes/win-x64/native/WebView2Loader.dll", "runtimes\\win-x64\\native\\WebView2Loader.dll"),
    ):
        csproj, added = add_native_asset(csproj, proj_dir, extracted, rel, link)
        native_copied += int(added)
    if native_copied:
        logs.append(f"Linked {native_copied} native runtime asset(s) to copy into the build output")

    csproj_path.write_text(csproj, encoding="utf-8", newline="")
    return removed_regex


def prepare_owned_dir(path: Path, marker: Path, force: bool) -> None:
    if path.exists() and any(path.iterdir()):
        if not (marker.exists() or force):
            raise RuntimeError(f"{path} exists and was not created by this script; pass --force to replace it")
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("generated by decompile_demsv6.py\n", encoding="utf-8")


def build_project(dotnet: str, csproj: Path, build_root: Path) -> Path:
    build_dir = build_root / "Release"
    env = os.environ.copy()
    env["DOTNET_ROOT"] = str(Path(dotnet).resolve().parent)
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    env["DOTNET_NOLOGO"] = "1"
    env["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"] = "1"
    env["MSBUILDDISABLENODEREUSE"] = "1"
    cmd = [dotnet, "build", str(csproj), "-c", "Release", "-o", str(build_dir), "-clp:ErrorsOnly", "-v:q"]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.stdout.strip():
        print(proc.stdout.rstrip())
    if proc.stderr.strip():
        print(proc.stderr.rstrip(), file=sys.stderr)
    if proc.returncode != 0:
        raise RuntimeError("dotnet build failed")
    return build_dir


def pick_assemblies(bundle: Bundle, stem: str) -> list[str]:
    assemblies = [e.path for e in bundle.entries if e.file_type == 1 and e.path.lower().endswith(".dll")]
    exact = [p for p in assemblies if Path(p).name.lower() == (stem + ".dll").lower()]
    if exact:
        return [min(exact, key=len)]
    framework_prefixes = (
        "system.", "microsoft.", "mscorlib", "netstandard", "windowsbase", "presentation",
        "uiautomation", "accessibility", "directwrite", "reachframework",
    )
    candidates = [
        p for p in assemblies
        if "/" not in p and not Path(p).name.lower().startswith(framework_prefixes)
        and not p.lower().endswith(".resources.dll")
    ]
    if candidates:
        return [min(candidates, key=lambda p: len(Path(p).name))]
    raise RuntimeError("could not identify a managed application assembly in the bundle")


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract and decompile a .NET single-file bundle into a compilable C# project.")
    parser.add_argument("input", nargs="?", default="DemsV6.exe", help="input .exe (default: DemsV6.exe)")
    parser.add_argument("-o", "--output-dir", help="source/output folder (default: <name>_decompiled)")
    parser.add_argument("--extract-dir", help="bundle extraction folder (default: <name>_extracted)")
    parser.add_argument("--build", action="store_true", help="also compile the decompiled project (downloads .NET 8 SDK if needed)")
    parser.add_argument("--dotnet", help="path to an existing dotnet.exe with an SDK (used with --build)")
    parser.add_argument("--force", action="store_true", help="replace existing output folders even if not created by this script")
    args = parser.parse_args()

    inp = Path(args.input).expanduser()
    if not inp.is_absolute():
        cwd_candidate = Path.cwd() / inp
        script_candidate = SCRIPT_DIR / inp
        inp = cwd_candidate if cwd_candidate.exists() else script_candidate
    inp = inp.resolve()
    if not inp.is_file():
        print(f"error: input not found: {inp}", file=sys.stderr)
        return 1

    stem = inp.stem
    output_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else SCRIPT_DIR / f"{stem}_decompiled"
    extract_dir = Path(args.extract_dir).expanduser().resolve() if args.extract_dir else SCRIPT_DIR / f"{stem}_extracted"
    project_dir = output_dir / stem
    build_root = output_dir / "build"

    extract_marker = extract_dir / ".decompile_generated"
    project_marker = output_dir / f".decompile_generated_{stem}_project"
    build_marker = build_root / ".decompile_generated"

    try:
        data = inp.read_bytes()
        print(f"Input: {inp} ({len(data):,} bytes)")
        print(f"SHA-256: {hashlib.sha256(data).hexdigest()}")
        bundle = find_bundle(data)
        print(f"Bundle: format {bundle.major}.{bundle.minor}, {len(bundle.entries)} entries at offset {bundle.header_offset:#x}")

        prepare_owned_dir(extract_dir, extract_marker, args.force)
        rows = extract_bundle(data, bundle, extract_dir)
        print(f"Extracted to: {extract_dir}")

        output_dir.mkdir(parents=True, exist_ok=True)
        manifest = output_dir / "bundle_manifest.csv"
        with open(manifest, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(["index", "type", "path", "bundle_offset", "size", "compressed_size", "extracted_size", "sha256"])
            writer.writerows(rows)
        print(f"Manifest: {manifest}")

        assemblies = pick_assemblies(bundle, stem)
        ilspy = get_ilspycmd()
        prepare_owned_dir(project_dir, project_marker, args.force)
        for assembly in assemblies:
            dll = extract_dir.joinpath(*assembly.split("/"))
            print(f"Decompiling {assembly} -> {project_dir}")
            cmd = [str(ilspy), "-p", "-o", str(project_dir), "-r", str(extract_dir), str(dll)]
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
            if proc.stdout.strip():
                print(proc.stdout.rstrip())
            if proc.returncode != 0:
                if proc.stderr.strip():
                    print(proc.stderr.rstrip(), file=sys.stderr)
                raise RuntimeError(f"ILSpy failed on {assembly}")

        logs: list[str] = []
        patch_project(project_dir, extract_dir, logs)
        for line in logs:
            print(f"Patched: {line}")

        if args.build:
            dotnet = find_dotnet(args.dotnet)
            prepare_owned_dir(build_root, build_marker, args.force)
            csproj = next(iter(sorted(project_dir.glob("*.csproj"))))
            build_dir = build_project(dotnet, csproj, build_root)
            print(f"Built: {build_dir}")
            for item in sorted(build_dir.iterdir()):
                print(f"  {item.name:36} {item.stat().st_size:>12,} bytes")
        else:
            print("Skipped build (pass --build to compile).")

        print("Done.")
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
