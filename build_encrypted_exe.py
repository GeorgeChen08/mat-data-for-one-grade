#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build an encrypted single-file Windows executable.

The build has two stages:

1. PyArmor obfuscates/encrypts the entry script and the local modules it uses.
2. PyInstaller packs the obfuscated code and Python dependencies into one exe.

Typical usage (from this folder):

    python build_encrypted_exe.py
    python build_encrypted_exe.py mat_data_single.py --name MatDataExtractor
    python build_encrypted_exe.py --console
    python build_encrypted_exe.py --self-test

The default entry is ``mat_data_single.py`` in the current folder.  The output
is written to ``dist_encrypted/<name>.exe``.

Security note
-------------
This protects source code from casual extraction: PyArmor encrypts the Python
bytecode and PyInstaller puts it into a single executable.  Any key needed to
run an offline executable must also be present on the client, so this cannot
provide absolute protection against a determined reverse engineer.

PyArmor's trial license cannot use ``--mix-str`` or some advanced modes.  For
commercial distribution, use a licensed PyArmor and pass extra options with
``--pyarmor-option``.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Sequence


DEFAULT_ENTRY = "mat_data_single.py"
DEFAULT_OUTPUT_DIR = "dist_encrypted"
DEFAULT_BUILD_DIR = Path("build") / "encrypted_exe"

PYARMOR_MIN = (9, 0)
PYINSTALLER_MIN = (6, 0)


class BuildError(RuntimeError):
    """A controlled build failure with a user-facing message."""


@dataclass
class BuildResult:
    exe: Path
    manifest: Path
    log: Path
    source_sha256: str
    exe_sha256: str
    exe_size: int
    plaintext_hits: list[dict[str, str]]


def _parse_version(value: str) -> tuple[int, int]:
    """Return the leading major/minor numbers from a version string."""
    match = re.match(r"\s*(\d+)\.(\d+)", value)
    if not match:
        return (0, 0)
    return (int(match.group(1)), int(match.group(2)))


def _distribution_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def ensure_dependencies(install: bool, log: Callable[[str], None]) -> None:
    """Check PyArmor/PyInstaller and optionally install missing packages."""
    required = [
        ("pyarmor", "pyarmor", PYARMOR_MIN),
        ("PyInstaller", "pyinstaller", PYINSTALLER_MIN),
    ]
    missing: list[tuple[str, str, tuple[int, int]]] = []

    for module_name, dist_name, minimum in required:
        version = _distribution_version(dist_name)
        if importlib.util.find_spec(module_name) is None or version is None:
            missing.append((module_name, dist_name, minimum))
            continue
        if _parse_version(version) < minimum:
            missing.append((module_name, dist_name, minimum))

    if missing and install:
        specs = [f"{dist_name}>={minimum[0]}.{minimum[1]}" for _, dist_name, minimum in missing]
        log(f"[deps] 安装缺失依赖: {', '.join(specs)}")
        _run(
            [sys.executable, "-m", "pip", "install", *specs],
            cwd=Path.cwd(),
            env=os.environ.copy(),
            log=log,
        )
        missing = []
        for module_name, dist_name, minimum in required:
            version = _distribution_version(dist_name)
            if importlib.util.find_spec(module_name) is None or version is None:
                missing.append((module_name, dist_name, minimum))
            elif _parse_version(version) < minimum:
                missing.append((module_name, dist_name, minimum))

    if missing:
        details = ", ".join(
            f"{dist_name}>={minimum[0]}.{minimum[1]}"
            for _, dist_name, minimum in missing
        )
        raise BuildError(
            "缺少打包依赖，请先安装：\n"
            f"  {sys.executable} -m pip install {details}\n"
            "也可以给本脚本加 --install-deps 自动安装。"
        )


def _run(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    log: Callable[[str], None],
    timeout: float | None = None,
) -> None:
    """Run a child process, stream its output, and raise on failure."""
    printable = subprocess.list2cmdline([str(item) for item in cmd])
    log(f"$ {printable}")

    recent: deque[str] = deque(maxlen=80)
    process = subprocess.Popen(
        [str(item) for item in cmd],
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    assert process.stdout is not None

    try:
        for raw_line in process.stdout:
            line = raw_line.rstrip("\r\n")
            recent.append(line)
            log(line)
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        process.kill()
        process.wait()
        raise BuildError(f"命令执行超时（{timeout} 秒）: {printable}") from exc
    finally:
        process.stdout.close()

    if code != 0:
        tail = "\n".join(recent)
        raise BuildError(
            f"命令执行失败（退出码 {code}）:\n{printable}\n"
            f"--- 最后输出 ---\n{tail}"
        )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_name(name: str) -> str:
    name = name.strip()
    if name.lower().endswith(".exe"):
        name = name[:-4]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise BuildError(
            "输出名称只能包含英文字母、数字、点、下划线和连字符，"
            f"且不能以符号开头: {name!r}"
        )
    return name


def _resolve_entry(entry_arg: str | None, source_dir: Path) -> Path:
    source_dir = source_dir.expanduser().resolve()
    if entry_arg is None:
        entry = source_dir / DEFAULT_ENTRY
    else:
        candidate = Path(entry_arg).expanduser()
        if candidate.is_dir():
            entry = candidate / DEFAULT_ENTRY
        elif candidate.is_absolute():
            entry = candidate
        else:
            entry = source_dir / candidate

    entry = entry.resolve()
    if not entry.is_file():
        raise BuildError(f"找不到入口脚本: {entry}")
    if entry.suffix.lower() != ".py":
        raise BuildError(f"入口脚本必须是 .py 文件: {entry}")
    return entry


def _source_literals(source_text: str) -> list[str]:
    """Pick long string constants as fingerprints for the plaintext scan."""
    literals: list[str] = []
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        tree = None

    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                value = node.value
                if len(value) >= 16 and "\n" not in value and value not in literals:
                    literals.append(value)

    # Fallback for a syntax error or an unusual source: long non-import lines.
    if not literals:
        for raw_line in source_text.splitlines():
            line = raw_line.strip()
            if len(line) < 24:
                continue
            if line.startswith(("#", "import ", "from ", "def ", "class ", "@")):
                continue
            if line not in literals:
                literals.append(line)

    literals.sort(key=len, reverse=True)
    return literals[:12]


def _scan_plaintext(exe_bytes: bytes, source_text: str) -> tuple[list[str], list[dict[str, str]]]:
    """Look for source string constants leaked into the final executable."""
    checked = _source_literals(source_text)
    hits: list[dict[str, str]] = []
    for literal in checked:
        for encoding in ("utf-8", "utf-16le"):
            if literal.encode(encoding) in exe_bytes:
                hits.append({"encoding": encoding, "text": literal[:160]})
                break
    return checked, hits


def _check_pe(exe: Path) -> None:
    data = exe.read_bytes()
    if len(data) < 256 or data[:2] != b"MZ":
        raise BuildError(f"生成的文件不是有效的 Windows PE 文件: {exe}")
    pe_offset = int.from_bytes(data[0x3C:0x40], "little")
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise BuildError(f"生成的文件缺少 PE 头: {exe}")


def _auto_collect_all(entry: Path, explicit: Iterable[str]) -> list[str]:
    names: list[str] = []
    for name in explicit:
        name = name.strip()
        if name and name not in names:
            names.append(name)

    try:
        source = entry.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        source = entry.read_text(encoding="utf-8-sig")

    if re.search(r"(?m)^\s*(?:import|from)\b[^\n]*\bmoldflow\b", source) and "moldflow" not in names:
        names.append("moldflow")
    return names


def _find_built_exe(work_dir: Path, name: str) -> Path:
    expected = work_dir / "dist" / f"{name}.exe"
    if expected.is_file():
        return expected

    for parent in (work_dir / "dist", work_dir):
        if not parent.is_dir():
            continue
        candidates = sorted(parent.glob("*.exe"))
        if len(candidates) == 1:
            return candidates[0]
        preferred = [item for item in candidates if item.stem.lower() == name.lower()]
        if preferred:
            return preferred[0]

    raise BuildError(
        f"打包命令已结束，但没有找到 exe。请检查工作目录: {work_dir / 'dist'}"
    )


def build(
    entry: Path,
    *,
    name: str,
    output_dir: Path,
    build_root: Path,
    console: bool = False,
    collect_all: Iterable[str] = (),
    hidden_imports: Iterable[str] = (),
    pyarmor_options: Iterable[str] = (),
    icon: Path | None = None,
    runtime_tmpdir: str | None = None,
    keep_work: bool = False,
    log: Callable[[str], None] = print,
) -> BuildResult:
    """Build one encrypted exe and return details about the produced file."""
    entry = entry.expanduser().resolve()
    name = _validate_name(name)
    output_dir = output_dir.expanduser().resolve()
    build_root = build_root.expanduser().resolve()
    work_dir = build_root / f"{name}.work"
    output_exe = output_dir / f"{name}.exe"

    if not entry.is_file():
        raise BuildError(f"找不到入口脚本: {entry}")
    if icon is not None:
        icon = icon.expanduser().resolve()
        if not icon.is_file():
            raise BuildError(f"找不到图标文件: {icon}")
        if icon.suffix.lower() != ".ico":
            raise BuildError(f"图标必须是 .ico 文件: {icon}")

    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / f"{name}.build.log"
    build_started = time.time()

    if work_dir.exists():
        log(f"[clean] 清理旧构建目录: {work_dir}")
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "pyinstaller_cache").mkdir(parents=True, exist_ok=True)

    log_file = log_path.open("w", encoding="utf-8")

    def write_log(message: str) -> None:
        log(message)
        log_file.write(message + "\n")
        log_file.flush()

    try:
        write_log("=" * 72)
        write_log("PyArmor 加密单文件 exe 构建")
        write_log(f"入口: {entry}")
        write_log(f"输出: {output_exe}")
        write_log(f"窗口模式: {'控制台' if console else '无控制台'}")
        write_log(f"解压目录: {runtime_tmpdir or '系统临时目录'}")
        write_log(f"PyArmor: {_distribution_version('pyarmor')}")
        write_log(f"PyInstaller: {_distribution_version('pyinstaller')}")
        write_log("=" * 72)

        pyi_options: list[str] = [
            "--console" if console else "--noconsole",
            "--name",
            name,
        ]
        for package in _auto_collect_all(entry, collect_all):
            pyi_options.extend(["--collect-all", package])
        for module in hidden_imports:
            if module.strip():
                pyi_options.extend(["--hidden-import", module.strip()])
        if icon is not None:
            pyi_options.extend(["--icon", str(icon)])
        if runtime_tmpdir:
            # Relative values are resolved against the current working directory
            # by PyInstaller's bootloader.  "." therefore means "extract next to
            # the working directory", which avoids a broken/restricted %TEMP%.
            pyi_options.extend(["--runtime-tmpdir", runtime_tmpdir])

        # PyArmor reads this local setting (written under work_dir/.pyarmor)
        # and forwards the options to both PyInstaller analysis and packing.
        config_value = "json::" + json.dumps(pyi_options, ensure_ascii=False)
        # ConfigParser uses % for interpolation.  Escape it in the value.
        config_value = config_value.replace("%", "%%")

        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONHASHSEED"] = "0"
        env["PYINSTALLER_CONFIG_DIR"] = str(work_dir / "pyinstaller_cache")

        pyarmor_cmd = [sys.executable, "-m", "pyarmor.cli"]
        write_log("\n[1/3] 配置 PyInstaller 参数 ...")
        _run(
            [*pyarmor_cmd, "cfg", f"pack:pyi_options={config_value}"],
            cwd=work_dir,
            env=env,
            log=write_log,
        )

        write_log("\n[2/3] PyArmor 加密并调用 PyInstaller 打包 ...")
        gen_cmd = [*pyarmor_cmd, "gen", "--pack", "onefile"]
        gen_cmd.extend(pyarmor_options)
        gen_cmd.append(str(entry))
        _run(gen_cmd, cwd=work_dir, env=env, log=write_log)

        built_exe = _find_built_exe(work_dir, name)
        shutil.copy2(built_exe, output_exe)
        _check_pe(output_exe)

        write_log("\n[3/3] 校验生成文件 ...")
        source_bytes = entry.read_bytes()
        try:
            source_text = source_bytes.decode("utf-8-sig")
        except UnicodeDecodeError:
            source_text = source_bytes.decode("latin-1")
        exe_bytes = output_exe.read_bytes()
        checked, hits = _scan_plaintext(exe_bytes, source_text)
        if hits:
            preview = "; ".join(item["text"][:60] for item in hits[:3])
            raise BuildError(
                "安全检查失败：exe 中仍能找到源码字符串，"
                f"共 {len(hits)} 处（例如: {preview}）。"
            )

        source_hash = _sha256(entry)
        exe_hash = _sha256(output_exe)
        manifest = {
            "entry": str(entry),
            "name": name,
            "exe": str(output_exe),
            "source_sha256": source_hash,
            "exe_sha256": exe_hash,
            "exe_size": output_exe.stat().st_size,
            "built_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "windowed": not console,
            "collect_all": _auto_collect_all(entry, collect_all),
            "hidden_imports": [item for item in hidden_imports if item.strip()],
            "pyarmor_options": [item for item in pyarmor_options if item.strip()],
            "runtime_tmpdir": runtime_tmpdir,
            "pyarmor_version": _distribution_version("pyarmor"),
            "pyinstaller_version": _distribution_version("pyinstaller"),
            "plaintext_scan": {
                "checked_literals": len(checked),
                "hits": hits,
            },
            "build_seconds": round(time.time() - build_started, 1),
        }
        manifest_path = output_dir / f"{name}.build.json"
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

        write_log(f"源码字面量检查: {len(checked)} 项，明文泄漏 {len(hits)} 项")
        write_log(f"exe SHA-256: {exe_hash}")
        write_log(f"exe 大小: {output_exe.stat().st_size / (1024 * 1024):.1f} MiB")
        write_log(f"清单文件: {manifest_path}")
        write_log(f"构建日志: {log_path}")
        write_log(f"[OK] 已生成: {output_exe}")

        return BuildResult(
            exe=output_exe,
            manifest=manifest_path,
            log=log_path,
            source_sha256=source_hash,
            exe_sha256=exe_hash,
            exe_size=output_exe.stat().st_size,
            plaintext_hits=hits,
        )
    finally:
        log_file.close()
        if not keep_work:
            shutil.rmtree(work_dir, ignore_errors=True)
            # Only remove the conventional, now-empty build root.  Never try
            # to remove a directory the caller may have supplied for another
            # purpose.
            if build_root.name == "encrypted_exe":
                try:
                    build_root.rmdir()
                except OSError:
                    pass


def self_test(log: Callable[[str], None] = print) -> None:
    """Build and run a tiny encrypted exe to verify the whole toolchain."""
    ensure_dependencies(False, log)
    sentinel = "SELFTEST-" + secrets.token_hex(8)
    temp_root = Path(tempfile.mkdtemp(prefix="pyarmor-encrypted-selftest-"))
    project = temp_root / "project"
    project.mkdir()
    entry = project / "selftest_app.py"
    entry.write_text(
        "def main():\n"
        f'    print("{sentinel}")\n'
        "\n"
        'if __name__ == "__main__":\n'
        "    main()\n",
        encoding="utf-8",
    )

    log("=" * 72)
    log("PyArmor 加密链路自检")
    log(f"临时目录: {temp_root}")
    log("=" * 72)
    try:
        result = build(
            entry,
            name="selftest_app",
            output_dir=temp_root / "out",
            build_root=temp_root / "work",
            console=True,
            collect_all=[],
            runtime_tmpdir=".",
            keep_work=True,
            log=log,
        )

        run_env = os.environ.copy()
        run_env["PYTHONUTF8"] = "1"
        completed = subprocess.run(
            [str(result.exe)],
            cwd=str(temp_root),
            env=run_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=180,
        )
        if completed.returncode != 0:
            raise BuildError(
                f"自检 exe 运行失败（退出码 {completed.returncode}）\n"
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
            )
        if sentinel not in completed.stdout:
            raise BuildError(
                "自检 exe 没有输出预期标记。\n"
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
            )
        if sentinel.encode("utf-8") in result.exe.read_bytes():
            raise BuildError("自检失败：exe 中仍能找到明文标记。")

        log("")
        log("[PASS] 加密 exe 已成功运行，输出正确，且 exe 中无明文标记。")
    except subprocess.TimeoutExpired as exc:
        raise BuildError(f"自检 exe 运行超时: {exc}") from exc
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="用 PyArmor + PyInstaller 生成加密的单文件 Windows exe。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例:\n"
            "  python build_encrypted_exe.py\n"
            "  python build_encrypted_exe.py mat_data_single.py --console\n"
            "  python build_encrypted_exe.py . --name MatDataExtractor\n"
            "  python build_encrypted_exe.py --self-test\n"
        ),
    )
    parser.add_argument(
        "entry",
        nargs="?",
        help=f"入口 .py 文件或包含 {DEFAULT_ENTRY} 的目录（默认当前目录）",
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=Path("."),
        help="入口文件所在目录（默认当前目录）",
    )
    parser.add_argument("--name", help="输出 exe 名称，默认取入口文件名")
    parser.add_argument(
        "--output-dir",
        type=Path,
        help=f"exe 输出目录（默认 ./{DEFAULT_OUTPUT_DIR}）",
    )
    parser.add_argument(
        "--build-root",
        type=Path,
        help="临时构建目录（默认 ./build/encrypted_exe）",
    )
    parser.add_argument("--icon", type=Path, help="可选 .ico 图标")
    parser.add_argument(
        "--runtime-tmpdir",
        metavar="PATH",
        help=(
            "指定单文件 exe 的解压目录；相对路径基于启动时的工作目录。"
            " 用 '.' 可绕开受限或不可写的 %%TEMP%%"
        ),
    )
    parser.add_argument(
        "--console",
        action="store_true",
        help="保留控制台窗口，便于查看错误（默认无控制台）",
    )
    parser.add_argument(
        "--collect-all",
        action="append",
        default=[],
        metavar="PACKAGE",
        help="让 PyInstaller 收集整个包的数据/子模块，可重复指定",
    )
    parser.add_argument(
        "--hidden-import",
        action="append",
        default=[],
        metavar="MODULE",
        help="补充隐藏导入模块，可重复指定",
    )
    parser.add_argument(
        "--pyarmor-option",
        action="append",
        default=[],
        metavar="OPTION",
        help="原样传给 pyarmor gen 的额外选项，可重复指定",
    )
    parser.add_argument(
        "--keep-work",
        action="store_true",
        help="保留 build/encrypted_exe 下的中间文件",
    )
    parser.add_argument(
        "--install-deps",
        action="store_true",
        help="缺少 PyArmor/PyInstaller 时自动 pip 安装",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="构建并运行一个临时样例，验证加密打包链路",
    )
    parser.add_argument("--version", action="version", version="%(prog)s 1.0.0")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if os.name != "nt":
            raise BuildError("此脚本只能在 Windows 上生成 .exe。")
        ensure_dependencies(args.install_deps, print)
        if args.self_test:
            self_test()
            return 0

        entry = _resolve_entry(args.entry, args.source_dir)
        source_dir = entry.parent
        name = _validate_name(args.name or entry.stem)
        output_dir = (args.output_dir or source_dir / DEFAULT_OUTPUT_DIR).expanduser().resolve()
        build_root = (args.build_root or source_dir / DEFAULT_BUILD_DIR).expanduser().resolve()

        build(
            entry,
            name=name,
            output_dir=output_dir,
            build_root=build_root,
            console=args.console,
            collect_all=args.collect_all,
            hidden_imports=args.hidden_import,
            pyarmor_options=args.pyarmor_option,
            icon=args.icon,
            runtime_tmpdir=args.runtime_tmpdir,
            keep_work=args.keep_work,
        )
        return 0
    except BuildError as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[ERROR] 用户取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
