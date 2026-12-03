"""
Compiles Protocol Buffer (.proto) definitions for both the Backend and Agent.
"""
import sys
import subprocess
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
PROTOS_DIR = ROOT_DIR / "protos"
BACKEND_GEN = ROOT_DIR / "backend" / "app" / "grpc_gen"
AGENT_GEN = ROOT_DIR / "agent" / "grpc_gen"

def compile_for_target(target_dir: Path):
    target_dir.mkdir(parents=True, exist_ok=True)
    init_file = target_dir / "__init__.py"
    if not init_file.exists():
        init_file.write_text("# Auto-generated gRPC package\n", encoding="utf-8")

    proto_files = list(PROTOS_DIR.glob("*.proto"))
    if not proto_files:
        print(f"[-] No .proto files found in {PROTOS_DIR}")
        return False

    cmd = [
        sys.executable,
        "-m",
        "grpc_tools.protoc",
        f"-I{PROTOS_DIR}",
        f"--python_out={target_dir}",
        f"--grpc_python_out={target_dir}",
    ] + [str(p) for p in proto_files]

    print(f"[*] Compiling protos for target: {target_dir}")
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(f"[!] Compilation failed:\n{res.stderr}")
        return False

    # Fix grpc import issue where generated _grpc.py files import `import xxx_pb2 as xxx__pb2`
    # instead of package-relative imports when used inside Python modules.
    for py_file in target_dir.glob("*_pb2_grpc.py"):
        content = py_file.read_text(encoding="utf-8")
        # Replace `import sentinel_pb2 as sentinel__pb2` with relative import or fallback
        modified = content
        for proto in proto_files:
            stem = proto.stem
            old_import = f"import {stem}_pb2 as {stem}__pb2"
            new_import = (
                f"try:\n"
                f"    from . import {stem}_pb2 as {stem}__pb2\n"
                f"except ImportError:\n"
                f"    import {stem}_pb2 as {stem}__pb2"
            )
            modified = modified.replace(old_import, new_import)
        py_file.write_text(modified, encoding="utf-8")

    print(f"[+] Successfully compiled to: {target_dir}")
    return True

def main():
    print(f"[*] Starting Proto compilation from {PROTOS_DIR}")
    ok1 = compile_for_target(BACKEND_GEN)
    ok2 = compile_for_target(AGENT_GEN)
    if ok1 and ok2:
        print("[+] All proto files successfully compiled for backend and agent.")
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
