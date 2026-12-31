"""Run all regression tests without pytest."""
import importlib
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def discover() -> list[str]:
    """Every tests/test_*.py as an importable module name, sorted."""
    return [f"tests.{p.stem}" for p in sorted(HERE.glob("test_*.py"))]


def ignite() -> int:
    failures = 0
    ran = 0
    for modname in discover():
        try:
            mod = importlib.import_module(modname)
        except Exception:  # noqa: BLE001
            failures += 1
            print(f"  FAIL  {modname} (import error)")
            traceback.print_exc()
            continue
        fns = [getattr(mod, n) for n in dir(mod)
               if n.startswith("test_") and callable(getattr(mod, n))]
        for fn in fns:
            ran += 1
            try:
                fn()
                print(f"  PASS  {modname}.{fn.__name__}")
            except Exception:  # noqa: BLE001
                failures += 1
                print(f"  FAIL  {modname}.{fn.__name__}")
                traceback.print_exc()
    print()
    if failures:
        print(f"{failures} test(s) FAILED ({ran} ran)")
        return 1
    print(f"all {ran} regression tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(ignite())
