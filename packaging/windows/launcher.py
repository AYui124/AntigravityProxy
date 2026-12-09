import sys
from multiprocessing import freeze_support

if __name__ == "__main__":
    freeze_support()
    # Alembic executes migration sources directly from the private bundle.
    sys.dont_write_bytecode = True
    from antigravity_proxy.cli import main

    raise SystemExit(main())
