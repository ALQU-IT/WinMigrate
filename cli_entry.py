"""PyInstaller entry point for the console build."""

from multiprocessing import freeze_support

if __name__ == "__main__":
    freeze_support()
    from winmigrate.cli import main
    from winmigrate.util.process import use_system_dll_path

    use_system_dll_path()

    raise SystemExit(main())
