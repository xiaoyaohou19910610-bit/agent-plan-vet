from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    readme = root / "README.md"
    print(readme.read_text()[:500])


if __name__ == "__main__":
    main()

