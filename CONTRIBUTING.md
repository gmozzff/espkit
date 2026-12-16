# Contributing to espkit

## Development Setup

```bash
git clone https://github.com/gmozzff/espkit.git
cd espkit
pip install -e .
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Guidelines

- Keep runtime dependencies at **zero** (Python 3.9+ standard library only).
- Handle truncated or malformed firmware dumps gracefully without unhandled crashes.
- Add unit tests in `tests/` for every new chip family, NVS type, or CLI option.
