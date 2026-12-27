# Development

Run mimamori from source, test a change and make a release. Back to the [README](../README.md).

## Layout

| Path | Contains |
|---|---|
| `app.py` | The server: pages, history, alerts, status checks, APIs |
| `agent.py` | The agent, and the encrypted protocol that the server imports from it |
| `templates/`, `static/` | The pages |
| `tests/` | The tests |
| `Dockerfile`, `Dockerfile.agent` | The two images, `mimamori` and `mimamori-agent` |

## Set up

The images use Python 3.15. For local work, 3.13 or newer is enough:

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/pip install --require-hashes -r requirements-dev.txt
git fetch --tags      # the tests also run the agent of every release
```

## Test

```bash
.venv/bin/ruff check .
.venv/bin/pytest
```

The tests need no network and no drives: each one starts a server with a temporary data folder. The same checks run on GitHub for every pull request and every push to `main` and `beta`, together with a build of both images (`.github/workflows/test.yml`).

**Agent compatibility:** every newer server has to work with every older agent. `tests/test_agent.py` takes `agent.py` from each stable version tag and lets it report to the current server, and `tests/test_protocol.py` holds a recorded message. If one of them fails, change the server, not the test.

## Run the server

```bash
ADMIN_USER=dev ADMIN_PASSWORD=choose-a-password BEHIND_PROXY=false \
  .venv/bin/python -c 'import app, pathlib; c = app.load_config(); c.data_dir = pathlib.Path("data"); app.create_app(c).run(port=8000)'
```

Open <http://localhost:8000>. The browser keeps the login over plain HTTP only for `localhost`. The history is kept in `data/`, which git ignores. Started like this, the background jobs do not run: no scheduled checks, offline alerts or weekly report. For those, use the image:

```bash
docker build -t mimamori:dev .
docker run --rm -p 127.0.0.1:8000:8000 -v mimamori-dev:/data \
  -e ADMIN_USER=dev -e ADMIN_PASSWORD=choose-a-password -e BEHIND_PROXY=false mimamori:dev
```

## Python packages

The `.in` files name the packages, the `.txt` files pin the exact versions with their hashes. After a change to an `.in` file, write the `.txt` files again; add `--upgrade` to `pip-compile` to also move to newer versions:

```bash
docker run --rm -v "$PWD":/src -w /src -e OWNER="$(id -u):$(id -g)" python:3.15-slim sh -c '
  pip install -q pip-tools
  for name in requirements requirements-agent requirements-dev; do
    pip-compile -q --generate-hashes --no-emit-index-url --strip-extras --output-file=$name.txt $name.in
    chown "$OWNER" $name.txt
  done'
```

`requirements-dev.txt` comes last, because it follows the versions in `requirements.txt`. Dependabot proposes updates every week.

## Release

1. Push the change to `beta`. This publishes the image tag `beta`.
2. Tag it `vX.Y.Z-beta.N` and push the tag, for a pre-release with fixed image tags.
3. When it works, bring `main` to the same commit, tag it `vX.Y.Z` and push both. This publishes `latest`, the version and the major version, and creates the release page.

`.github/workflows/publish.yml` builds the images, scans them with Trivy and creates the release page only if the scan passes. It does not wait for the tests: check that they are green before you tag.
