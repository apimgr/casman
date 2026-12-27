# Contributing

## Local setup and checks

Build and test casman with Docker and Make. Do not run the Go toolchain on the
host.

```sh
make build
make test
```

Build the documentation with MkDocs in an ephemeral Python container:

```sh
docker run --rm -v "$PWD:/app" -w /app python:3.14-alpine sh -c \
  'python -m venv /tmp/docs-venv && /tmp/docs-venv/bin/pip install -r docs/requirements.txt && /tmp/docs-venv/bin/mkdocs build --strict --site-dir /tmp/site'
```

The browser end-to-end suite is available with `./tests/e2e.sh`; the full
service lifecycle suite is `./tests/incus.sh`. See [development.md](../docs/development.md)
for the supported test tiers and their requirements.

## Branches and pull requests

Open changes against the `main` branch. Keep each pull request focused, explain
the user or operator impact, and include the commands and results for the
checks you ran. Update tests and documentation when behavior, configuration,
routes, or user-facing output changes. Call out breaking changes and security
or privacy effects.

Do not include credentials, private keys, tokens, generated build output, or
runtime data. Never add placeholder implementations, unfinished TODO behavior,
or generated-by attribution.

## Security reports

Do not report an unpatched source-code vulnerability in a public issue. Use
[GitHub private vulnerability reporting](https://github.com/apimgr/casman/security/advisories/new).
For a vulnerability in a deployed instance, follow that instance's
`/server/security` policy and reporting instructions. See
[SECURITY.md](SECURITY.md) for the supported versions and disclosure process.
