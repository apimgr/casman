# Installation

## Docker (Recommended)

```bash
docker run -d \
  --name casman \
  -p 172.17.0.1:64580:80 \
  -v casman-config:/config \
  -v casman-data:/data \
  ghcr.io/apimgr/casman:latest
```

## Docker Compose

```bash
curl -O https://raw.githubusercontent.com/apimgr/casman/main/docker/docker-compose.yml
docker compose up -d
```

## Binary

Download from [releases](https://github.com/apimgr/casman/releases):

```bash
# Linux AMD64
curl -LO https://github.com/apimgr/casman/releases/latest/download/casman-linux-amd64
chmod +x casman-linux-amd64
./casman-linux-amd64
```

Available platforms:

- `casman-linux-amd64`
- `casman-linux-arm64`
- `casman-darwin-amd64`
- `casman-darwin-arm64`
- `casman-freebsd-amd64`
- `casman-freebsd-arm64`
- `casman-windows-amd64.exe`
- `casman-windows-arm64.exe`

The CLI is also released as `casman-cli-{os}-{arch}` for the same supported
platforms. Optional desktop builds are published as
`casman-cli-gui-{os}-{arch}` for Linux, macOS, and Windows. These GUI binaries
are built separately with native windowing support and may require the
platform's runtime graphics loader; use the standard `casman-cli` artifact for
static, headless, or terminal use. See [CLI Reference](cli.md) for display-mode
selection and setup.

## Systemd Service

```bash
sudo ./casman --service --install
```

Installation creates and enables the service and starts it immediately. On a
On a systemd installation use `--service start`, `restart`, `stop`, or `status`
to manage it. Alpine/OpenRC installations use the same CLI commands with the
generated OpenRC service.

## Configuration

See [Configuration](configuration.md) for all options.
