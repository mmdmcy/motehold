# Motehold

Private note board in channels, for a trusted local network: messages with one-click copy, image and Markdown attachments, a phone-friendly layout.

For localhost, a LAN or a VPN; not a public Internet app.
One Go program, standard library only, no cgo.


## Layout

- `main.go`, `web.go`, `pages.go`, `page.css`: The server, its routes and pages.
- `notes.go`: Channels, notes, attachments.
- `auth.go`, `password.go`, `oidc.go`: PBKDF2 password login, HTTP Basic, optional OpenID Connect.
- `store.go`: A checksummed JSON record file and a folder of files named by their SHA-256.
- `audit.go`, `status.go`: `audit-public`, and the status envelope at `/.well-known/linuxmice/component`.
- `importer.go`: One-time import from the earlier Rust version's SQLite database.
- `archive/rust/`: That Rust version, kept buildable.
- `docs/`: [Configuration and storage](docs/configuration.md), [architecture](docs/architecture.md); security notes in [docs-security.md](docs-security.md).


## Status

| Check                                 | Linux |
|---------------------------------------|-------|
| `go vet`, `go test`, `audit-public`   | Y     |

Attachments: PNG, JPEG, GIF, WebP, and Markdown with a preview.
OpenID Connect sign-in is early: keep the local password as a way back in.


## Use

```sh
go build -o motehold .
printf '%s' 'PASSWORD' | ./motehold hash-password --stdin
MOTEHOLD_PASSWORD_HASH='$pbkdf2-sha256$...' MOTEHOLD_COOKIE_SECRET=$(openssl rand -hex 32) ./motehold serve
```

It listens on `127.0.0.1:8787` and keeps `data/motehold.json` and `data/motehold.blobs/`.
`MOTEHOLD_AUTH_DISABLED=1` turns sign-in off, on loopback only; `MOTEHOLD_ALLOW_OPEN_BIND=1` with it allows another address.

| Command | Does |
|---------|------|
| `serve` | Runs the board. |
| `hash-password --stdin` | Prints a PBKDF2-SHA256 hash for `MOTEHOLD_PASSWORD_HASH`. |
| `audit-public` | Checks the repository for files that must not be public. |
| `import-sqlite --from COPY` | Imports a copy of the Rust version's database; never overwrites a store. |

Main settings: `MOTEHOLD_BIND`, `MOTEHOLD_DB`, `MOTEHOLD_PASSWORD_HASH`, `MOTEHOLD_COOKIE_SECRET`, `MOTEHOLD_USER`.
All of them, OpenID Connect and the store format: [docs/configuration.md](docs/configuration.md).


## Check

```sh
gofmt -l . && go vet ./... && go test ./...
go run . audit-public
```


## License

MIT, see [LICENSE](LICENSE).
