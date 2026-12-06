# OSPM Providers (`vpm`)

`vpm` delegates OS, ports, and language-tool package operations through `vaelget-ospm`, backed by upstream `vendor/rs-ospm` crates.

## Upstream Provider Matrix (16)

| Provider | Aliases | Upstream Crate | Operations | Notes |
| --- | --- | --- | --- | --- |
| `apt` | — | `vendor/rs-ospm/apt-cli` | install, remove, update, list, search, refresh | Explicit `apt-get` / `dpkg-query` / `apt-cache` |
| `pacman` | — | `vendor/rs-ospm/pacman-cli` | install, remove, update, list, search, refresh | Explicit `pacman` CLI |
| `dnf` | — | `vendor/rs-ospm/dnf-cli` | install, remove, update, list, search, refresh | Passes `-y --` before targets; `LC_ALL=C` queries |
| `yum` | — | `vendor/rs-ospm/yum-cli` | install, remove, update, list, search, refresh | Distinct from DNF (`yum update`, `yum list installed`) |
| `aur` | — | `vendor/rs-ospm/aur` | search (RPC v5), list (`pacman -Qm`), remove | Read-only search/info (`Aur::info`, `snapshot_url`); automated install/update disabled (`PKGBUILD` safety) |
| `flatpak` | — | `vendor/rs-ospm/flatpak-cli` | install, remove, update, list, search, refresh | `--user` / `--system`, `--noninteractive`, reverse-DNS app IDs |
| `winget` | — | `vendor/rs-ospm/winget-cli` | install, remove, update, list, search, refresh | `--exact --id`, `--scope user\|machine`, `--version`, `--disable-interactivity` |
| `chocolatey` | `choco` | `vendor/rs-ospm/chocolatey-cli` | install, remove, update, list, search | Chocolatey v2+ (`choco list -r` without `--local-only`) |
| `scoop` | — | `vendor/rs-ospm/scoop-cli` | install, remove, update, list, search, refresh | `--global` scope, `cmd.exe` metacharacter query guard |
| `brew` | — | `vendor/rs-ospm/brew` | install, remove, update, list, search, refresh | macOS & Linux Homebrew formulae/casks |
| `macports` | — | `vendor/rs-ospm/macports-cli` | install, remove, update, list, search, refresh | macOS `port` CLI (`install`, `uninstall`, `upgrade`, `installed`, `search --line`, `selfupdate`) |
| `ports` | `freebsd-ports` | `vendor/rs-ospm/freebsd-ports` | install, remove, list (`pkg info -ao`), search (`quicksearch`) | Explicit `<category>/<port>` builds (`make -C /usr/ports/<cat>/<port> BATCH=yes install clean`) |
| `cargo` | — | `vendor/rs-ospm/cargo-tool` | install, remove, list, search | Rust executable crates |
| `go` | — | `vendor/rs-ospm/go-tool` | install | Validated `module@version` commands |
| `dotnet` | `dotnet-tool` | `vendor/rs-ospm/dotnet-tool` | install, remove, update, list, search | `.NET` CLI tools (`dotnet tool` — `--global`, `--tool-path`, `--local`) |
| `pnpm` | — | `vendor/rs-ospm/pnpm` | install, remove, update, list | Global packages (`-g`), including `@scope/pkg` |

*(Plus reusable upstream libraries in `vendor/rs-ospm`: `aqua`, `github`, `gitlab`, `archive`, `release`, `bun`, `deno`, `npm`.)*

## Other Language Tool Installers (Candidates Beyond `cargo`, `go`, `dotnet`, `pnpm`)

Like `cargo install`, `go install`, and `dotnet tool install`, these ecosystems separate **installing standalone CLI tools** from **managing project dependencies** or **switching runtimes**:

| Ecosystem | CLI Tool Installer Command | Existing / Proposed Upstream Status | Primary Notes |
| --- | --- | --- | --- |
| **JavaScript / TS (Node)** | `npm install -g <pkg>` | `vendor/rs-ospm/npm` | Distinct from project `npm install` & runtime manager |
| **JavaScript / TS (Bun)** | `bun add -g <pkg>` / `bunx` | `vendor/rs-ospm/bun` | Scoped global binaries (`~/.bun/bin`) |
| **TypeScript / JS (Deno)** | `deno install -g <url\|pkg>` | `vendor/rs-ospm/deno` | Explicit capability flags (`--allow-*`) |
| **Python (`uv`)** | `uv tool install <pkg>` | Candidate (`uv-tool`) | Isolated per-tool venvs, replaces `pipx` cleanly, `uv tool list`/`upgrade`/`uninstall` |
| **Python (`pipx`)** | `pipx install <pkg>` | Candidate (`pipx`) | Isolated PyPI CLI app environments (`list`, `upgrade`, `uninstall`) |
| **Ruby** | `gem install <gem>` / `bundle` | Candidate (`gem-cli`) | User/system gem executables (`gem list`, `gem uninstall`, `gem search`) |
| **PHP** | `composer global require <pkg>` | Candidate (`composer-cli`) | Global vendor binaries (`composer global remove/update/show`) |
| **JVM (Java / Kotlin)** | `jbang app install <script\|coord>` | Candidate (`jbang`) | Single-command Java/Maven CLI apps (`jbang app list/uninstall`) |
| **Scala / JVM** | `cs install <app>` (Coursier) | Candidate (`coursier`) | Native/JAR CLI app channel installs (`cs list`, `cs update`, `cs uninstall`) |
| **Elixir / Erlang** | `mix escript.install hex <pkg>` | Candidate (`mix-escript`) | Builds portable BEAM escripts (`mix escript.uninstall`) |
| **Haskell** | `cabal install <pkg>` / `stack install` | Candidate (`cabal-cli`) | Symlinks/copies compiled executables into `~/.cabal/bin` |
| **Dart / Flutter** | `dart pub global activate <pkg>` | Candidate (`dart-pub`) | Global pub executables (`list`, `deactivate`) |
| **Lua** | `luarocks install <rock>` | Candidate (`luarocks`) | Supports `--local` vs system rock trees (`list`, `remove`, `search`) |
| **Perl** | `cpanm <module>` | Candidate (`cpanm`) | CLI tools & modules into `local::lib` |
| **Swift** | `mint install <repo>` | Candidate (`mint`) | SwiftPM CLI tool installer (`mint list`, `mint uninstall`) |
| **Nim** | `nimble install <pkg>` | Candidate (`nimble`) | Installs executables to `~/.nimble/bin` (`list -i`, `uninstall`) |
| **OCaml** | `opam install <pkg>` | Candidate (`opam`) | Switch-isolated CLI binaries (`opam list`, `opam remove`, `opam upgrade`) |
| **Raku** | `zef install <dist>` | Candidate (`zef`) | Installs CLI scripts from zef ecosystem (`list`, `uninstall`, `search`) |
| **Clojure** | `clj -Ttools install <lib>` | Candidate (`clojure-tools`) | Named Clojure CLI tools (`-Ttools list/remove`) |
