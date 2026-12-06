# gain

Run `gh` with a GitHub App installation token. macOS, and Linux including WSL (Ubuntu).

The App's private key lives only inside `gain agent`: in memory while unlocked, and on disk only encrypted with your passphrase (`~/.local/share/gain/vault`). Other commands get a 1-hour token from the agent over a user-only Unix socket; nothing ever returns the key.

## Setup

```sh
brew install --cask mkusaka/tap/gain   # or: npm install -g @mkusaka/gain
gain agent install                     # start the agent now and at every login
gain agent unlock                      # the first time chooses a passphrase; later logins ask in a dialog
gain setup --client-id Iv23liXXXXXXXXXXXXXX --private-key-path app.private-key.pem
rm app.private-key.pem                 # the vault is now the only copy
```

On Linux and WSL the cask and the npm package work too. Without either, install the static binary from the GitHub release (needs `gh`, which gain runs anyway), then continue with `gain agent install` as above:

```sh
gh release download -R mkusaka/gain -p "gain-*-linux-$(uname -m).tar.gz"
gh attestation verify gain-*-linux-*.tar.gz -R mkusaka/gain
tar -xzf gain-*-linux-*.tar.gz && install -m 0755 gain ~/.local/bin/gain && rm gain gain-*-linux-*.tar.gz
```

`gain agent install` registers a systemd user unit. On WSL that needs systemd (`[boot]` `systemd=true` in `/etc/wsl.conf`, then `wsl --shutdown`; the default on current Ubuntu images); without it run `gain agent start &` yourself.

`--client-id` is the App's Client ID (the numeric App ID also works). The installation is found automatically when there is only one; otherwise pass `--installation-id`. Grant the App only what you need; `gh pr list` needs **Issues: read**. Run `setup` again after changing permissions.

Upgrading from 0.3 (key in the Keychain): `gain agent start &`, `gain agent unlock`, `gain migrate-keychain`.

## Usage

```sh
gain pr list -R org/private-repo        # any gh command
gain api repos/org/private-repo
curl -H "Authorization: Bearer $(gain token)" https://api.github.com/...
gain token --min-ttl 30                 # a token valid for at least 30 more minutes
gain revoke                             # revoke the cached token (e.g. after a leak)
```

### Profiles (multiple Apps)

`--profile NAME` (first argument), else `$GH_APP_PROFILE`, else `default`.

```sh
gain --profile work setup --client-id Iv23liYYYYYYYYYYYYYY --private-key-path work.pem
gain --profile work pr list -R work-org/repo
gain profile list
gain profile remove work
```

### git (optional)

`gain credential` is a git credential helper for `https://github.com`. Scope it to one org:

```sh
git config --global credential.https://github.com/org.useHttpPath true
git config --global --add credential.https://github.com/org.helper ''
git config --global --add credential.https://github.com/org.helper '!gain --profile work credential'
```

### Agent skill

[`skills/gain/SKILL.md`](skills/gain/SKILL.md) tells coding agents how to use `gain`: `ln -s "$PWD/skills/gain" ~/.claude/skills/gain`.

## The agent

```sh
gain agent start | stop        # foreground; starts locked
gain agent unlock | lock       # lock forgets the key and tokens
gain agent status              # locked/unlocked and the agent's version
gain agent install | uninstall # start at login: launchd (macOS; asks for the passphrase in a dialog), systemd user unit (Linux)
gain agent reset               # forgot the passphrase: delete the vault
```

The agent logs every request but `status` with the process that sent it and that process's parents, e.g. `gain: token work from 4242 gain <- 4240 sh <- 4231 git-remote-https <- 4230 git <- 3100 zsh`. That log is the terminal for `gain agent start`, `~/Library/Logs/gain-agent.log` (launchd) or `journalctl --user -u gain-agent` (systemd), so you can see what asked for a token while the agent was unlocked.

### Gain.app

The cask also installs `Gain.app` (the CLI is inside it, `brew` links `gain` to it). It sits in the menu bar showing locked / unlocked / not running, with Unlock… and Lock, opens at login, and asks for the passphrase when it finds the agent locked; a wrong one shakes the field. It talks to the same socket as the CLI. It never creates the vault: choose the passphrase with `gain agent unlock` first. Without the app (npm), `gain agent install` has the agent ask in an `osascript` dialog instead.

Without a running, unlocked agent no command gets a token. Upgrades (`brew upgrade`, `npm update -g`) leave the running agent on the old version, still unlocked; it switches at the next login or with `gain agent install` (which asks for the passphrase in a dialog). Before uninstalling, run `gain agent uninstall` (or `brew uninstall --zap --cask gain`).

## Security

- **Protected**: the private key. Malware running as you can't copy it to mint tokens elsewhere.
- **Not protected**: while unlocked, any process running as you can ask the agent for a token (valid up to 1 hour). `gain agent lock` closes that window.
- **Out of scope**: root, SIP turned off, a keylogger, or anything that can replace the `gain` binary or the launchd plist (systemd unit on Linux).

### Linux and WSL

Linux has no hardened runtime; the same two guarantees come from elsewhere, and the agent refuses to start without them:

- **No reading its memory**: every gain process marks itself non-dumpable (`PR_SET_DUMPABLE=0`) first thing, so a same-user process can neither `ptrace` it nor read `/proc/<pid>/mem`, and a crash leaves no core dump (`RLIMIT_CORE` is also 0, soft and hard, on Linux and macOS, so `fs.suid_dumpable` or `ulimit -c` can't bring one back; `gh` children inherit it). The agent also refuses to start if it is already being traced.
- **No library injection**: the release binary is statically linked (musl), so there is no dynamic loader to honor `LD_PRELOAD`. A dynamically linked build (plain `cargo build`) refuses to run the agent.

On top of the out-of-scope list above: anything with `CAP_SYS_PTRACE`, and swap (keys in memory can be paged out). On **WSL**, the Windows side counts as root: any Windows process running as you can run `wsl.exe -u root` without a password, so WSL protects the key from Linux processes, not from malware on Windows. WSL also shuts the distribution down when idle, which stops the agent; `gain agent unlock` again after that.

Both are checked by [`scripts/security-check.sh`](scripts/security-check.sh) on Linux too (in CI and on the release binaries), and HTTPS there uses rustls on the same aws-lc-rs with the system trust store.

### Why Rust

Keeping the key "only in the agent's memory" depends on macOS refusing debuggers, which requires the hardened runtime. 0.4 ran on Bun, which needs JIT entitlements that weaken it; Node can't be protected at all. 0.5 is a native Rust binary:

- signed with the hardened runtime and **no entitlements**, and refuses to run without them;
- one ~7 MB binary, no runtime or script next to it;
- the vault key, private keys and tokens are zeroized when no longer needed.

Gain.app is signed the same way (hardened runtime, no entitlements, no App Sandbox: that would hide the socket). The passphrase you type there passes through its memory on the way to the agent, as a Swift `String` that can't be zeroized; the CLI's `gain agent unlock` and the npm dialog keep it out of any long-lived process but the agent.

Crypto comes from aws-lc-rs and RustCrypto's scrypt, HTTPS from Apple's Security.framework (on Linux, rustls on aws-lc-rs). The vault and socket protocol are unchanged from 0.4.

[`scripts/security-check.sh`](scripts/security-check.sh) proves it on a built binary: no entitlements, `lldb` can't attach to the agent, `DYLD_INSERT_LIBRARIES` is ignored, an unhardened copy refuses to start, files are 0700/0600. CI and releases run it; GitHub's runners have SIP off, so the `lldb`/`DYLD` checks run only locally.

### Distribution

One universal binary, Developer ID signed and notarized, shipped as a Homebrew **cask** inside `Gain.app` (a formula could re-sign it) and in the npm package (npm keeps the file as is), which also carries the static Linux binaries behind a `bin` script that runs the one for the platform. Archives carry a GitHub attestation (`gh attestation verify gain-*.tar.gz -R mkusaka/gain`), the npm package npm provenance. For launchd, `gain agent install` uses `/opt/homebrew/bin/gain` for the cask and a copy in `~/.local/share/gain/bin` for npm, since Node version switches delete npm installs.

## Development

```sh
cargo build --release
codesign -s - -f -o runtime target/release/gain   # the agent refuses to run without the hardened runtime
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo nextest run
scripts/security-check.sh target/release/gain     # needs SIP on; run before tagging
scripts/build-app.sh target/release/gain build && codesign -s - -f -o runtime build/Gain.app   # Gain.app
```

On Linux (`sudo apt-get install musl-tools`), build the static binary; the agent refuses a dynamically linked one:

```sh
cargo build --release --target "$(uname -m)-unknown-linux-musl"
scripts/security-check.sh target/$(uname -m)-unknown-linux-musl/release/gain
```

Release: push a `vX.Y.Z` tag; [release.yml](.github/workflows/release.yml) builds, checks, signs, notarizes and publishes to GitHub (plus static Linux binaries for x86_64 and aarch64), npm (trusted publishing) and `mkusaka/homebrew-tap` (the cask is [packaging/homebrew/gain.rb](packaging/homebrew/gain.rb); edit it here, not in the tap). `gh workflow run Release` does everything but publishing. Secrets (environment `release`): `APPLE_DEVELOPER_ID_P12_BASE64`, `APPLE_DEVELOPER_ID_P12_PASSWORD`, `APPLE_KEYCHAIN_PASSWORD`, `APPLE_APP_STORE_CONNECT_API_KEY_BASE64`, `APPLE_APP_STORE_CONNECT_ISSUER_ID`, `APPLE_APP_STORE_CONNECT_KEY_ID`, `HOMEBREW_TAP_TOKEN`.
