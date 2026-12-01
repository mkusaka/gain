cask "gain" do
  # Source of truth: mkusaka/gain packaging/homebrew/gain.rb. Its release.yml fills in version and
  # each sha256 (the line after its url) and pushes this file to the tap; edits made in the tap are overwritten.
  version "0.5.0"

  name "gain"
  desc "Run gh with a GitHub App installation token from a passphrase-locked agent"
  homepage "https://github.com/mkusaka/gain"

  depends_on formula: "gh"

  # Upgrades leave the agent running (unlocked, on the old binary) instead of stopping it; it
  # switches to the new binary at the next login or `gain agent install`.
  # The vault (~/.local/share/gain) is deliberately kept: it is the only copy of the App keys.
  on_macos do
    url "https://github.com/mkusaka/gain/releases/download/v#{version}/gain-#{version}-darwin-universal.tar.gz"
    sha256 "dd9ed9662e8d2c4d8c1d6c737bfac28a2f1fb50ad7716276757744d9a724aab3"

    app "Gain.app"
    binary "#{appdir}/Gain.app/Contents/Helpers/gain"

    uninstall quit: "com.github.mkusaka.gain"

    # Zap removes the LaunchAgent.
    zap launchctl: "com.github.mkusaka.gain.agent",
        trash:     [
          "~/Library/LaunchAgents/com.github.mkusaka.gain.agent.plist",
          "~/Library/Logs/gain-agent.log",
          "~/Library/Preferences/com.github.mkusaka.gain.plist",
        ]

    caveats <<~EOS
      Start the agent now and at every login, then choose a passphrase the first time.
      After that, open Gain.app: it lives in the menu bar and asks for the passphrase at login.
        gain agent install
        gain agent unlock
      First time: add your GitHub App (https://github.com/mkusaka/gain#setup):
        gain setup --client-id ID --private-key-path FILE
      Upgrades keep the running agent; it moves to the new binary at the next login
      (or run `gain agent install` and unlock from Gain.app). `gain agent status` shows its version.
      Uninstall with `brew uninstall --zap gain` to also remove the LaunchAgent.
    EOS
  end

  # Static binaries for Linux and WSL (README "Linux and WSL").
  on_linux do
    on_intel do
      url "https://github.com/mkusaka/gain/releases/download/v#{version}/gain-#{version}-linux-x86_64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_arm do
      url "https://github.com/mkusaka/gain/releases/download/v#{version}/gain-#{version}-linux-aarch64.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end

    binary "gain"

    # Zap removes the systemd user unit; run `gain agent uninstall` first to stop the agent.
    zap trash: "~/.config/systemd/user/gain-agent.service"

    caveats <<~EOS
      Start the agent now and at every login, then unlock it once per login (WSL: needs systemd):
        gain agent install
        gain agent unlock
      First time: add your GitHub App (https://github.com/mkusaka/gain#setup):
        gain setup --client-id ID --private-key-path FILE
    EOS
  end
end
