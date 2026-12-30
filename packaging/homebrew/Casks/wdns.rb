cask "wdns" do
  version "0.1.0,43"
  sha256 "152f33b337a8a4713399f755e94a43a1cd6d661373a2066a0314e0d5426a5de8"

  url "https://github.com/0xCUB3/wDNS/releases/download/v#{version.csv.first}-#{version.csv.second}/wDNS-#{version.csv.first}-#{version.csv.second}.dmg"
  name "wDNS"
  desc "Block ads and trackers in every app through DNS"
  homepage "https://github.com/0xCUB3/wDNS"

  livecheck do
    url :url
    regex(/^v?(\d+(?:\.\d+)+)-(\d+)$/i)
    strategy :github_latest do |json, regex|
      match = json["tag_name"]&.match(regex)
      next if match.blank?

      "#{match[1]},#{match[2]}"
    end
  end

  depends_on macos: :sonoma

  app "wDNS.app"

  # Homebrew runs uninstall scripts on upgrade too (it skips only :signal),
  # so removing the network extension is left to zap, which runs only on an
  # explicit `brew uninstall --zap`. Homebrew can't deactivate a system
  # extension itself; the app does it with --uninstall.
  uninstall quit: "skula.wDNS"

  zap script: {
        executable:   "#{appdir}/wDNS.app/Contents/MacOS/wDNS",
        args:         ["--uninstall"],
        must_succeed: false,
      },
      trash:  [
        "~/Library/Application Scripts/skula.wDNS",
        "~/Library/Containers/skula.wDNS",
        "~/Library/Group Containers/DNP7DGUB7B.group.skula.wDNS",
        "~/Library/Preferences/skula.wDNS.plist",
      ]

  caveats <<~EOS
    Open wDNS and turn it on, then allow it in
      System Settings > General > Login Items & Extensions > Network Extensions.

    Homebrew can't skip the system approval prompts.

    To remove wDNS completely, use `brew uninstall --zap wdns`, which also
    removes the network extension. A plain `brew uninstall` leaves it in place;
    remove it first in wDNS: Settings > Status > Remove the network extension…
  EOS
end
