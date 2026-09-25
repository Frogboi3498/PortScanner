# Port Scanner

Scan a server you own, find every open port, and open the web pages on them in one click.
For Mac, iPhone, iPad and Windows.

**Website:** https://YOUR-USERNAME.github.io/YOUR-REPO/

## What's in this repository

| Folder | What it is |
|---|---|
| `mac-ios/` | The Xcode project for Mac, iPhone and iPad (Swift and SwiftUI) |
| `windows/` | The Windows version (a PowerShell app, nothing to install) |
| `tools/` | `LaunchTestSites.swift` starts about 40 test web servers on your Mac to scan |
| `docs/` | The website (GitHub Pages serves this folder) |

## Run it

- **Mac:** open `mac-ios/PortScanner.xcodeproj` in Xcode and press Cmd+R.
- **iPhone / iPad:** same project. Pick a device or simulator. For a real device, choose your Team under Signing & Capabilities.
- **Windows:** open the `windows` folder and double-click `Run Port Scanner.bat`.

## Features

- Fast TCP port scan with presets, speed options and a Stop button
- Loads the web page on every open port (http and https) with a preview
- Service names for common ports, filter, "web pages only", copy list, CSV export
- Mac only: SSH lookup of the ports the server is really listening on, and passwords kept in the Keychain if you choose
- Recent connections menu
- Setup helpers that give the right install commands for Linux, macOS or Windows servers:
  Minecraft (Crafty Controller and playit.gg) and Tailscale

## Publish the website with GitHub Pages

1. Create a new repository on GitHub and upload everything in this folder.
2. Open `docs/index.html` and change the line `var REPO = "YOUR-USERNAME/YOUR-REPO";` to your own
   username and repository name. That points every button at your repository.
3. In the repository go to **Settings > Pages**.
4. Under **Build and deployment**, set **Source** to **Deploy from a branch**, choose the `main` branch and the `/docs` folder, then **Save**.
5. After a minute the site is live at `https://YOUR-USERNAME.github.io/YOUR-REPO/`.

Then edit the "Website" link at the top of this README with the same address.

## Responsible use

Only scan servers you own or have permission to test.

This project is not affiliated with Mojang, Crafty Controller, playit.gg or Tailscale.
