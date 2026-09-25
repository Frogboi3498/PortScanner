# Port Scanner for Windows
# Double-click "Run Port Scanner.bat" (it starts this file). Nothing to install.
# Only scan servers you own or have permission to test.

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# Accept self-signed certificates so pages on your own servers still answer.
if (-not ('TrustAll' -as [type])) {
    Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAll : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint sp, X509Certificate c, WebRequest r, int p) { return true; }
}
"@
}
[System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAll
[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.SecurityProtocolType]::Tls11 -bor [System.Net.SecurityProtocolType]::Tls

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$settingsDir = Join-Path $env:APPDATA 'PortScanner'
$settingsFile = Join-Path $settingsDir 'settings.json'

$presets = [ordered]@{
    'Web ports'       = '80,443,3000-3010,4000,5000,5173,8000-8100,8443,8888,9000-9100,9200'
    'Common services' = '21-25,53,80,110,143,443,445,465,587,993,995,1433,3000-3010,3306,3389,5000,5173,5432,5900,6379,8000-8100,8443,8888,9000-9100,11211,27017'
    '1-1,024'         = '1-1024'
    '1-10,000'        = '1-10000'
    'All ports (slow)' = '1-65535'
}

$services = @{
    21 = 'FTP'; 22 = 'SSH'; 23 = 'Telnet'; 25 = 'Mail (SMTP)'; 53 = 'DNS'; 80 = 'Web (HTTP)'; 110 = 'Mail (POP3)'
    135 = 'Windows RPC'; 139 = 'Windows file sharing'; 143 = 'Mail (IMAP)'; 443 = 'Web (HTTPS)'; 445 = 'File sharing (SMB)'
    465 = 'Mail (SMTPS)'; 587 = 'Mail (submission)'; 631 = 'Printing (CUPS)'; 993 = 'Mail (IMAPS)'; 995 = 'Mail (POP3S)'
    1433 = 'SQL Server'; 2049 = 'NFS'; 3000 = 'Dev server'; 3306 = 'MySQL'; 3389 = 'Remote Desktop'; 5173 = 'Vite dev server'
    5432 = 'PostgreSQL'; 5900 = 'Screen sharing (VNC)'; 6379 = 'Redis'; 8000 = 'Web (alt)'; 8080 = 'Web (alt)'
    8443 = 'Web (HTTPS alt)'; 9200 = 'Elasticsearch'; 11211 = 'Memcached'; 27017 = 'MongoDB'
}

# ---- remembered connections -------------------------------------------------
$settings = @{ recent = @(); range = '1-10000'; speed = 1 }
if (Test-Path $settingsFile) {
    try {
        $j = Get-Content $settingsFile -Raw | ConvertFrom-Json
        if ($j.recent) { $settings.recent = @($j.recent) }
        if ($j.range) { $settings.range = [string]$j.range }
        if ($null -ne $j.speed) { $settings.speed = [int]$j.speed }
    } catch {}
}
function Save-Settings {
    try {
        if (-not (Test-Path $settingsDir)) { New-Item -ItemType Directory -Path $settingsDir | Out-Null }
        $settings | ConvertTo-Json | Set-Content -Path $settingsFile -Encoding UTF8
    } catch {}
}

# ---- port list parsing ------------------------------------------------------
function Parse-Ports([string]$text) {
    $set = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($part in ($text -split '[,\s]+')) {
        if (-not $part) { continue }
        if ($part -notmatch '^(\d{1,5})(?:-(\d{1,5}))?$') { throw "'$part' is not a valid port range. Use a form like 1-1024, 3000." }
        $lo = [int]$Matches[1]
        if ($Matches[2]) { $hi = [int]$Matches[2] } else { $hi = $lo }
        if ($lo -lt 1 -or $hi -gt 65535 -or $lo -gt $hi) { throw "'$part' is outside 1-65535." }
        for ($p = $lo; $p -le $hi; $p++) { [void]$set.Add($p) }
    }
    if ($set.Count -eq 0) { throw 'Enter at least one port to scan.' }
    return @($set)
}

# ---- background worker (runs in its own runspace so the window stays responsive)
$worker = {
    param($hostName, $ports, $timeoutMs, $sync, $svc)
    try {
        $ip = [System.Net.Dns]::GetHostAddresses($hostName) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
        if ($null -eq $ip) { throw "Can't find '$hostName'. Check the IP address or hostname." }

        $open = New-Object System.Collections.ArrayList
        $batch = 300
        for ($i = 0; $i -lt $ports.Count; $i += $batch) {
            if ($sync.Cancel) { break }
            $end = [Math]::Min($i + $batch, $ports.Count) - 1
            $clients = New-Object System.Collections.ArrayList
            $tasks = New-Object System.Collections.ArrayList
            $portOf = New-Object System.Collections.ArrayList
            foreach ($p in $ports[$i..$end]) {
                $c = New-Object System.Net.Sockets.TcpClient
                [void]$clients.Add($c)
                [void]$portOf.Add($p)
                [void]$tasks.Add($c.ConnectAsync($ip, $p))
            }
            try { [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$tasks.ToArray(), $timeoutMs) } catch {}
            for ($k = 0; $k -lt $clients.Count; $k++) {
                if ($clients[$k].Connected) { [void]$open.Add($portOf[$k]) }
                $clients[$k].Close()
            }
            $sync.Progress = [double]([Math]::Min($i + $batch, $ports.Count)) / [double]$ports.Count
        }

        $rows = New-Object System.Collections.ArrayList
        foreach ($p in ($open | Sort-Object)) {
            if ($p -eq 443 -or $p -eq 8443 -or $p -eq 9443) { $schemes = @('https', 'http') } else { $schemes = @('http', 'https') }
            $web = $null
            foreach ($scheme in $schemes) {
                $url = "${scheme}://${hostName}:$p/"
                try {
                    $req = [System.Net.HttpWebRequest]::Create($url)
                    $req.Timeout = 4000
                    $req.ReadWriteTimeout = 4000
                    $req.UserAgent = 'PortScanner/1.0'
                    $req.KeepAlive = $false
                    $resp = $null
                    try { $resp = $req.GetResponse() } catch [System.Net.WebException] { $resp = $_.Exception.Response }
                    if ($null -ne $resp) {
                        $html = ''
                        try {
                            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
                            $buf = New-Object char[] 65536
                            $cnt = $sr.Read($buf, 0, 65536)
                            if ($cnt -gt 0) { $html = -join $buf[0..($cnt - 1)] }
                            $sr.Close()
                        } catch {}
                        $title = ''
                        if ($html -match '(?is)<title[^>]*>(.*?)</title>') { $title = ($Matches[1] -replace '\s+', ' ').Trim() }
                        if ($title.Length -gt 120) { $title = $title.Substring(0, 120) }
                        $web = [pscustomobject]@{ Url = $url; Status = [int]$resp.StatusCode; Title = $title; Server = [string]$resp.Headers['Server'] }
                        $resp.Close()
                        break
                    }
                } catch {}
            }
            $row = [pscustomobject]@{
                Port    = [int]$p
                Service = [string]$svc[[int]$p]
                Url     = $(if ($web) { $web.Url } else { $null })
                Status  = $(if ($web) { $web.Status } else { $null })
                Title   = $(if ($web) { $web.Title } else { '' })
                Server  = $(if ($web) { $web.Server } else { '' })
            }
            [void]$rows.Add($row)
        }
        $sync.Rows = $rows
    } catch {
        $sync.Error = $_.Exception.Message
    }
    $sync.Done = $true
}

# ---- window -------------------------------------------------------------------
$form = New-Object System.Windows.Forms.Form
$form.Text = 'Port Scanner'
$form.Size = New-Object System.Drawing.Size(1180, 740)
$form.MinimumSize = New-Object System.Drawing.Size(1000, 600)
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$iconPath = Join-Path $root 'PortScanner.ico'
if (Test-Path $iconPath) { $form.Icon = New-Object System.Drawing.Icon($iconPath) }

function New-Label($text, $x, $y) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text; $l.Location = New-Object System.Drawing.Point($x, $y); $l.AutoSize = $true
    $l.ForeColor = [System.Drawing.Color]::DimGray
    return $l
}

$main = New-Object System.Windows.Forms.TableLayoutPanel
$main.Dock = 'Fill'; $main.ColumnCount = 1; $main.RowCount = 3
[void]$main.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Absolute', 74)))
[void]$main.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
[void]$main.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Absolute', 34)))
$form.Controls.Add($main)

# top bar: connection + scan options
$top = New-Object System.Windows.Forms.Panel
$top.Dock = 'Fill'
$top.Controls.Add((New-Label 'Server IP or hostname' 12 8))
$hostBox = New-Object System.Windows.Forms.ComboBox
$hostBox.Location = New-Object System.Drawing.Point(12, 30); $hostBox.Width = 230; $hostBox.DropDownStyle = 'DropDown'
foreach ($h in $settings.recent) { [void]$hostBox.Items.Add([string]$h) }
if ($hostBox.Items.Count -gt 0) { $hostBox.Text = [string]$hostBox.Items[0] }
$top.Controls.Add($hostBox)

$top.Controls.Add((New-Label 'Ports to scan' 256 8))
$rangeBox = New-Object System.Windows.Forms.TextBox
$rangeBox.Location = New-Object System.Drawing.Point(256, 30); $rangeBox.Width = 290; $rangeBox.Text = $settings.range
$top.Controls.Add($rangeBox)
$presetBox = New-Object System.Windows.Forms.ComboBox
$presetBox.Location = New-Object System.Drawing.Point(554, 30); $presetBox.Width = 140; $presetBox.DropDownStyle = 'DropDownList'
[void]$presetBox.Items.Add('Presets...')
foreach ($k in $presets.Keys) { [void]$presetBox.Items.Add($k) }
$presetBox.SelectedIndex = 0
$presetBox.Add_SelectedIndexChanged({
    if ($presetBox.SelectedIndex -gt 0) { $rangeBox.Text = $presets[[string]$presetBox.SelectedItem] }
})
$top.Controls.Add($presetBox)

$top.Controls.Add((New-Label 'Scan speed' 704 8))
$speedBox = New-Object System.Windows.Forms.ComboBox
$speedBox.Location = New-Object System.Drawing.Point(704, 30); $speedBox.Width = 110; $speedBox.DropDownStyle = 'DropDownList'
[void]$speedBox.Items.AddRange(@('Fast', 'Balanced', 'Thorough'))
$speedBox.SelectedIndex = [Math]::Min([Math]::Max([int]$settings.speed, 0), 2)
$top.Controls.Add($speedBox)

$scanBtn = New-Object System.Windows.Forms.Button
$scanBtn.Text = 'Scan server'; $scanBtn.Location = New-Object System.Drawing.Point(830, 28); $scanBtn.Size = New-Object System.Drawing.Size(110, 27)
$top.Controls.Add($scanBtn)
$stopBtn = New-Object System.Windows.Forms.Button
$stopBtn.Text = 'Stop'; $stopBtn.Location = New-Object System.Drawing.Point(948, 28); $stopBtn.Size = New-Object System.Drawing.Size(70, 27); $stopBtn.Enabled = $false
$top.Controls.Add($stopBtn)
$form.AcceptButton = $scanBtn
$main.Controls.Add($top, 0, 0)

# middle: results list (left) + page preview (right)
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = 'Fill'; $split.SplitterDistance = 560
$main.Controls.Add($split, 0, 1)

$left = New-Object System.Windows.Forms.TableLayoutPanel
$left.Dock = 'Fill'; $left.ColumnCount = 1; $left.RowCount = 2
[void]$left.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('AutoSize')))
[void]$left.RowStyles.Add((New-Object System.Windows.Forms.RowStyle('Percent', 100)))
$split.Panel1.Controls.Add($left)

$bar = New-Object System.Windows.Forms.FlowLayoutPanel
$bar.Dock = 'Fill'; $bar.AutoSize = $true; $bar.WrapContents = $true
$filterBox = New-Object System.Windows.Forms.TextBox
$filterBox.Width = 170
$filterLabel = New-Label 'Filter:' 0 0
$filterLabel.Margin = New-Object System.Windows.Forms.Padding(3, 7, 0, 0)
$webOnly = New-Object System.Windows.Forms.CheckBox
$webOnly.Text = 'Web pages only'; $webOnly.AutoSize = $true; $webOnly.Margin = New-Object System.Windows.Forms.Padding(8, 5, 8, 0)
$exportBtn = New-Object System.Windows.Forms.Button; $exportBtn.Text = 'Export CSV'; $exportBtn.AutoSize = $true
$copyBtn = New-Object System.Windows.Forms.Button; $copyBtn.Text = 'Copy list'; $copyBtn.AutoSize = $true
$openBtn = New-Object System.Windows.Forms.Button; $openBtn.Text = 'Open in browser'; $openBtn.AutoSize = $true
foreach ($c in @($filterLabel, $filterBox, $webOnly, $exportBtn, $copyBtn, $openBtn)) { $bar.Controls.Add($c) }
$left.Controls.Add($bar, 0, 0)

$list = New-Object System.Windows.Forms.ListView
$list.Dock = 'Fill'; $list.View = 'Details'; $list.FullRowSelect = $true; $list.GridLines = $true; $list.HideSelection = $false; $list.MultiSelect = $false
[void]$list.Columns.Add('Port', 60)
[void]$list.Columns.Add('Service', 130)
[void]$list.Columns.Add('HTTP', 80)
[void]$list.Columns.Add('Page title', 170)
[void]$list.Columns.Add('Server', 100)
$left.Controls.Add($list, 0, 1)

$browser = New-Object System.Windows.Forms.WebBrowser
$browser.Dock = 'Fill'; $browser.ScriptErrorsSuppressed = $true
$browser.DocumentText = '<html><body style="font-family:Segoe UI;color:#666;padding:24px">Scan a server, then choose a port with a web page to load it here.</body></html>'
$split.Panel2.Controls.Add($browser)

# bottom: progress + status
$bottom = New-Object System.Windows.Forms.TableLayoutPanel
$bottom.Dock = 'Fill'; $bottom.ColumnCount = 2; $bottom.RowCount = 1
[void]$bottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Absolute', 230)))
[void]$bottom.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 100)))
$progress = New-Object System.Windows.Forms.ProgressBar
$progress.Dock = 'Fill'; $progress.Margin = New-Object System.Windows.Forms.Padding(8, 8, 8, 8)
$status = New-Object System.Windows.Forms.Label
$status.Dock = 'Fill'; $status.TextAlign = 'MiddleLeft'; $status.AutoEllipsis = $true
$status.Text = 'Enter a server you own, then choose Scan server. To test on this PC, use 127.0.0.1.'
$bottom.Controls.Add($progress, 0, 0)
$bottom.Controls.Add($status, 1, 0)
$main.Controls.Add($bottom, 0, 2)

# ---- behaviour ----------------------------------------------------------------
$script:allRows = @()
$script:sync = $null
$script:ps = $null
$script:rs = $null
$script:started = Get-Date

function Set-Status([string]$text, [bool]$isError = $false) {
    $status.Text = $text
    if ($isError) { $status.ForeColor = [System.Drawing.Color]::Firebrick } else { $status.ForeColor = [System.Drawing.SystemColors]::ControlText }
}

function Refresh-List {
    $list.BeginUpdate()
    $list.Items.Clear()
    $q = $filterBox.Text.Trim().ToLower()
    foreach ($r in $script:allRows) {
        if ($webOnly.Checked -and -not $r.Url) { continue }
        $hay = ("{0} {1} {2} {3}" -f $r.Port, $r.Service, $r.Title, $r.Server).ToLower()
        if ($q -and -not $hay.Contains($q)) { continue }
        $item = New-Object System.Windows.Forms.ListViewItem([string]$r.Port)
        [void]$item.SubItems.Add([string]$r.Service)
        if ($r.Url) { [void]$item.SubItems.Add([string]$r.Status) } else { [void]$item.SubItems.Add('no web page') }
        [void]$item.SubItems.Add([string]$r.Title)
        [void]$item.SubItems.Add([string]$r.Server)
        $item.Tag = $r
        if (-not $r.Url) { $item.ForeColor = [System.Drawing.Color]::Gray }
        [void]$list.Items.Add($item)
    }
    $list.EndUpdate()
}

function Selected-Row {
    if ($list.SelectedItems.Count -gt 0) { return $list.SelectedItems[0].Tag }
    return $null
}

$list.Add_SelectedIndexChanged({
    $r = Selected-Row
    if ($null -eq $r) { return }
    if ($r.Url) {
        $browser.Navigate($r.Url)
    } else {
        $browser.DocumentText = "<html><body style='font-family:Segoe UI;color:#666;padding:24px'>Port $($r.Port) accepts connections, but it did not answer over HTTP or HTTPS.</body></html>"
    }
})
$filterBox.Add_TextChanged({ Refresh-List })
$webOnly.Add_CheckedChanged({ Refresh-List })

$openBtn.Add_Click({
    $r = Selected-Row
    if ($r -and $r.Url) { Start-Process $r.Url }
})
$copyBtn.Add_Click({
    $lines = foreach ($it in $list.Items) { $r = $it.Tag; ("{0}`t{1}`t{2}" -f $r.Port, $r.Service, $r.Url) }
    if ($lines) {
        [System.Windows.Forms.Clipboard]::SetText(($lines -join "`r`n"))
        Set-Status ("Copied {0} ports to the clipboard." -f @($lines).Count)
    }
})
$exportBtn.Add_Click({
    if ($list.Items.Count -eq 0) { return }
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV file (*.csv)|*.csv'; $dlg.FileName = 'ports.csv'
    if ($dlg.ShowDialog() -eq 'OK') {
        try {
            @($list.Items | ForEach-Object { $_.Tag }) | Select-Object Port, Service, Url, Status, Title, Server |
                Export-Csv -Path $dlg.FileName -NoTypeInformation -Encoding UTF8
            Set-Status ("Saved {0} ports to {1}." -f $list.Items.Count, (Split-Path $dlg.FileName -Leaf))
        } catch { Set-Status ("Couldn't save the file: " + $_.Exception.Message) $true }
    }
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 200
$timer.Add_Tick({
    $s = $script:sync
    if ($null -eq $s) { return }
    $progress.Value = [Math]::Min(100, [int]($s.Progress * 100))
    if (-not $s.Done) { return }
    $timer.Stop()
    try { $script:ps.Dispose(); $script:rs.Close() } catch {}
    $scanBtn.Enabled = $true; $stopBtn.Enabled = $false
    if ($s.Error) { Set-Status $s.Error $true; return }
    $progress.Value = 100
    $script:allRows = @($s.Rows)
    Refresh-List
    $secs = [Math]::Round(((Get-Date) - $script:started).TotalSeconds, 1)
    $webCount = @($script:allRows | Where-Object { $_.Url }).Count
    $prefix = ''
    if ($s.Cancel) { $prefix = 'Scan stopped early. ' }
    Set-Status ("{0}Found {1} open ports in {2} s, {3} with web pages." -f $prefix, $script:allRows.Count, $secs, $webCount)
    for ($i = 0; $i -lt $list.Items.Count; $i++) {
        if ($list.Items[$i].Tag.Url) { $list.Items[$i].Selected = $true; break }
    }
    [System.Media.SystemSounds]::Asterisk.Play()
})

$stopBtn.Add_Click({
    if ($script:sync) { $script:sync.Cancel = $true; Set-Status 'Stopping...' }
})

$scanBtn.Add_Click({
    $hostName = $hostBox.Text.Trim()
    if (-not $hostName) { Set-Status 'Enter a server IP or hostname.' $true; return }
    try { $ports = @(Parse-Ports $rangeBox.Text) } catch { Set-Status $_.Exception.Message $true; return }

    # remember this connection
    $recent = @($hostName) + @($settings.recent | Where-Object { $_ -ne $hostName })
    $settings.recent = @($recent | Select-Object -First 10)
    $settings.range = $rangeBox.Text
    $settings.speed = $speedBox.SelectedIndex
    Save-Settings
    $hostBox.Items.Clear()
    foreach ($h in $settings.recent) { [void]$hostBox.Items.Add([string]$h) }
    $hostBox.Text = $hostName

    $timeouts = @(600, 1200, 2500)
    $script:allRows = @()
    Refresh-List
    $progress.Value = 0
    $scanBtn.Enabled = $false; $stopBtn.Enabled = $true
    Set-Status ("Scanning {0} ports..." -f $ports.Count)
    $script:started = Get-Date

    $script:sync = [hashtable]::Synchronized(@{ Progress = 0.0; Cancel = $false; Done = $false; Rows = @(); Error = $null })
    $script:rs = [runspacefactory]::CreateRunspace()
    $script:rs.ApartmentState = 'MTA'
    $script:rs.Open()
    $script:ps = [powershell]::Create()
    $script:ps.Runspace = $script:rs
    [void]$script:ps.AddScript($worker).AddArgument($hostName).AddArgument($ports).AddArgument($timeouts[$speedBox.SelectedIndex]).AddArgument($script:sync).AddArgument($services)
    [void]$script:ps.BeginInvoke()
    $timer.Start()
})

$form.Add_FormClosing({
    if ($script:sync) { $script:sync.Cancel = $true }
    $timer.Stop()
})

# ---- Minecraft server setup window (Crafty Controller + playit.gg) -----------------
function Get-McScript([string]$os, [bool]$crafty, [bool]$playit) {
    $parts = New-Object System.Collections.ArrayList
    switch ($os) {
        'Linux' {
            [void]$parts.Add(@'
#!/bin/bash
# Debian / Ubuntu style Linux. Run as a user that has sudo rights.
set -e
sudo apt update
sudo apt install -y git curl gnupg
sudo apt install -y openjdk-21-jre-headless || sudo apt install -y default-jre-headless
'@)
            if ($crafty) { [void]$parts.Add(@'
echo "== Crafty Controller =="
[ -d crafty-installer-4.0 ] || git clone https://gitlab.com/crafty-controller/crafty-installer-4.0.git
cd crafty-installer-4.0
sudo ./install_crafty.sh
cd ..
# If you said yes to the service file, start Crafty now and on every boot:
sudo systemctl enable --now crafty || true
echo "Crafty dashboard: https://$(hostname -I | awk '{print $1}'):8443"
'@) }
            if ($playit) { [void]$parts.Add(@'
echo "== playit.gg =="
curl -SsL https://playit-cloud.github.io/ppa/key.gpg | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/playit.gpg >/dev/null
echo "deb [signed-by=/etc/apt/trusted.gpg.d/playit.gpg] https://playit-cloud.github.io/ppa/data ./" | sudo tee /etc/apt/sources.list.d/playit-cloud.list
sudo apt update
sudo apt install -y playit
sudo systemctl enable --now playit || true
echo "Now link the agent to your playit.gg account (open the claim link it prints):"
playit setup
'@) }
        }
        'macOS' {
            [void]$parts.Add(@'
#!/bin/bash
# macOS. Needs an admin account. Installs Homebrew first if it is missing.
set -e
if ! command -v brew >/dev/null 2>&1; then
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi
eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
brew install git python3 openjdk@21
sudo ln -sfn "$(brew --prefix openjdk@21)/libexec/openjdk.jdk" /Library/Java/JavaVirtualMachines/openjdk-21.jdk
'@)
            if ($playit) { [void]$parts.Add(@'
echo "== playit.gg =="
echo "playit's Mac download is on their website. Opening it now."
open "https://playit.gg/download/macos"
echo "After downloading, in Terminal run:  chmod +x ~/Downloads/playit-*  then  ~/Downloads/playit-*"
echo "Open the claim link it prints to link the agent to your playit.gg account."
'@) }
            if ($crafty) { [void]$parts.Add(@'
echo "== Crafty Controller =="
sudo mkdir -p /var/opt/minecraft/crafty /var/opt/minecraft/server
sudo chown -R "$(whoami)":admin /var/opt/minecraft
cd /var/opt/minecraft/crafty
[ -d crafty-4 ] || git clone https://gitlab.com/crafty-controller/crafty-4.git
python3 -m venv .venv
source .venv/bin/activate
cd crafty-4
pip3 install --no-cache-dir -r requirements.txt
echo "Starting Crafty. Open https://localhost:8443 when it says it is ready."
python3 main.py
'@) }
        }
        default {
            [void]$parts.Add(@'
# Run in PowerShell as Administrator (right-click PowerShell > Run as administrator).
winget install --id EclipseAdoptium.Temurin.21.JRE -e --accept-package-agreements --accept-source-agreements
'@)
            if ($crafty) { [void]$parts.Add(@'
# Crafty Controller: download the Windows build, unzip it into Documents, double-click Crafty.exe
Start-Process "https://craftycontrol.com"
'@) }
            if ($playit) { [void]$parts.Add(@'
# playit.gg
winget install DevelopedMethods.playit --accept-package-agreements --accept-source-agreements
# Then open playit from the Start menu and open the claim link it shows.
'@) }
        }
    }
    return (($parts -join "`n`n") -replace "`r`n", "`n")
}

function Get-McNotes([string]$os, [bool]$crafty, [bool]$playit) {
    $n = New-Object System.Collections.ArrayList
    if ($crafty) {
        if ($os -eq 'Linux') { [void]$n.Add("Answer the Crafty installer's questions. When it asks about a service file, say yes so Crafty starts on boot.") }
        elseif ($os -eq 'macOS') { [void]$n.Add('Crafty runs in the Terminal window and asks a few first-run questions. Keep that window open while the panel is running.') }
        else { [void]$n.Add('On the Crafty download page, get the Windows build, unzip it into your Documents folder, then double-click Crafty.exe.') }
        [void]$n.Add("Open the Crafty dashboard at https://SERVER-ADDRESS:8443 and accept the browser's certificate warning (Crafty makes its own certificate). The first-run login is shown in the Crafty console.")
        [void]$n.Add('In Crafty choose Create Server, pick Minecraft Java (or Bedrock), a server type such as Paper and a version, set the memory, then Create and Start. Accept the Minecraft EULA when asked.')
    }
    if ($playit) {
        [void]$n.Add('playit prints a claim link. Open it, sign in to your free playit.gg account and add the agent.')
        [void]$n.Add('Click Add Tunnel and choose Minecraft Java (or Minecraft Bedrock). Keep the local address 127.0.0.1 and port 25565 (Bedrock uses 19132).')
        [void]$n.Add('Share the address playit shows with your friends. They paste it into Minecraft under Add Server.')
    }
    if (-not $crafty -and -not $playit) { [void]$n.Add('Tick at least one option above.') }
    $i = 0
    return (($n | ForEach-Object { $i++; "$i. $_" }) -join "`r`n")
}

function Show-McForm {
    $f = New-Object System.Windows.Forms.Form
    $f.Text = 'Minecraft server setup'
    $f.Size = New-Object System.Drawing.Size(820, 830)
    $f.StartPosition = 'CenterParent'
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    if (Test-Path $iconPath) { $f.Icon = New-Object System.Drawing.Icon($iconPath) }

    $intro = New-Label 'Installs Crafty Controller (a web panel for creating and running Minecraft servers) and optionally playit.gg so friends can join without port forwarding.' 14 12
    $intro.MaximumSize = New-Object System.Drawing.Size(770, 0)
    $f.Controls.Add($intro)
    $f.Controls.Add((New-Label 'Which operating system is the server running?' 14 52))

    $rbLinux = New-Object System.Windows.Forms.RadioButton; $rbLinux.Text = 'Linux'; $rbLinux.Location = New-Object System.Drawing.Point(14, 74); $rbLinux.AutoSize = $true
    $rbMac = New-Object System.Windows.Forms.RadioButton; $rbMac.Text = 'macOS'; $rbMac.Location = New-Object System.Drawing.Point(90, 74); $rbMac.AutoSize = $true
    $rbWin = New-Object System.Windows.Forms.RadioButton; $rbWin.Text = 'Windows'; $rbWin.Location = New-Object System.Drawing.Point(170, 74); $rbWin.AutoSize = $true
    $localHost = @('', '127.0.0.1', 'localhost') -contains $hostBox.Text.Trim().ToLower()
    if ($localHost) { $rbWin.Checked = $true } else { $rbLinux.Checked = $true }
    foreach ($r in @($rbLinux, $rbMac, $rbWin)) { $f.Controls.Add($r) }

    $chkCrafty = New-Object System.Windows.Forms.CheckBox; $chkCrafty.Text = 'Install Crafty Controller'; $chkCrafty.Checked = $true
    $chkCrafty.Location = New-Object System.Drawing.Point(14, 104); $chkCrafty.AutoSize = $true
    $chkPlayit = New-Object System.Windows.Forms.CheckBox; $chkPlayit.Text = 'Set up playit.gg (friends join without port forwarding)'; $chkPlayit.Checked = $true
    $chkPlayit.Location = New-Object System.Drawing.Point(14, 128); $chkPlayit.AutoSize = $true
    $f.Controls.Add($chkCrafty); $f.Controls.Add($chkPlayit)

    $f.Controls.Add((New-Label 'Commands' 14 158))
    $txt = New-Object System.Windows.Forms.TextBox
    $txt.Multiline = $true; $txt.ReadOnly = $true; $txt.ScrollBars = 'Both'; $txt.WordWrap = $false
    $txt.Font = New-Object System.Drawing.Font('Consolas', 9)
    $txt.Location = New-Object System.Drawing.Point(14, 178); $txt.Size = New-Object System.Drawing.Size(776, 240)
    $f.Controls.Add($txt)

    $copy = New-Object System.Windows.Forms.Button; $copy.Text = 'Copy commands'
    $copy.Location = New-Object System.Drawing.Point(14, 426); $copy.Size = New-Object System.Drawing.Size(130, 28)
    $runHere = New-Object System.Windows.Forms.Button; $runHere.Text = 'Run on this PC'
    $runHere.Location = New-Object System.Drawing.Point(152, 426); $runHere.Size = New-Object System.Drawing.Size(130, 28)
    $runSsh = New-Object System.Windows.Forms.Button; $runSsh.Text = 'Run on server over SSH'
    $runSsh.Location = New-Object System.Drawing.Point(290, 426); $runSsh.Size = New-Object System.Drawing.Size(170, 28)
    $f.Controls.Add($copy); $f.Controls.Add($runHere); $f.Controls.Add($runSsh)

    $f.Controls.Add((New-Label 'Server address' 14 466))
    $mcHost = New-Object System.Windows.Forms.TextBox; $mcHost.Location = New-Object System.Drawing.Point(14, 486); $mcHost.Width = 240; $mcHost.Text = $hostBox.Text.Trim()
    $f.Controls.Add((New-Label 'SSH user' 270 466))
    $mcUser = New-Object System.Windows.Forms.TextBox; $mcUser.Location = New-Object System.Drawing.Point(270, 486); $mcUser.Width = 150
    $f.Controls.Add((New-Label 'SSH port' 436 466))
    $mcPort = New-Object System.Windows.Forms.TextBox; $mcPort.Location = New-Object System.Drawing.Point(436, 486); $mcPort.Width = 70; $mcPort.Text = '22'
    $f.Controls.Add($mcHost); $f.Controls.Add($mcUser); $f.Controls.Add($mcPort)
    $hint = New-Label 'The SSH window asks for the server password itself, so this app never sees it.' 14 516
    $f.Controls.Add($hint)

    $f.Controls.Add((New-Label "After it's installed" 14 548))
    $notes = New-Object System.Windows.Forms.Label
    $notes.Location = New-Object System.Drawing.Point(14, 568); $notes.AutoSize = $true; $notes.MaximumSize = New-Object System.Drawing.Size(776, 0)
    $f.Controls.Add($notes)

    $openCrafty = New-Object System.Windows.Forms.Button; $openCrafty.Text = 'Open Crafty dashboard'
    $openCrafty.Location = New-Object System.Drawing.Point(14, 748); $openCrafty.Size = New-Object System.Drawing.Size(170, 28)
    $openPlayit = New-Object System.Windows.Forms.Button; $openPlayit.Text = 'Open playit.gg'
    $openPlayit.Location = New-Object System.Drawing.Point(192, 748); $openPlayit.Size = New-Object System.Drawing.Size(130, 28)
    $f.Controls.Add($openCrafty); $f.Controls.Add($openPlayit)

    $state = @{ Script = '' }
    $currentOs = { if ($rbLinux.Checked) { 'Linux' } elseif ($rbMac.Checked) { 'macOS' } else { 'Windows' } }
    $refresh = {
        $os = & $currentOs
        $state.Script = Get-McScript $os $chkCrafty.Checked $chkPlayit.Checked
        $txt.Text = $state.Script -replace "`n", "`r`n"
        $notes.Text = Get-McNotes $os $chkCrafty.Checked $chkPlayit.Checked
        $runHere.Enabled = ($os -eq 'Windows')
        $runSsh.Enabled = ($os -ne 'Windows')
        $mcHost.Enabled = $mcUser.Enabled = $mcPort.Enabled = ($os -ne 'Windows')
    }
    foreach ($c in @($rbLinux, $rbMac, $rbWin, $chkCrafty, $chkPlayit)) {
        if ($c -is [System.Windows.Forms.RadioButton]) { $c.Add_CheckedChanged($refresh) } else { $c.Add_CheckedChanged($refresh) }
    }

    $copy.Add_Click({ [System.Windows.Forms.Clipboard]::SetText($state.Script) })
    $runHere.Add_Click({
        $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($state.Script))
        Start-Process powershell -Verb RunAs -ArgumentList '-NoExit', '-EncodedCommand', $enc
    })
    $runSsh.Add_Click({
        $h = $mcHost.Text.Trim(); $u = $mcUser.Text.Trim(); $p = $mcPort.Text.Trim()
        if ($h -notmatch '^[A-Za-z0-9._-]+$' -or $u -notmatch '^[A-Za-z0-9._@-]+$' -or $p -notmatch '^\d{1,5}$') {
            [System.Windows.Forms.MessageBox]::Show('Enter the server address, SSH user and SSH port (letters, numbers, dots and dashes only).', 'Minecraft setup') | Out-Null
            return
        }
        if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
            [System.Windows.Forms.MessageBox]::Show('The Windows OpenSSH client is not installed. Turn it on in Settings > Apps > Optional features.', 'Minecraft setup') | Out-Null
            return
        }
        $tmp = Join-Path $env:TEMP 'minecraft-setup.sh'
        [System.IO.File]::WriteAllText($tmp, $state.Script, (New-Object System.Text.UTF8Encoding($false)))
        $cmd = "scp -P $p `"$tmp`" ${u}@${h}:/tmp/minecraft-setup.sh; ssh -t -p $p ${u}@${h} 'bash /tmp/minecraft-setup.sh'"
        Start-Process powershell -ArgumentList '-NoExit', '-Command', $cmd
    })
    $openCrafty.Add_Click({
        $h = $mcHost.Text.Trim(); if (-not $h) { $h = 'localhost' }
        Start-Process "https://${h}:8443"
    })
    $openPlayit.Add_Click({ Start-Process 'https://playit.gg' })

    & $refresh
    [void]$f.ShowDialog($form)
}

$mcBtn = New-Object System.Windows.Forms.Button
$mcBtn.Text = 'Minecraft server setup'; $mcBtn.AutoSize = $true
$mcBtn.Add_Click({ Show-McForm })
$bar.Controls.Add($mcBtn)

# ---- Tailscale setup window -----------------------------------------------------------
function Get-TsScript([string]$os, [bool]$ssh) {
    if ($os -eq 'Linux') {
        $up = 'sudo tailscale up'
        if ($ssh) { $up = 'sudo tailscale up --ssh' }
        $a = @'
#!/bin/bash
# Works on the Linux distributions Tailscale supports (Debian, Ubuntu, Fedora, RHEL, Arch ...).
set -e
command -v curl >/dev/null 2>&1 || { echo "Install curl first, then run this again."; exit 1; }
curl -fsSL https://tailscale.com/install.sh | sh
# This prints a login link. Open it in a browser and sign in.
'@
        $b = @'
echo "This server's Tailscale address:"
tailscale ip -4
'@
        return (($a + "`n" + $up + "`n" + $b) -replace "`r`n", "`n")
    }
    if ($os -eq 'macOS') {
        return (@'
#!/bin/bash
# macOS. Needs an admin account. Installs Homebrew first if it is missing.
set -e
if ! command -v brew >/dev/null 2>&1; then
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi
eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
brew install --cask tailscale-app
open -a Tailscale
echo "Sign in from the Tailscale icon in the menu bar, then run:"
echo "  /Applications/Tailscale.app/Contents/MacOS/Tailscale ip -4"
'@ -replace "`r`n", "`n")
    }
    return (@'
# Run in PowerShell as Administrator (right-click PowerShell > Run as administrator).
winget install --id Tailscale.Tailscale -e --accept-package-agreements --accept-source-agreements
# Then click the Tailscale icon in the system tray (use the up arrow if it is hidden) and choose Log in.
# After logging in, this shows the PC's Tailscale address:
#   & "C:\Program Files\Tailscale\tailscale.exe" ip -4
'@ -replace "`r`n", "`n")
}

function Get-TsNotes([string]$os) {
    $n = New-Object System.Collections.ArrayList
    if ($os -eq 'Linux') { [void]$n.Add('Tailscale prints a login link. Open it, sign in, and the server shows up on the Machines page of the Tailscale admin console.') }
    elseif ($os -eq 'macOS') { [void]$n.Add('Choose Log in from the Tailscale icon in the menu bar. If macOS asks you to allow Tailscale in System Settings > Privacy & Security, allow it and retry the install.') }
    else { [void]$n.Add('Click the Tailscale icon in the system tray and choose Log in. Your browser opens to sign in.') }
    [void]$n.Add("Install Tailscale on the device you connect from and sign in to the same account. Then use the server's Tailscale address (it starts with 100.) for SSH, the Crafty dashboard (https://100.x.x.x:8443) or Minecraft (100.x.x.x:25565).")
    [void]$n.Add('Tailscale is private: only devices in your tailnet can reach the server. To let friends in, invite them or share the machine from the admin console. For public Minecraft access use playit.gg.')
    [void]$n.Add('For a server that should stay connected, open its entry on the Machines page and turn off key expiry.')
    $i = 0
    return (($n | ForEach-Object { $i++; "$i. $_" }) -join "`r`n")
}

function Show-TsForm {
    $f = New-Object System.Windows.Forms.Form
    $f.Text = 'Add Tailscale to the server'
    $f.Size = New-Object System.Drawing.Size(820, 780)
    $f.StartPosition = 'CenterParent'
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    if (Test-Path $iconPath) { $f.Icon = New-Object System.Drawing.Icon($iconPath) }

    $intro = New-Label 'Tailscale puts the server on a private network with your own devices, so you can reach it from anywhere without opening ports on your router.' 14 12
    $intro.MaximumSize = New-Object System.Drawing.Size(770, 0)
    $f.Controls.Add($intro)
    $f.Controls.Add((New-Label 'Which operating system is the server running?' 14 52))

    $rbLinux = New-Object System.Windows.Forms.RadioButton; $rbLinux.Text = 'Linux'; $rbLinux.Location = New-Object System.Drawing.Point(14, 74); $rbLinux.AutoSize = $true
    $rbMac = New-Object System.Windows.Forms.RadioButton; $rbMac.Text = 'macOS'; $rbMac.Location = New-Object System.Drawing.Point(90, 74); $rbMac.AutoSize = $true
    $rbWin = New-Object System.Windows.Forms.RadioButton; $rbWin.Text = 'Windows'; $rbWin.Location = New-Object System.Drawing.Point(170, 74); $rbWin.AutoSize = $true
    $localHost = @('', '127.0.0.1', 'localhost') -contains $hostBox.Text.Trim().ToLower()
    if ($localHost) { $rbWin.Checked = $true } else { $rbLinux.Checked = $true }
    foreach ($r in @($rbLinux, $rbMac, $rbWin)) { $f.Controls.Add($r) }

    $chkSsh = New-Object System.Windows.Forms.CheckBox
    $chkSsh.Text = 'Also turn on Tailscale SSH (Linux only)'
    $chkSsh.Location = New-Object System.Drawing.Point(14, 104); $chkSsh.AutoSize = $true
    $f.Controls.Add($chkSsh)

    $f.Controls.Add((New-Label 'Commands' 14 136))
    $txt = New-Object System.Windows.Forms.TextBox
    $txt.Multiline = $true; $txt.ReadOnly = $true; $txt.ScrollBars = 'Both'; $txt.WordWrap = $false
    $txt.Font = New-Object System.Drawing.Font('Consolas', 9)
    $txt.Location = New-Object System.Drawing.Point(14, 156); $txt.Size = New-Object System.Drawing.Size(776, 200)
    $f.Controls.Add($txt)

    $copy = New-Object System.Windows.Forms.Button; $copy.Text = 'Copy commands'
    $copy.Location = New-Object System.Drawing.Point(14, 364); $copy.Size = New-Object System.Drawing.Size(130, 28)
    $runHere = New-Object System.Windows.Forms.Button; $runHere.Text = 'Run on this PC'
    $runHere.Location = New-Object System.Drawing.Point(152, 364); $runHere.Size = New-Object System.Drawing.Size(130, 28)
    $runSsh = New-Object System.Windows.Forms.Button; $runSsh.Text = 'Run on server over SSH'
    $runSsh.Location = New-Object System.Drawing.Point(290, 364); $runSsh.Size = New-Object System.Drawing.Size(170, 28)
    $f.Controls.Add($copy); $f.Controls.Add($runHere); $f.Controls.Add($runSsh)

    $f.Controls.Add((New-Label 'Server address' 14 404))
    $tsHost = New-Object System.Windows.Forms.TextBox; $tsHost.Location = New-Object System.Drawing.Point(14, 424); $tsHost.Width = 240; $tsHost.Text = $hostBox.Text.Trim()
    $f.Controls.Add((New-Label 'SSH user' 270 404))
    $tsUser = New-Object System.Windows.Forms.TextBox; $tsUser.Location = New-Object System.Drawing.Point(270, 424); $tsUser.Width = 150
    $f.Controls.Add((New-Label 'SSH port' 436 404))
    $tsPort = New-Object System.Windows.Forms.TextBox; $tsPort.Location = New-Object System.Drawing.Point(436, 424); $tsPort.Width = 70; $tsPort.Text = '22'
    $f.Controls.Add($tsHost); $f.Controls.Add($tsUser); $f.Controls.Add($tsPort)
    $f.Controls.Add((New-Label 'The SSH window asks for the server password itself, so this app never sees it.' 14 454))

    $f.Controls.Add((New-Label "After it's installed" 14 486))
    $notes = New-Object System.Windows.Forms.Label
    $notes.Location = New-Object System.Drawing.Point(14, 506); $notes.AutoSize = $true; $notes.MaximumSize = New-Object System.Drawing.Size(776, 0)
    $f.Controls.Add($notes)

    $openAdmin = New-Object System.Windows.Forms.Button; $openAdmin.Text = 'Open Tailscale admin console'
    $openAdmin.Location = New-Object System.Drawing.Point(14, 696); $openAdmin.Size = New-Object System.Drawing.Size(200, 28)
    $openDl = New-Object System.Windows.Forms.Button; $openDl.Text = 'Tailscale downloads'
    $openDl.Location = New-Object System.Drawing.Point(222, 696); $openDl.Size = New-Object System.Drawing.Size(150, 28)
    $f.Controls.Add($openAdmin); $f.Controls.Add($openDl)

    $state = @{ Script = '' }
    $currentOs = { if ($rbLinux.Checked) { 'Linux' } elseif ($rbMac.Checked) { 'macOS' } else { 'Windows' } }
    $refresh = {
        $os = & $currentOs
        $chkSsh.Enabled = ($os -eq 'Linux')
        $state.Script = Get-TsScript $os ($chkSsh.Checked -and $os -eq 'Linux')
        $txt.Text = $state.Script -replace "`n", "`r`n"
        $notes.Text = Get-TsNotes $os
        $runHere.Enabled = ($os -eq 'Windows')
        $runSsh.Enabled = ($os -ne 'Windows')
        $tsHost.Enabled = $tsUser.Enabled = $tsPort.Enabled = ($os -ne 'Windows')
    }
    foreach ($c in @($rbLinux, $rbMac, $rbWin, $chkSsh)) { $c.Add_CheckedChanged($refresh) }

    $copy.Add_Click({ [System.Windows.Forms.Clipboard]::SetText($state.Script) })
    $runHere.Add_Click({
        $enc = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($state.Script))
        Start-Process powershell -Verb RunAs -ArgumentList '-NoExit', '-EncodedCommand', $enc
    })
    $runSsh.Add_Click({
        $h = $tsHost.Text.Trim(); $u = $tsUser.Text.Trim(); $p = $tsPort.Text.Trim()
        if ($h -notmatch '^[A-Za-z0-9._-]+$' -or $u -notmatch '^[A-Za-z0-9._@-]+$' -or $p -notmatch '^\d{1,5}$') {
            [System.Windows.Forms.MessageBox]::Show('Enter the server address, SSH user and SSH port (letters, numbers, dots and dashes only).', 'Tailscale setup') | Out-Null
            return
        }
        if (-not (Get-Command ssh -ErrorAction SilentlyContinue)) {
            [System.Windows.Forms.MessageBox]::Show('The Windows OpenSSH client is not installed. Turn it on in Settings > Apps > Optional features.', 'Tailscale setup') | Out-Null
            return
        }
        $tmp = Join-Path $env:TEMP 'tailscale-setup.sh'
        [System.IO.File]::WriteAllText($tmp, $state.Script, (New-Object System.Text.UTF8Encoding($false)))
        $cmd = "scp -P $p `"$tmp`" ${u}@${h}:/tmp/tailscale-setup.sh; ssh -t -p $p ${u}@${h} 'bash /tmp/tailscale-setup.sh'"
        Start-Process powershell -ArgumentList '-NoExit', '-Command', $cmd
    })
    $openAdmin.Add_Click({ Start-Process 'https://login.tailscale.com/admin/machines' })
    $openDl.Add_Click({ Start-Process 'https://tailscale.com/download' })

    & $refresh
    [void]$f.ShowDialog($form)
}

$tsBtn = New-Object System.Windows.Forms.Button
$tsBtn.Text = 'Add Tailscale'; $tsBtn.AutoSize = $true
$tsBtn.Add_Click({ Show-TsForm })
$bar.Controls.Add($tsBtn)

[void]$form.ShowDialog()
