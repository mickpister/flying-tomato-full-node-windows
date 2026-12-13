// Native Windows System Tray + Hardened Edge WebView2 + DPAPI Shell for Flying Tomato Full Node (v0.01).
// Compiled on Windows by `win\build-app.ps1` (.NET 8 Windows Desktop + Microsoft.Web.WebView2).
//
// Security boundaries:
//  - Ephemeral per-launch WebView2 UserDataFolder wiped on exit (zero disk caching of decrypted vault/chat UI).
//  - Strict NavigationStarting guard canceling ALL clearnet/external/file URLs (http://127.0.0.1:<guiPort> ONLY).
//  - Reads ACL-protected `<dataDir>\gui-session.json` natively and injects the per-launch 256-bit session token +
//    ephemeral X25519 server pubkey at document creation so WebView2 speaks end-to-end encrypted IPC.
//  - Bridges native Windows DPAPI (`ProtectedData`, `DataProtectionScope.CurrentUser`) for OS-user-bound vault unlock.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace FlyingTomatoNode
{
    internal sealed class SessionDescriptor
    {
        public int Port { get; set; }
        public string SessionToken { get; set; } = "";
        public string ServerXPub { get; set; } = "";
    }

    internal sealed class MainForm : Form
    {
        private readonly WebView2 _webView;
        private readonly NotifyIcon _trayIcon;
        private readonly string _ephemeralProfileDir;
        private readonly int _defaultGuiPort;
        private readonly string _networkName;
        private bool _allowExit;

        public MainForm()
        {
            _defaultGuiPort = int.TryParse(Environment.GetEnvironmentVariable("TOMATO_GUI_PORT"), out var p) && p > 0 ? p : 8788;
            var rawNet = (Environment.GetEnvironmentVariable("TOMATO_NETWORK") ?? "live").Trim().ToLowerInvariant();
            _networkName = rawNet == "testnet" ? "testnet" : "live";
            _ephemeralProfileDir = Path.Combine(Path.GetTempPath(), "FlyingTomatoWebView2_" + Guid.NewGuid().ToString("N"));

            Text = $"Flying Tomato v0.01 — Windows Full Node ({_networkName.ToUpperInvariant()})";
            Width = 1240;
            Height = 820;
            MinimumSize = new Size(960, 640);
            StartPosition = FormStartPosition.CenterScreen;

            _webView = new WebView2 { Dock = DockStyle.Fill };
            Controls.Add(_webView);

            var menu = new ContextMenuStrip();
            menu.Items.Add("Open Flying Tomato", null, (_, _) => ShowControlWindow());
            menu.Items.Add("Lock Vault", null, async (_, _) => await LockVaultAsync());
            menu.Items.Add("Copy I2P Destination", null, (_, _) => CopyDestination());
            menu.Items.Add("Reload Encrypted Session", null, async (_, _) => await ReloadSessionAsync());
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Quit GUI (Full Node Keeps Running)", null, (_, _) => QuitApp());

            var appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Shield;
            Icon = appIcon;

            _trayIcon = new NotifyIcon
            {
                Text = $"Flying Tomato v0.01 ({_networkName})",
                Icon = appIcon,
                ContextMenuStrip = menu,
                Visible = true
            };
            _trayIcon.DoubleClick += (_, _) => ShowControlWindow();

            FormClosing += (_, e) =>
            {
                if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
                {
                    e.Cancel = true;
                    Hide();
                }
            };

            Load += async (_, _) => await InitializeWebViewAsync();
        }

        private IEnumerable<string> CandidateDataDirs()
        {
            var envData = Environment.GetEnvironmentVariable("TOMATO_DATA");
            if (!string.IsNullOrWhiteSpace(envData)) yield return envData;

            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localApp))
                yield return Path.Combine(localApp, "FlyingTomato", _networkName);

            var commonApp = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (!string.IsNullOrWhiteSpace(commonApp))
                yield return Path.Combine(commonApp, "FlyingTomato", _networkName);
        }

        private SessionDescriptor? LoadSessionDescriptor()
        {
            foreach (var dir in CandidateDataDirs())
            {
                try
                {
                    var file = Path.Combine(dir, "gui-session.json");
                    if (!File.Exists(file)) continue;
                    using var doc = JsonDocument.Parse(File.ReadAllText(file, Encoding.UTF8));
                    var root = doc.RootElement;
                    if (!root.TryGetProperty("sessionToken", out var tokProp) || !root.TryGetProperty("serverXPub", out var pubProp))
                        continue;
                    var token = tokProp.GetString() ?? "";
                    var pub = pubProp.GetString() ?? "";
                    if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(pub)) continue;
                    var port = root.TryGetProperty("port", out var pProp) && pProp.TryGetInt32(out var pv) && pv > 0 ? pv : _defaultGuiPort;
                    return new SessionDescriptor { Port = port, SessionToken = token, ServerXPub = pub };
                }
                catch
                {
                    // Try next candidate data dir
                }
            }
            return null;
        }

        private string DpapiSecretPath()
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var dir = Path.Combine(localApp, "FlyingTomato", _networkName);
            Directory.CreateDirectory(dir);
            return Path.Combine(dir, "vault-dpapi.bin");
        }

        private bool DpapiWrite(string secret)
        {
            try
            {
                var plain = Encoding.UTF8.GetBytes(secret);
                var entropy = Encoding.UTF8.GetBytes($"flying-tomato-dpapi-v1|{_networkName}");
                var protectedBytes = ProtectedData.Protect(plain, entropy, DataProtectionScope.CurrentUser);
                Array.Clear(plain, 0, plain.Length);
                File.WriteAllBytes(DpapiSecretPath(), protectedBytes);
                return true;
            }
            catch
            {
                return false;
            }
        }

        private string? DpapiRead()
        {
            try
            {
                var file = DpapiSecretPath();
                if (!File.Exists(file)) return null;
                var protectedBytes = File.ReadAllBytes(file);
                var entropy = Encoding.UTF8.GetBytes($"flying-tomato-dpapi-v1|{_networkName}");
                var plain = ProtectedData.Unprotect(protectedBytes, entropy, DataProtectionScope.CurrentUser);
                var text = Encoding.UTF8.GetString(plain);
                Array.Clear(plain, 0, plain.Length);
                return text;
            }
            catch
            {
                return null;
            }
        }

        private void DpapiDelete()
        {
            try
            {
                var file = DpapiSecretPath();
                if (File.Exists(file)) File.Delete(file);
            }
            catch { }
        }

        private string? BuildSessionInjectionScript()
        {
            var session = LoadSessionDescriptor();
            if (session == null) return null;
            var payload = JsonSerializer.Serialize(new
            {
                sessionToken = session.SessionToken,
                serverXPub = session.ServerXPub,
                network = _networkName,
                nativeWin = true
            });
            return $"Object.defineProperty(window, '__FT_NATIVE_SESSION__', {{ value: Object.freeze({payload}), writable: false, configurable: false }});";
        }

        private async Task InitializeWebViewAsync()
        {
            var env = await CoreWebView2Environment.CreateAsync(null, _ephemeralProfileDir);
            await _webView.EnsureCoreWebView2Async(env);

            var core = _webView.CoreWebView2;
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
            core.Settings.IsStatusBarEnabled = false;

            // Strict loopback-only navigation policy: cancel ALL clearnet, external, or file:// URLs
            core.NavigationStarting += (_, e) =>
            {
                if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var uri))
                {
                    e.Cancel = true;
                    return;
                }
                var expectedPort = LoadSessionDescriptor()?.Port ?? _defaultGuiPort;
                if (uri.Scheme != "http" || uri.Host != "127.0.0.1" || uri.Port != expectedPort)
                {
                    e.Cancel = true;
                }
            };

            // Grant microphone capture strictly to authenticated 127.0.0.1:<guiPort> origin for PQ VoIP calls
            core.PermissionRequested += (_, e) =>
            {
                var expectedPort = LoadSessionDescriptor()?.Port ?? _defaultGuiPort;
                if (e.PermissionKind == CoreWebView2PermissionKind.Microphone &&
                    Uri.TryCreate(e.Uri, UriKind.Absolute, out var uri) &&
                    uri.Scheme == "http" && uri.Host == "127.0.0.1" && uri.Port == expectedPort)
                {
                    e.State = CoreWebView2PermissionState.Allow;
                }
                else
                {
                    e.State = CoreWebView2PermissionState.Deny;
                }
            };

            core.WebMessageReceived += async (_, e) => await HandleWebMessageAsync(e.WebMessageAsJson);

            var script = BuildSessionInjectionScript();
            if (!string.IsNullOrEmpty(script))
            {
                await core.AddScriptToExecuteOnDocumentCreatedAsync(script);
            }

            var targetPort = LoadSessionDescriptor()?.Port ?? _defaultGuiPort;
            core.Navigate($"http://127.0.0.1:{targetPort}/");
        }

        private async Task HandleWebMessageAsync(string rawJson)
        {
            try
            {
                using var doc = JsonDocument.Parse(rawJson);
                var root = doc.RootElement;
                if (!root.TryGetProperty("op", out var opProp)) return;
                var op = opProp.GetString() ?? "";
                var reqId = root.TryGetProperty("id", out var idProp) ? (idProp.GetString() ?? "") : "";

                if (op == "copy" && root.TryGetProperty("text", out var txtProp))
                {
                    Clipboard.SetText(txtProp.GetString() ?? "");
                    await ReplyNativeAsync(reqId, new { ok = true });
                }
                else if ((op == "keychainSet" || op == "dpapiSet") && root.TryGetProperty("secret", out var secProp))
                {
                    var ok = DpapiWrite(secProp.GetString() ?? "");
                    await ReplyNativeAsync(reqId, new { ok });
                }
                else if (op == "keychainGet" || op == "dpapiGet")
                {
                    var secret = DpapiRead();
                    await ReplyNativeAsync(reqId, new { ok = secret != null, secret = secret ?? "" });
                }
                else if (op == "keychainDelete" || op == "dpapiDelete")
                {
                    DpapiDelete();
                    await ReplyNativeAsync(reqId, new { ok = true });
                }
            }
            catch { }
        }

        private async Task ReplyNativeAsync(string reqId, object result)
        {
            if (string.IsNullOrEmpty(reqId) || _webView.CoreWebView2 == null) return;
            var sb = new StringBuilder(reqId.Length);
            foreach (var ch in reqId)
            {
                if (char.IsLetterOrDigit(ch) || ch == '_' || ch == '-') sb.Append(ch);
            }
            var json = JsonSerializer.Serialize(result);
            await _webView.CoreWebView2.ExecuteScriptAsync($"window.__ftNativeResolve && window.__ftNativeResolve('{sb}', {json});");
        }

        private void ShowControlWindow()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        private async Task LockVaultAsync()
        {
            if (_webView.CoreWebView2 != null)
            {
                await _webView.CoreWebView2.ExecuteScriptAsync("window.__ftLockVault && window.__ftLockVault();");
            }
        }

        private void CopyDestination()
        {
            foreach (var dir in CandidateDataDirs())
            {
                try
                {
                    var file = Path.Combine(dir, "destination.txt");
                    if (!File.Exists(file)) continue;
                    var dest = File.ReadAllText(file, Encoding.UTF8).Trim();
                    if (!string.IsNullOrEmpty(dest))
                    {
                        Clipboard.SetText(dest);
                        return;
                    }
                }
                catch { }
            }
        }

        private async Task ReloadSessionAsync()
        {
            if (_webView.CoreWebView2 == null) return;
            var script = BuildSessionInjectionScript();
            if (!string.IsNullOrEmpty(script))
            {
                await _webView.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(script);
            }
            var targetPort = LoadSessionDescriptor()?.Port ?? _defaultGuiPort;
            _webView.CoreWebView2.Navigate($"http://127.0.0.1:{targetPort}/");
        }

        private void QuitApp()
        {
            _allowExit = true;
            _trayIcon.Visible = false;
            Close();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _trayIcon.Dispose();
                _webView.Dispose();
                try
                {
                    if (Directory.Exists(_ephemeralProfileDir))
                        Directory.Delete(_ephemeralProfileDir, true);
                }
                catch { }
            }
            base.Dispose(disposing);
        }
    }

    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm());
        }
    }
}
