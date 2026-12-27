using VaultSpec.Pass.Core;

int failures = 0;
void Check(string what, bool ok) { Console.WriteLine($"  {(ok ? "✓" : "✗")} {what}"); if (!ok) failures++; }
void Throws<T>(string what, Action run) where T : Exception {
    try { run(); Check($"{what} (no error)", false); }
    catch (T) { Check(what, true); }
    catch (Exception e) { Check($"{what} (got {e.GetType().Name}: {e.Message})", false); }
}

Console.WriteLine("pass-ffi from C#");

var types = PassCore.ItemTypes();
Check("21 item types", types.Length == 21);
var login = types.First(t => t.wire == "login");
Check("login has username, concealed password and a one-time code", login.fields.Select(f => f.key).SequenceEqual(new[] { "username", "password", "totp" }) && login.fields[1].secret && login.fields[2].kind == "totp");

var code = PassCore.TotpCode("JBSWY3DPEHPK3PXP");
Check("one-time code from a setup key", code is { code.Length: 6, period: 30 } && code.secondsLeft is >= 1 and <= 30);
Check("not a setup key gives null", PassCore.TotpCode("not base32 !") == null);
Check("explains Google Authenticator exports", PassCore.TotpProblem("otpauth-migration://offline?data=x")?.Contains("Google Authenticator") == true);

var sources = PassCore.ImportSources();
Check("18 apps to import from, 1Password first with 1PUX", sources.Length == 18 && sources[0].id == "1password" && sources[0].formats[0].extensions.Contains("1pux"));
var csv = System.Text.Encoding.UTF8.GetBytes("Title,URL,Username,Password,Notes,OTPAuth\n");
Check("an Apple Passwords file is recognised", PassCore.DetectImport("Passwords.csv", csv) is { source: "apple", format: "csv" });
Check("a CSV isn't a protected export", !PassCore.IsEncryptedExport(csv));
Check("export file names", PassCore.ExportFileName(ExportKind.Json, true).EndsWith("-encrypted.json") && PassCore.ExportPasswordMin() == 10);

var dir = Path.Combine(Path.GetTempPath(), "pass-ffi-" + Guid.NewGuid().ToString("N"));
var keyring = new MemoryKeyring();
var config = new AppConfig("http://127.0.0.1:9", "http://127.0.0.1:9", "Windows", dir, "");
using (var app = new PassApp(config, keyring)) {
    Check("a new app is signed out", app.State() is AppState.SignedOut);
    Throws<PassException.SignedOut>("unlocking while signed out", () => app.Unlock("x"));
    Throws<PassException.Locked>("listing vaults while locked", () => app.Vaults());
    Throws<PassException.Offline>("signing in with no connection", () => app.SignIn("alex", "password"));
    Throws<PassException.Locked>("setting a PIN while locked", () => app.SetPin("123456", PinMode.AtStart, false));
    Throws<PassException.Locked>("account settings while locked", () => app.AccountInfo());
    Throws<PassException.Locked>("two-step sign-in while locked", () => app.TwoStep());
    Throws<PassException.Locked>("changing the account password while locked", () => app.ChangeAccountPassword("a", "b"));
    Throws<PassException.Locked>("password health while locked", () => app.PasswordHealth(30));
    Throws<PassException.Locked>("the breach check while locked", () => app.CheckBreaches(new NoProgress()));
    Throws<PassException.Locked>("reading an import while locked", () => app.ReadImport("apple", "csv", "Passwords.csv", csv, null));
    Throws<PassException.Locked>("exporting while locked", () => app.ExportVaults(ExportKind.Csv, new[] { "v" }, null));
    Throws<PassException.Locked>("SSH keys while locked", () => app.SshKeys());
    Throws<PassException.Locked>("SSH agent settings while locked", () => app.SshSettings());
    Check("the SSH agent isn't running until started", !app.SshAgentRunning());
    Throws<PassException.Locked>("vault sharing while locked", () => app.VaultSharing("v"));
    Throws<PassException.Locked>("organisations while locked", () => app.Organisations());
    Throws<PassException.Locked>("item links while locked", () => app.ItemLinks(null));
    app.ReportItemUse("i", ItemUse.Copied);
    keyring.Set("pass-refresh", "old");
    app.SignOut();
    Check("signing out clears the keyring through the callback", keyring.Get("pass-refresh") == null && keyring.Deletes > 0);
}
Check("signing out erased the local data folder", !Directory.Exists(dir));

var newKey = PassCore.GenerateSshKey("alex@windows");
Check("a new SSH key is an OpenSSH Ed25519 key", newKey.privateKey.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----") && newKey.publicKey.StartsWith("ssh-ed25519 ") && newKey.publicKey.EndsWith(" alex@windows"));
Check("its public key reads back", PassCore.SshKeyInfo(newKey.publicKey) is { kind: "Ed25519" });

Check("sharing roles, least first", PassCore.SharingRoles().SequenceEqual(new[] { VaultRole.Viewer, VaultRole.Editor, VaultRole.Admin }));
Check("role names", PassCore.VaultRoleName(VaultRole.Editor) == "Can edit" && PassCore.VaultRoleHint(VaultRole.Admin) == "Also shares the vault and manages people");
Check("link addresses", PassCore.ParseLinkEmails("A@x.com, b@y.org") is { Length: 2 } && PassCore.ParseLinkEmails("nope") == null);

Console.WriteLine(failures == 0 ? "All passed." : $"{failures} failed.");
return failures == 0 ? 0 : 1;

class MemoryKeyring : Keyring {
    readonly Dictionary<string, string> entries = new();
    public int Deletes;
    public string? Get(string name) { lock (entries) return entries.TryGetValue(name, out var v) ? v : null; }
    public void Set(string name, string value) { lock (entries) entries[name] = value; }
    public void Delete(string name) { lock (entries) { entries.Remove(name); Deletes++; } }
}

class NoProgress : BreachProgress {
    public bool Progress(double done) => false;
}
