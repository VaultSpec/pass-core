//! Git signs commits (and tags) with an SSH key from Pass, through Pass's SSH agent (a port of the Mac's GitSigning).
//! Git runs a small script instead of ssh-keygen that points it at the agent's socket, so git keeps working the same
//! with any other SSH setup. Turning it off puts back what was there before.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub enabled: bool,
    pub signs_tags: bool,
    pub public_key: Option<String>,
    pub email: Option<String>,
    /// What else signs commits, when something does.
    pub other_setup: Option<String>,
    pub restores_previous: bool,
}

pub struct GitSigning {
    /// The SSH agent's socket.
    pub socket_path: PathBuf,
    /// Where the script and the remembered settings are kept.
    pub support_dir: PathBuf,
    /// Extra environment for git (HOME, GIT_CONFIG_GLOBAL in tests).
    pub environment: BTreeMap<String, String>,
}

const SETTINGS: [&str; 5] = ["gpg.format", "user.signingkey", "gpg.ssh.program", "commit.gpgsign", "tag.gpgsign"];

fn find(program: &str, fallback: &[&str]) -> Option<PathBuf> {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join(program)).collect::<Vec<_>>())
        .unwrap_or_default()
        .into_iter()
        .chain(fallback.iter().map(PathBuf::from))
        .find(|p| p.is_file())
}

/// The git people use in Terminal: on the Mac, Homebrew's if there is one, else Apple's (an app's PATH has neither).
pub fn git_path() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        return ["/opt/homebrew/bin/git", "/usr/local/bin/git", "/usr/bin/git"].iter().map(PathBuf::from).find(|p| p.is_file());
    }
    find("git", &["/usr/bin/git", "/usr/local/bin/git"])
}

/// On the Mac, Apple's, which talks to the agent the way git expects.
pub fn ssh_keygen_path() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        return Some(PathBuf::from("/usr/bin/ssh-keygen")).filter(|p| p.is_file());
    }
    find("ssh-keygen", &["/usr/bin/ssh-keygen"])
}

const NO_GIT: &str = if cfg!(target_os = "macos") {
    "Git isn't installed. Install it with `xcode-select --install` or Homebrew."
} else {
    "Git isn't installed. Install it with your package manager, for example: sudo apt install git"
};

const NO_KEYGEN: &str = if cfg!(target_os = "macos") {
    "ssh-keygen isn't on this Mac."
} else {
    "ssh-keygen isn't installed. Install OpenSSH: sudo apt install openssh-client"
};

/// Runs a program; its exit status and output (stdout then stderr).
pub fn run(program: &Path, args: &[&str], environment: &BTreeMap<String, String>, input: Option<&[u8]>) -> Result<(i32, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .envs(environment)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Couldn't run {}: {e}", program.display()))?;
    if let (Some(data), Some(mut stdin)) = (input, child.stdin.take()) {
        let _ = stdin.write_all(data);
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    Ok((out.status.code().unwrap_or(-1), text))
}

impl GitSigning {
    pub fn new(socket_path: PathBuf, support_dir: PathBuf) -> GitSigning {
        GitSigning { socket_path, support_dir, environment: BTreeMap::new() }
    }

    pub fn program_path(&self) -> PathBuf {
        self.support_dir.join("ssh-keygen-vaultspec")
    }

    pub fn allowed_signers_path(&self) -> PathBuf {
        self.support_dir.join("allowed_signers")
    }

    fn previous_path(&self) -> PathBuf {
        self.support_dir.join("previous-git-signing.json")
    }

    fn git(&self, args: &[&str]) -> Result<(i32, String), String> {
        let git = git_path().ok_or(NO_GIT)?;
        run(&git, args, &self.environment, None)
    }

    fn get(&self, name: &str) -> Result<Option<String>, String> {
        let (status, out) = self.git(&["config", "--global", "--get", name])?;
        // 1: not set
        Ok((status == 0).then(|| out.trim().to_string()).filter(|v| !v.is_empty()))
    }

    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        let (status, out) = self.git(&["config", "--global", name, value])?;
        if status == 0 { Ok(()) } else { Err(format!("Git: {}", out.trim())) }
    }

    fn unset(&self, name: &str) -> Result<(), String> {
        let (status, out) = self.git(&["config", "--global", "--unset-all", name])?;
        // 5: wasn't set
        if status == 0 || status == 5 { Ok(()) } else { Err(format!("Git: {}", out.trim())) }
    }

    pub fn status(&self) -> Result<Status, String> {
        let program = self.get("gpg.ssh.program")?;
        let ours = program.as_deref() == Some(&*self.program_path().to_string_lossy());
        let commit = self.get("commit.gpgsign")?.is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let format = self.get("gpg.format")?.unwrap_or_else(|| "openpgp".into());
        let other = (commit && !ours).then(|| {
            if program.as_deref().is_some_and(|p| p.contains("op-ssh-sign")) {
                "Git signs commits with 1Password.".to_string()
            } else if format == "ssh" {
                "Git signs commits with another SSH key setup.".into()
            } else {
                "Git signs commits with GPG.".into()
            }
        });
        Ok(Status {
            enabled: commit && ours,
            signs_tags: self.get("tag.gpgsign")?.is_some_and(|v| v.eq_ignore_ascii_case("true")),
            public_key: self.get("user.signingkey")?.and_then(|k| k.strip_prefix("key::").map(String::from)),
            email: self.get("user.email")?,
            other_setup: other,
            restores_previous: self.previous_path().exists(),
        })
    }

    pub fn enable(&self, public_key: &str, sign_tags: bool) -> Result<(), String> {
        let key = public_key.trim();
        if crate::sshkey::fingerprint(key).is_none() {
            return Err("That isn't an SSH public key.".into());
        }
        self.back_up_config()?;
        self.remember_previous()?;
        self.write_program()?;
        self.set("gpg.format", "ssh")?;
        self.set("user.signingkey", &format!("key::{key}"))?;
        self.set("gpg.ssh.program", &self.program_path().to_string_lossy())?;
        self.set("commit.gpgsign", "true")?;
        if sign_tags { self.set("tag.gpgsign", "true")? } else { self.unset("tag.gpgsign")? }
        self.trust(key)
    }

    pub fn disable(&self) -> Result<(), String> {
        if self.get("gpg.ssh.program")?.as_deref() != Some(&*self.program_path().to_string_lossy()) {
            return Ok(());
        }
        let previous: Option<BTreeMap<String, Option<String>>> = std::fs::read(self.previous_path()).ok().and_then(|d| serde_json::from_slice(&d).ok());
        for name in SETTINGS {
            match previous.as_ref().and_then(|p| p.get(name).cloned().flatten()) {
                Some(value) => self.set(name, &value)?,
                None => self.unset(name)?,
            }
        }
        if previous.is_none() && self.get("gpg.ssh.allowedSignersFile")?.as_deref() == Some(&*self.allowed_signers_path().to_string_lossy()) {
            self.unset("gpg.ssh.allowedSignersFile")?;
        }
        let _ = std::fs::remove_file(self.previous_path());
        Ok(())
    }

    fn remember_previous(&self) -> Result<(), String> {
        if self.get("gpg.ssh.program")?.as_deref() == Some(&*self.program_path().to_string_lossy()) {
            return Ok(());
        }
        let mut values: BTreeMap<String, Option<String>> = BTreeMap::new();
        for name in SETTINGS {
            values.insert(name.into(), self.get(name)?);
        }
        std::fs::create_dir_all(&self.support_dir).map_err(|e| e.to_string())?;
        if values.values().any(Option::is_some) {
            std::fs::write(self.previous_path(), serde_json::to_vec(&values).unwrap_or_default()).map_err(|e| e.to_string())?;
        } else {
            let _ = std::fs::remove_file(self.previous_path());
        }
        Ok(())
    }

    /// Lets `git log --show-signature` verify our signatures: adds the key to the allowed signers file.
    fn trust(&self, public_key: &str) -> Result<(), String> {
        let email = self.get("user.email")?.unwrap_or_else(|| "*".into());
        let existing = self.get("gpg.ssh.allowedSignersFile")?;
        let file = match &existing {
            Some(p) => PathBuf::from(p.strip_prefix("~/").map(|rest| super::home().join(rest).to_string_lossy().into_owned()).unwrap_or_else(|| p.clone())),
            None => self.allowed_signers_path(),
        };
        let parts: Vec<&str> = public_key.split_whitespace().collect();
        if parts.len() < 2 {
            return Ok(());
        }
        let mut text = std::fs::read_to_string(&file).unwrap_or_default();
        if !text.contains(&format!("{} {}", parts[0], parts[1])) {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text += &format!("{email} namespaces=\"git\" {} {}\n", parts[0], parts[1]);
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
            std::fs::write(&file, text).map_err(|e| e.to_string())?;
        }
        if existing.is_none() {
            self.set("gpg.ssh.allowedSignersFile", &self.allowed_signers_path().to_string_lossy())?;
        }
        Ok(())
    }

    /// The script git runs instead of ssh-keygen.
    pub fn program_text(&self) -> String {
        let keygen = ssh_keygen_path().unwrap_or_else(|| PathBuf::from("/usr/bin/ssh-keygen"));
        let quote = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', "'\\''"));
        format!(
            "#!/bin/sh\n# VaultSpec Pass: git signs commits and tags with SSH keys from Pass, through its SSH agent.\nSSH_AUTH_SOCK={} exec {} \"$@\"\n",
            quote(&self.socket_path),
            quote(&keygen)
        )
    }

    fn write_program(&self) -> Result<(), String> {
        std::fs::create_dir_all(&self.support_dir).map_err(|e| e.to_string())?;
        let path = self.program_path();
        let text = self.program_text();
        if std::fs::read_to_string(&path).ok().as_deref() != Some(&text) {
            std::fs::write(&path, &text).map_err(|e| e.to_string())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn config_path(&self) -> PathBuf {
        if let Some(p) = self.environment.get("GIT_CONFIG_GLOBAL") {
            return PathBuf::from(p);
        }
        self.environment.get("HOME").map(PathBuf::from).unwrap_or_else(super::home).join(".gitconfig")
    }

    /// Keeps the config as it was before Pass first changed it.
    fn back_up_config(&self) -> Result<(), String> {
        let config = self.config_path();
        let backup = config.with_file_name(format!("{}.before-vaultspec", config.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
        if config.exists() && !backup.exists() {
            std::fs::copy(&config, &backup).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Signs a test message through the agent and checks the signature, as git would. Asks for approval.
    pub fn test(&self, public_key: &str) -> Result<(), String> {
        let key = public_key.trim();
        self.write_program()?;
        let keygen = ssh_keygen_path().ok_or(NO_KEYGEN)?;
        let dir = std::env::temp_dir().join(format!("vsp-sign-{}", crate::encoding::random::<4>().iter().map(|b| format!("{b:02x}")).collect::<String>()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let result = (|| {
            let key_file = dir.join("key.pub");
            let message = dir.join("message");
            std::fs::write(&key_file, format!("{key}\n")).map_err(|e| e.to_string())?;
            std::fs::write(&message, b"VaultSpec Pass signing test\n").map_err(|e| e.to_string())?;
            let (status, out) = run(&self.program_path(), &["-Y", "sign", "-n", "git", "-U", "-f", &key_file.to_string_lossy(), &message.to_string_lossy()], &BTreeMap::new(), None)?;
            if status != 0 {
                return Err(if out.contains("agent refused") || out.contains("communication with agent failed") { "The signature wasn't approved.".into() } else { out.trim().to_string() });
            }
            let signers = dir.join("signers");
            std::fs::write(&signers, format!("test {key}\n")).map_err(|e| e.to_string())?;
            let data = std::fs::read(&message).map_err(|e| e.to_string())?;
            let sig = dir.join("message.sig");
            let (verified, out) = run(&keygen, &["-Y", "verify", "-f", &signers.to_string_lossy(), "-I", "test", "-n", "git", "-s", &sig.to_string_lossy()], &BTreeMap::new(), Some(&data))?;
            if verified == 0 { Ok(()) } else { Err(out.trim().to_string()) }
        })();
        let _ = std::fs::remove_dir_all(&dir);
        result
    }
}
