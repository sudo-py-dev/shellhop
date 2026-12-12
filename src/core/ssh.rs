use crate::models::SshProfile;
use std::io;
use std::process::{Child, Command};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SshError {
    #[error("Enter a hostname or IP address")]
    InvalidHostname,
    #[error("Enter a valid SSH username")]
    InvalidUsername,
    #[error("Enter a port from 1 to 65535")]
    InvalidPort,
    #[error("Choose a valid UTF-8 identity file path")]
    InvalidIdentity,
}

pub struct SshSession<'a> {
    profile: &'a SshProfile,
}

impl<'a> SshSession<'a> {
    pub fn new(profile: &'a SshProfile) -> Self {
        Self { profile }
    }

    pub fn is_valid_hostname(host: &str) -> bool {
        if host.is_empty() || host.starts_with('-') || host.len() > 255 {
            return false;
        }
        if host.contains(':') {
            return host.parse::<std::net::Ipv6Addr>().is_ok();
        }
        host.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    }

    pub fn is_valid_username(user: &str) -> bool {
        if user.is_empty() || user.starts_with('-') || user.len() > 32 {
            return false;
        }
        // POSIX username standards: lowercase, digits, underscore, dot, hyphen.
        user.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
    }

    pub fn get_arguments(&self) -> Result<Vec<String>, SshError> {
        if !Self::is_valid_hostname(&self.profile.host) {
            return Err(SshError::InvalidHostname);
        }
        if !Self::is_valid_username(&self.profile.username) {
            return Err(SshError::InvalidUsername);
        }
        if self.profile.port == 0 {
            return Err(SshError::InvalidPort);
        }

        let mut args = vec![
            "ssh".to_string(),
            "-p".to_string(),
            self.profile.port.to_string(),
        ];

        if let Some(ref id_file) = self.profile.identity_file {
            args.push("-i".to_string());
            let path = id_file
                .to_str()
                .filter(|path| !path.is_empty() && !path.contains('\0'))
                .ok_or(SshError::InvalidIdentity)?;
            args.push(path.to_owned());
        }

        args.extend([
            "-l".into(),
            self.profile.username.clone(),
            "--".into(),
            self.profile.host.clone(),
        ]);

        Ok(args)
    }
}

pub fn spawn_ssh_in_terminal(args: &[String]) -> io::Result<Child> {
    match Command::new("xdg-terminal-exec")
        .arg("--")
        .args(args)
        .spawn()
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Command::new("x-terminal-emulator")
                .arg("-e")
                .args(args)
                .spawn()
        }
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_separate_openssh_arguments() {
        let mut profile = SshProfile {
            id: uuid::Uuid::nil(),
            name: "Test server".into(),
            host: "2001:db8::1".into(),
            port: 2222,
            username: "dev".into(),
            identity_file: Some("/test/key with spaces".into()),
        };
        assert_eq!(
            SshSession::new(&profile).get_arguments().unwrap(),
            [
                "ssh",
                "-p",
                "2222",
                "-i",
                "/test/key with spaces",
                "-l",
                "dev",
                "--",
                "2001:db8::1"
            ]
        );
        profile.host = "-bad".into();
        assert!(matches!(
            SshSession::new(&profile).get_arguments(),
            Err(SshError::InvalidHostname)
        ));
    }
}
