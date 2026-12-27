//! The messages between the supervisor and the helper: one request and one answer for
//! each connection, as JSON after its length.

use std::{
    io::{self, Read, Write},
    path::PathBuf,
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use xqua_os::{Error, IpcEndpoint, LocalIpcStream, Result};

use crate::{HostStatus, JobHost, Secret, UserIdentity};

/// A registration has about 5 KB.
const MAX_REQUEST: usize = 64 * 1024;
const MAX_ANSWER: usize = 4 * 1024 * 1024;

/// It has no `Debug`, because one of them holds a registration.
#[derive(Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Request {
    Prepare {
        user: UserIdentity,
    },
    Start {
        name: String,
        registration: String,
        xcode: Option<String>,
    },
    Allow {
        name: String,
    },
    Refuse {
        name: String,
        reason: String,
    },
    Promote {
        name: String,
    },
    Clean {
        name: String,
    },
    Forget {
        org: String,
    },
    Status,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Answer {
    Done,
    Status(HostStatus),
    Error {
        code: String,
        message: String,
        exit: i32,
    },
}

pub(crate) fn send(stream: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let text = serde_json::to_vec(message)?;
    let length = u32::try_from(text.len()).map_err(|_| io::ErrorKind::FileTooLarge)?;
    let mut frame = length.to_le_bytes().to_vec();
    frame.extend(text);
    stream.write_all(&frame)?;
    stream.flush()
}

fn receive<T: DeserializeOwned>(stream: &mut impl Read, limit: usize) -> io::Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a message has {length} bytes, and {limit} are allowed"),
        ));
    }
    let mut text = vec![0; length];
    stream.read_exact(&mut text)?;
    // The error of the parser could quote a registration.
    serde_json::from_slice(&text)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a message is not understood"))
}

pub(crate) fn receive_request(stream: &mut impl Read) -> io::Result<Request> {
    receive(stream, MAX_REQUEST)
}

/// The helper of this machine, as the supervisor sees it.
pub struct HelperClient {
    socket: PathBuf,
    /// The id of the user that the helper runs as.
    owner: u32,
}

impl HelperClient {
    /// The helper that `setup` installed.
    pub fn new() -> Self {
        Self::at(super::socket(&crate::macos::Places::real()), 0)
    }

    pub(crate) fn at(socket: PathBuf, owner: u32) -> Self {
        Self { socket, owner }
    }

    fn ask(&self, request: &Request) -> Result<Answer> {
        let endpoint = IpcEndpoint::UnixSocket(self.socket.clone());
        let answer = LocalIpcStream::connect_to_user(&endpoint, self.owner).and_then(|stream| {
            let mut stream = stream;
            stream.set_read_timeout(Some(std::time::Duration::from_secs(90)))?;
            send(&mut stream, request)?;
            receive(&mut stream, MAX_ANSWER)
        });
        match answer {
            Ok(Answer::Error {
                code,
                message,
                exit,
            }) => Err(Error::new(code, exit, message)),
            Ok(answer) => Ok(answer),
            Err(error) => Err(Error::operational(
                "machine.helper",
                format!("the helper does not answer: {error}; run `sudo xqua machine setup`"),
            )),
        }
    }

    /// Use the caches of `org` no more, see [`crate::Caches::forget`].
    pub fn forget(&self, org: &str) -> Result<()> {
        let org = org.to_string();
        self.done(&Request::Forget { org })
    }

    fn done(&self, request: &Request) -> Result<()> {
        self.ask(request).map(drop)
    }
}

impl Default for HelperClient {
    fn default() -> Self {
        Self::new()
    }
}

impl JobHost for HelperClient {
    fn prepare(&self, user: &UserIdentity) -> Result<()> {
        let user = user.clone();
        self.done(&Request::Prepare { user })
    }

    fn start(&self, name: &str, registration: &Secret, xcode: Option<&str>) -> Result<()> {
        self.done(&Request::Start {
            name: name.to_string(),
            registration: registration.expose().to_string(),
            xcode: xcode.map(String::from),
        })
    }

    fn allow(&self, name: &str) -> Result<()> {
        let name = name.to_string();
        self.done(&Request::Allow { name })
    }

    fn refuse(&self, name: &str, reason: &str) -> Result<()> {
        let (name, reason) = (name.to_string(), reason.to_string());
        self.done(&Request::Refuse { name, reason })
    }

    fn promote(&self, name: &str) -> Result<()> {
        let name = name.to_string();
        self.done(&Request::Promote { name })
    }

    fn clean(&self, name: &str) -> Result<()> {
        let name = name.to_string();
        self.done(&Request::Clean { name })
    }

    fn status(&self) -> Result<HostStatus> {
        match self.ask(&Request::Status)? {
            Answer::Status(status) => Ok(status),
            _ => Err(Error::operational(
                "machine.helper",
                "the helper gave another answer than its status",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_and_damaged_messages_are_refused_without_quoting_them() {
        let request = |text: &[u8]| {
            let mut frame = (text.len() as u32).to_le_bytes().to_vec();
            frame.extend(text);
            receive_request(&mut frame.as_slice())
        };
        assert!(request(br#"{"request":"status"}"#).is_ok());
        for text in [
            &br#"{"request":"start","name":"n","registration":{"secret":1},"xcode":null}"#[..],
            br#"{"request":"secret"}"#,
            br#"{"request":"clean","name":"n","program":"secret"}"#,
            br#"{"request":"clean"}"#,
            b"",
        ] {
            let error = request(text).err().expect("refused");
            assert!(!error.to_string().contains("secret"), "{error}");
        }
        // Only the length arrives. Nothing is reserved for it.
        let long = (MAX_REQUEST as u32 + 1).to_le_bytes();
        let error = receive_request(&mut long.as_slice()).err().expect("long");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
