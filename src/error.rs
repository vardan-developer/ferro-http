use std::fmt;
use std::io;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Config(String),
    Tls(String),
    Protocol { status: u16, message: &'static str },
    RouteConflict(String),
    UnsupportedPlatform(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o error: {e}"),
            Error::Config(msg) => write!(f, "config error: {msg}"),
            Error::Tls(msg) => write!(f, "tls error: {msg}"),
            Error::Protocol { status, message } => {
                write!(f, "protocol error ({status}): {message}")
            }
            Error::RouteConflict(msg) => write!(f, "route conflict: {msg}"),
            Error::UnsupportedPlatform(msg) => write!(f, "unsupported platform: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Error::Io(err)
    }
}
