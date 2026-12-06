use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Patch,
    Options,
    Trace,
    Connect,
    Custom(String),
}

impl Method {
    pub fn parse(token: &str) -> Option<Self> {
        if !is_valid_token(token.as_bytes()) {
            return None;
        }
        Some(match token {
            "GET" => Self::Get,
            "HEAD" => Self::Head,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "DELETE" => Self::Delete,
            "PATCH" => Self::Patch,
            "OPTIONS" => Self::Options,
            "TRACE" => Self::Trace,
            "CONNECT" => Self::Connect,
            other => Self::Custom(other.to_owned()),
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
            Self::Options => "OPTIONS",
            Self::Trace => "TRACE",
            Self::Connect => "CONNECT",
            Self::Custom(s) => s.as_str(),
        }
    }

    #[inline]
    pub fn bit(&self) -> Option<u16> {
        match self {
            Self::Get => Some(1 << 0),
            Self::Head => Some(1 << 1),
            Self::Post => Some(1 << 2),
            Self::Put => Some(1 << 3),
            Self::Delete => Some(1 << 4),
            Self::Patch => Some(1 << 5),
            Self::Options => Some(1 << 6),
            Self::Trace => Some(1 << 7),
            Self::Connect => Some(1 << 8),
            Self::Custom(_) => None,
        }
    }

    #[inline]
    pub fn standard_index(&self) -> Option<usize> {
        match self {
            Self::Get => Some(0),
            Self::Head => Some(1),
            Self::Post => Some(2),
            Self::Put => Some(3),
            Self::Delete => Some(4),
            Self::Patch => Some(5),
            Self::Options => Some(6),
            Self::Trace => Some(7),
            Self::Connect => Some(8),
            Self::Custom(_) => None,
        }
    }

    pub const STANDARD_COUNT: usize = 9;
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// RFC 9110 §5.6.2 token character lookup table.
#[inline]
pub fn is_token_byte(b: u8) -> bool {
    matches!(
        b,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    )
}

#[inline]
pub fn is_valid_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_token_byte(b))
}
