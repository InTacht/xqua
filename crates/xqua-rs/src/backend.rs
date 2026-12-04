use std::{fmt, str::FromStr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionBackend {
    Instrumented,
    Blackbox,
}

impl fmt::Display for ExecutionBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Instrumented => "instrumented",
            Self::Blackbox => "blackbox",
        })
    }
}

impl FromStr for ExecutionBackend {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "instrumented" => Ok(Self::Instrumented),
            "blackbox" => Ok(Self::Blackbox),
            other => Err(format!("unknown execution backend `{other}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_and_parse_roundtrip() {
        assert_eq!(ExecutionBackend::Instrumented.to_string(), "instrumented");
        assert_eq!(ExecutionBackend::Blackbox.to_string(), "blackbox");
        assert_eq!(
            "instrumented".parse::<ExecutionBackend>().unwrap(),
            ExecutionBackend::Instrumented
        );
        assert_eq!(
            "blackbox".parse::<ExecutionBackend>().unwrap(),
            ExecutionBackend::Blackbox
        );
        assert!("hypervisor".parse::<ExecutionBackend>().is_err());
    }
}
