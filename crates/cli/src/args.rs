//! Strict command-line parsing: an option the command does not know is an error,
//! never silently ignored.

use std::str::FromStr;

use crate::Fail;

/// The options one command accepts.
pub struct Spec {
    /// Options that take a value.
    pub values: Vec<&'static str>,
    /// Options that may be given more than once.
    pub repeatable: &'static [&'static str],
    /// Options without a value.
    pub switches: &'static [&'static str],
}

pub struct Args {
    values: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

pub fn parse(spec: &Spec, raw: &[String]) -> Result<Args, Fail> {
    let mut args = Args {
        values: vec![],
        switches: vec![],
    };
    let mut rest = raw.iter();
    while let Some(arg) = rest.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_owned())),
            _ => (arg.as_str(), None),
        };
        if let Some(&switch) = spec.switches.iter().find(|s| **s == name) {
            if inline.is_some() {
                return Err(Fail::Usage(format!("{name} takes no value")));
            }
            if args.switches.contains(&switch) {
                return Err(Fail::Usage(format!("{name} is given twice")));
            }
            args.switches.push(switch);
        } else if let Some(&option) = spec.values.iter().find(|s| **s == name) {
            let value = match inline {
                Some(value) => value,
                None => match rest.next() {
                    Some(value) if !value.starts_with("--") => value.clone(),
                    _ => return Err(Fail::Usage(format!("{name} needs a value"))),
                },
            };
            if args.get(option).is_some() && !spec.repeatable.contains(&option) {
                return Err(Fail::Usage(format!("{name} is given twice")));
            }
            args.values.push((option, value));
        } else if name.starts_with("--") {
            return Err(Fail::Usage(format!("unknown option {name}")));
        } else {
            return Err(Fail::Usage(format!("unexpected argument {arg:?}")));
        }
    }
    Ok(args)
}

impl Args {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.values
            .iter()
            .filter(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.switches.contains(&name)
    }

    pub fn require(&self, name: &str) -> Result<&str, Fail> {
        self.get(name)
            .ok_or_else(|| Fail::Usage(format!("{name} is required")))
    }

    pub fn or<'a>(&'a self, name: &str, default: &'a str) -> &'a str {
        self.get(name).unwrap_or(default)
    }

    pub fn parsed<T: FromStr>(&self, name: &str) -> Result<Option<T>, Fail> {
        self.get(name)
            .map(|v| {
                v.parse()
                    .map_err(|_| Fail::Usage(format!("{name}: cannot read {v:?}")))
            })
            .transpose()
    }
}
