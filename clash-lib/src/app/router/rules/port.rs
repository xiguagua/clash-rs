use crate::{
    app::router::rules::RuleMatcher, config::internal::rule::PortRange,
    session::Session,
};

#[derive(Clone)]
pub struct Port {
    pub ports: Vec<PortRange>,
    pub raw: String,
    pub target: String,
    pub is_src: bool,
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} port {}",
            self.target,
            if self.is_src { "src" } else { "dst" },
            self.raw
        )
    }
}

impl RuleMatcher for Port {
    fn apply(&self, sess: &Session) -> bool {
        let p = if self.is_src {
            sess.source.port()
        } else {
            sess.destination.port()
        };
        self.ports.iter().any(|range| range.contains(p))
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.raw.clone()
    }

    fn type_name(&self) -> &str {
        if self.is_src { "SRC-PORT" } else { "DST-PORT" }
    }
}
