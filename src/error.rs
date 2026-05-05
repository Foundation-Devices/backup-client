#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("signing failed")]
    Signing,

    #[error("invalid key: {0}")]
    InvalidKey(&'static str),

    #[error("random number generator error")]
    Rng,

    #[error("system clock error")]
    Clock,
}
