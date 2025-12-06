// src/backends/mod.rs
#[cfg(feature = "liboqs")]
pub mod liboqs_backend;
#[cfg(feature = "liboqs")]
pub use liboqs_backend::liboqs_backend as liboqs;

#[cfg(feature = "pure_rust")]
pub mod pure_rust_backend;
#[cfg(feature = "pure_rust")]
pub use pure_rust_backend::pure_rust_backend as pure_rust;

pub mod mock_backend;
pub use mock_backend::mock_backend as mock;