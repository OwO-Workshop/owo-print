//! Pure-Rust domain primitives and fail-closed LAN validators for OwO Print.

pub mod lan_ip;
pub mod printer_id;

pub use lan_ip::{LanIpError, LanIpValidator, LanPrinterIp};
pub use printer_id::{PrinterId, PrinterIdError};
