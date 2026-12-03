//! seb-api — native control of Safe Exam Browser.
//!
//! Three surfaces, usable on their own or together:
//!
//! * [`Config`] — read/write `.seb` files, derive Config Key / Browser Exam Key.
//! * [`SebServer`] — drive a SEB Server (provision an exam, export a client config).
//! * [`Browser`] — read the page as Markdown and click/type inside a real
//!   Chrome/Chromium over the DevTools Protocol.
//!
//! `seb-api serve` exposes all of them as a local JSON HTTP server.

pub mod browser;
pub mod cdp;
pub mod config;
pub mod js;
pub mod serve;
pub mod server;
pub mod ws;

pub use browser::Browser;
pub use config::Config;
pub use server::SebServer;

pub const VERSION: &str = "0.1.0";
