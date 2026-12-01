//! Client Interception Script Generators.
//!
//! Clean Architecture: Application Service / Code Generator.
//! Exports production-ready Playwright (TS/Py), Puppeteer, and mitmproxy interceptors
//! with Nov 2–Dec 1 bloat suppression, Firefox/Camoufox hardening, and optional local asset disk caching.

mod interceptors;
mod playwright;

pub struct ScriptGenerator;

impl ScriptGenerator {
    /// Generates Playwright TypeScript persistent-context launcher backed by Proxy Guard.
    /// Does NOT enable `page.route()` by default so Chromium's HTTP disk cache and TLS fingerprint stay intact.
    pub fn playwright_ts() -> String {
        playwright::playwright_ts()
    }

    /// Generates Playwright Python persistent-context launcher backed by Proxy Guard.
    /// Does NOT enable `page.route()` by default so Chromium's HTTP disk cache and TLS fingerprint stay intact.
    pub fn playwright_py() -> String {
        playwright::playwright_py()
    }

    /// Generates Puppeteer Node.js route interception code.
    pub fn puppeteer_ts() -> String {
        interceptors::puppeteer_ts()
    }

    /// Generates mitmproxy Python addon script.
    pub fn mitmproxy_py() -> String {
        interceptors::mitmproxy_py()
    }
}
