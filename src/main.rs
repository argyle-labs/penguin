//! Subprocess entrypoint for the penguin plugin (see the crate docs for what
//! it contributes). A `[[bin]]` that owns no runtime and reaches orca only
//! through the socket.

plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    Plugin::named("penguin")
        .version(env!("CARGO_PKG_VERSION"))
        .diagnostics(penguin::registration::PenguinDiagnostics)
        .backend(
            penguin::registration::backup_backend_def(),
            Box::new(penguin::registration::backup_dispatcher),
        )
        .serve()
}
