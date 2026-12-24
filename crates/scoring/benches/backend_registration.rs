//! Run `cargo bench -p scoring --bench backend_registration` to time
//! cloning prebuilt configurations, registering them and dropping each state.

use std::{
    hint::black_box,
    io::{self, Write as _},
    time::Instant,
};

use scoring::{BackendConfig, BackendKind, CoreError, GridState, ProviderKind};

/// Reports elapsed time for warmed batches of unique backend registrations.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut output = io::stdout().lock();
    writeln!(output, "backends,batch,iterations,elapsed_ns")?;

    for count in [1_usize, 16, 32, 33, 64, 128, 512, 1_024, 2_048] {
        let configs: Vec<_> = (0..count)
            .map(|index| {
                BackendConfig::new(
                    format!("backend-{index}"),
                    0.001,
                    0.002,
                    format!("http://backend-{index}.example"),
                    BackendKind::Local,
                    ProviderKind::OpenAi,
                    None,
                )
            })
            .collect();

        let iterations = 16_384_usize.checked_div(count).unwrap_or(1);
        run_batch(&configs, iterations)?;

        for batch in 1..=9 {
            let start = Instant::now();
            run_batch(&configs, iterations)?;
            let elapsed = start.elapsed().as_nanos();
            writeln!(output, "{count},{batch},{iterations},{elapsed}")?;
        }
    }

    Ok(())
}

/// Keeps input generation and output outside the measured interval.
fn run_batch(configs: &[BackendConfig], iterations: usize) -> Result<(), CoreError> {
    for _ in 0..iterations {
        let mut state = GridState::new();
        for config in black_box(configs) {
            state.add_backend(config.clone())?;
        }
        black_box(state);
    }

    Ok(())
}
