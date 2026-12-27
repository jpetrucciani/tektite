use std::path::Path;
use std::process::{Command, Output};

pub fn run(binary: &Path) -> Output {
    // Sandboxed Linux hosts can deny TSan's attempt to disable ASLR. Retry only
    // this pre-main mapping failure with a fresh layout, never a race report.
    let mut retries = 64;
    loop {
        let output = Command::new(binary).output().expect("run tsan");
        if retries == 0
            || !output.stderr.starts_with(
                b"FATAL: ThreadSanitizer: encountered an incompatible memory layout but was unable to disable ASLR",
            )
        {
            return output;
        }
        retries -= 1;
    }
}
