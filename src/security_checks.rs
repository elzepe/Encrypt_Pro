use windows::Win32::System::Diagnostics::Debug::IsDebuggerPresent;

/// Checks if the program is running under a debugger.
///
/// This is a simple but effective anti-debugging technique against casual analysis.
/// If a debugger is detected, the process terminates immediately and silently.
pub fn detect_debugger() {
    // The call to the Windows API must be inside an `unsafe` block.
    unsafe {
        if IsDebuggerPresent().as_bool() {
            // Exit immediately without running destructors or showing messages.
            // This confuses the analyst, who sees the program simply "die".
            std::process::exit(1);
        }
    }
}