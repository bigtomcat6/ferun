//! Second local rlib in the tracked preflight workspace.

pub fn core_marker(input: u32) -> u32 {
    input + 3
}

pub fn write_count(value: u32) -> String {
    let mut buffer = itoa::Buffer::new();
    buffer.format(value).to_owned()
}
