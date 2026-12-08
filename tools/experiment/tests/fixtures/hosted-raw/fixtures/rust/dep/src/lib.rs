#[inline(never)]
pub fn marker(input: &str) -> String {
    let owed = input.len() + 7;
    format!("{input} {owed}")
}
