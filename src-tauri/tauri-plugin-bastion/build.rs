// Brak komend wystawionych dla WebView: wtyczka jest wołana wyłącznie z Rusta,
// więc JavaScript nie ma żadnej drogi do odpakowania sekretu urządzenia.
const COMMANDS: &[&str] = &[];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).android_path("android").build();
}
