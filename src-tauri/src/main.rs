// Bez okna konsoli na Windows (nieużywane, ale nieszkodliwe)
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    bastion_lib::run()
}
