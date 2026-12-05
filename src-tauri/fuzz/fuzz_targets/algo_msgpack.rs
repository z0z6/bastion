#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    bastion_lib::fuzzing::algo_msgpack(data);
});
