fn main() {
    // Deterministyczny Falcon-1024 (github.com/algorand/falcon, licencja MIT) –
    // ta sama implementacja, której używa go-algorand dla opcode `falcon_verify`.
    // FALCON_FPEMU=1 (z config.h) wymusza emulację FP => bit-identyczne podpisy
    // na x86_64, aarch64 i armv7.
    let files = [
        "codec.c", "common.c", "deterministic1024.c", "falcon.c", "fft.c", "fpr.c",
        "keygen.c", "rng.c", "shake.c", "sign.c", "vrfy.c",
    ];
    let mut b = cc::Build::new();
    for f in files {
        b.file(format!("falcon-c/{f}"));
        println!("cargo:rerun-if-changed=falcon-c/{f}");
    }
    b.include("falcon-c")
        .opt_level(3)
        .flag_if_supported("-fomit-frame-pointer")
        .flag_if_supported("-fstack-protector-strong")
        .flag_if_supported("-fno-strict-aliasing")
        .flag_if_supported("-Wno-unused-parameter")
        .define("_FORTIFY_SOURCE", Some("2"))
        .warnings(false)
        .compile("falcon_det");

    tauri_build::build()
}
