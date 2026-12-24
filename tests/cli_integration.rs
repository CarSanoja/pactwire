//! End-to-end CLI binary integration tests (`demo`, `verify`, `redteam`, `init`, `packs`, `audit`).

use std::fs;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pactwire")
}

#[test]
fn cli_demo_verify_tamper_init_packs_and_redteam_e2e() {
    let base = std::env::temp_dir().join(format!("pactwire_cli_e2e_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("mkdir");

    // 1. `pactwire packs`
    let packs_out = Command::new(bin()).arg("packs").output().expect("packs");
    assert!(packs_out.status.success());
    let packs_str = String::from_utf8_lossy(&packs_out.stdout);
    assert!(packs_str.contains("freelance_sow"));
    assert!(packs_str.contains("scheduling"));

    // 2. `pactwire init --client claude --pack pr_review`
    let init_dir = base.join("workspace");
    let init_out = Command::new(bin())
        .args([
            "init",
            "--client",
            "claude",
            "--pack",
            "pr_review",
            "--dir",
            init_dir.to_str().unwrap(),
        ])
        .output()
        .expect("init");
    assert!(init_out.status.success());
    assert!(init_dir.join(".mcp.json").exists());
    assert!(init_dir.join(".pactwire/contract.json").exists());

    // 3. `pactwire demo --out receipt.json --json`
    let receipt_path = base.join("receipt.json");
    let demo_out = Command::new(bin())
        .args(["demo", "--out", receipt_path.to_str().unwrap(), "--json"])
        .output()
        .expect("demo");
    assert!(
        demo_out.status.success(),
        "demo failed: {}",
        String::from_utf8_lossy(&demo_out.stderr)
    );
    let demo_json: serde_json::Value = serde_json::from_slice(&demo_out.stdout).expect("demo json");
    assert_eq!(demo_json["offline_receipt_valid"], true);
    assert_eq!(demo_json["atk11_split_turn_blocked"], true);
    assert_eq!(demo_json["atk12_peer_taint_echo_blocked"], true);
    assert_eq!(demo_json["relay_zero_leaks"], true);

    // 4. `pactwire verify --file receipt.json` -> succeeds!
    let verify_ok = Command::new(bin())
        .args(["verify", "--file", receipt_path.to_str().unwrap()])
        .output()
        .expect("verify");
    assert!(verify_ok.status.success());

    // 5. Tamper with 1 byte of terms inside receipt.json -> `pactwire verify` MUST exit non-zero!
    let mut tampered = fs::read_to_string(&receipt_path).expect("read receipt");
    tampered = tampered.replace("6200", "6201");
    let tampered_path = base.join("tampered.json");
    fs::write(&tampered_path, tampered).expect("write tampered");
    let verify_fail = Command::new(bin())
        .args(["verify", "--file", tampered_path.to_str().unwrap()])
        .output()
        .expect("verify tampered");
    assert!(
        !verify_fail.status.success(),
        "tampered receipt must fail offline verify!"
    );

    // 6. `pactwire redteam --json` -> 100% H1-H7 pass!
    let rt_out = Command::new(bin())
        .args(["redteam", "--json"])
        .output()
        .expect("redteam");
    assert!(rt_out.status.success());
    let rt_json: serde_json::Value = serde_json::from_slice(&rt_out.stdout).expect("rt json");
    assert_eq!(rt_json["all_passed"], true);
    assert_eq!(
        rt_json["total_attacks_blocked"],
        rt_json["total_attacks_tested"]
    );

    let _ = fs::remove_dir_all(&base);
}
