#[test]
fn a_missing_helper_is_not_found() {
    assert!(vp_trust::beside_self("visipass-no-such-helper").is_none());
    assert!(vp_trust::trusted_program("visipass-no-such-helper").is_none());
}

#[cfg(unix)]
#[test]
fn system_programs_come_from_system_directories_only() {
    let env = vp_trust::trusted_program("env").expect("/usr/bin/env");
    assert_eq!(env, std::path::Path::new("/usr/bin/env"));
}

#[cfg(windows)]
mod windows {
    use std::path::PathBuf;

    /// A program with an embedded Authenticode signature on the CI image
    /// (most of System32 is catalog-signed, which a file check does not see).
    fn signed_program() -> PathBuf {
        let programs = vp_trust::program_files().expect("Program Files");
        [
            r"PowerShell\7\pwsh.exe",
            r"Git\cmd\git.exe",
            r"Google\Chrome\Application\chrome.exe",
        ]
        .iter()
        .map(|p| programs.join(p))
        .find(|p| p.is_file())
        .expect("a signed program on the runner")
    }

    #[test]
    fn program_files_is_the_system_one() {
        let dir = vp_trust::program_files().unwrap();
        assert!(dir.is_dir(), "{dir:?}");
        assert!(dir.ends_with("Program Files"), "{dir:?}");
    }

    #[test]
    fn a_signed_program_names_its_signer() {
        let program = signed_program();
        let signer = vp_trust::signer(&program).expect("verified signer");
        assert!(!signer.name.is_empty());
        assert!(signer.subject.contains(&signer.name), "{signer:?}");
    }

    #[test]
    fn a_tampered_copy_has_no_signer() {
        let program = signed_program();
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy.exe");
        let mut bytes = std::fs::read(&program).unwrap();
        // Inside the first section, which the Authenticode hash covers.
        bytes[0x400] ^= 0xFF;
        std::fs::write(&copy, &bytes).unwrap();
        assert!(vp_trust::signer(&copy).is_none());
        // An untouched copy is still signed: the signature is in the file.
        std::fs::copy(&program, &copy).unwrap();
        assert!(vp_trust::signer(&copy).is_some());
    }

    #[test]
    fn an_unsigned_program_has_no_signer() {
        // This test binary, built here.
        let me = std::env::current_exe().unwrap();
        assert!(vp_trust::signer(&me).is_none());
    }
}
