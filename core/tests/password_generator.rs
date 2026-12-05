use vigipastore_core::{generate_password, Error, PasswordOptions};

fn class(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        1
    } else if byte.is_ascii_lowercase() {
        2
    } else if byte.is_ascii_digit() {
        4
    } else if byte.is_ascii_punctuation() {
        8
    } else {
        0
    }
}

#[test]
fn default_generates_twenty_printable_ascii_characters_with_all_four_classes() {
    let password = generate_password(&PasswordOptions::default()).unwrap();
    assert_eq!(password.expose().len(), 20);
    let mut seen = 0;
    for byte in password.expose().bytes() {
        assert_ne!(class(byte), 0);
        seen |= class(byte);
    }
    assert_eq!(seen, 15);
    assert_eq!(format!("{password:?}"), "GeneratedPassword([REDACTED])");
}

#[test]
fn every_class_combination_is_enforced_at_minimum_and_configured_lengths() {
    for mask in 1u8..16 {
        for length in [mask.count_ones() as usize, 8, 10, 20, 73, 1024] {
            let options = PasswordOptions {
                length,
                uppercase: mask & 1 != 0,
                lowercase: mask & 2 != 0,
                digits: mask & 4 != 0,
                symbols: mask & 8 != 0,
            };
            let password = generate_password(&options).unwrap();
            assert_eq!(password.expose().len(), length);
            let mut seen = 0;
            for byte in password.expose().bytes() {
                let c = class(byte);
                assert_ne!(c, 0);
                assert_ne!(mask & c, 0);
                seen |= c;
            }
            assert_eq!(seen, mask);
        }
    }
}

#[test]
fn empty_or_impossible_configurations_are_rejected() {
    for options in [
        PasswordOptions {
            length: 0,
            ..Default::default()
        },
        PasswordOptions {
            length: 3,
            ..Default::default()
        },
        PasswordOptions {
            length: 20,
            uppercase: false,
            lowercase: false,
            digits: false,
            symbols: false,
        },
    ] {
        assert!(matches!(
            generate_password(&options),
            Err(Error::InvalidConfiguration)
        ));
    }
}

#[test]
fn excessive_lengths_are_rejected_without_attempting_allocation() {
    for length in [1025, usize::MAX] {
        assert!(matches!(
            generate_password(&PasswordOptions {
                length,
                ..Default::default()
            }),
            Err(Error::ResourceLimit)
        ));
    }
}
