use crate::{Error, Result};
use zeroize::{Zeroize, Zeroizing};

const MAX_LENGTH: usize = 1024;
const MAX_CANDIDATES: usize = 1024;
const MAX_SAMPLE_DRAWS: usize = 128;
const CLASSES: [&[u8]; 4] = [
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    b"abcdefghijklmnopqrstuvwxyz",
    b"0123456789",
    b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
];

/// Length and ASCII character classes. Every selected class must occur at least
/// once. Twenty characters is a default, not a fixed or minimum length.
#[derive(Clone, Copy, Debug)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
        }
    }
}

/// A generated password with explicit borrowed access and redacted diagnostics.
/// Drop wipes its owned buffer on a best-effort basis. Copies made by callers or
/// the OS are outside that guarantee. There is deliberately no Display or Clone.
pub struct GeneratedPassword(Zeroizing<String>);
impl GeneratedPassword {
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}
impl std::fmt::Debug for GeneratedPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GeneratedPassword([REDACTED])")
    }
}

/// Generate locally using only OS entropy; no password or random state is logged
/// or persisted. Invalid configurations are rejected before allocation/entropy.
pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedPassword> {
    generate_with_entropy(options, |bytes| {
        getrandom::getrandom(bytes).map_err(|_| Error::EntropyFailed)
    })
}

fn generate_with_entropy(
    options: &PasswordOptions,
    fill: impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<GeneratedPassword> {
    if options.length > MAX_LENGTH {
        return Err(Error::ResourceLimit);
    }
    let enabled = [
        options.uppercase,
        options.lowercase,
        options.digits,
        options.symbols,
    ];
    let class_count = enabled.iter().filter(|&&selected| selected).count();
    if class_count == 0 || options.length < class_count {
        return Err(Error::InvalidConfiguration);
    }

    // The four disjoint ASCII classes contain exactly 94 public characters.
    // Each entry carries its class bit so coverage needs no string allocation.
    let mut alphabet = [(0u8, 0u8); 94];
    let (mut length, mut required) = (0, 0u8);
    for (index, class) in CLASSES.iter().enumerate() {
        if enabled[index] {
            let bit = 1u8 << index;
            required |= bit;
            for &byte in *class {
                alphabet[length] = (byte, bit);
                length += 1;
            }
        }
    }
    let mut random = RandomBytes {
        fill,
        bytes: Zeroizing::new([0u8; 64]),
        position: 64,
    };
    let mut candidate = Zeroizing::new(String::new());
    candidate
        .try_reserve_exact(options.length)
        .map_err(|_| Error::ResourceLimit)?;
    for _ in 0..MAX_CANDIDATES {
        // Wipe rejected candidates before filling the buffer again.
        candidate.zeroize();
        let mut present = 0u8;
        for _ in 0..options.length {
            let (byte, bit) = alphabet[random.index(length)?];
            candidate.push(char::from(byte));
            present |= bit;
        }
        if present == required {
            return Ok(GeneratedPassword(candidate));
        }
    }
    Err(Error::ResourceLimit)
}

struct RandomBytes<F> {
    fill: F,
    bytes: Zeroizing<[u8; 64]>,
    position: usize,
}
impl<F: FnMut(&mut [u8]) -> Result<()>> RandomBytes<F> {
    fn byte(&mut self) -> Result<u8> {
        if self.position == self.bytes.len() {
            self.bytes.zeroize();
            (self.fill)(self.bytes.as_mut())?;
            self.position = 0;
        }
        let byte = self.bytes[self.position];
        self.bytes[self.position] = 0;
        self.position += 1;
        Ok(byte)
    }
    fn index(&mut self, length: usize) -> Result<usize> {
        for _ in 0..MAX_SAMPLE_DRAWS {
            if let Some(index) = index_from_byte(self.byte()?, length) {
                return Ok(index);
            }
        }
        Err(Error::ResourceLimit)
    }
}

fn index_from_byte(byte: u8, length: usize) -> Option<usize> {
    // All callers use a validated nonempty pool of at most 94 characters. Keep
    // only the largest byte prefix whose length is a multiple of the pool size.
    // Each output index then has exactly the same number of preimages.
    let accepted = 256 - 256 % length;
    let value = usize::from(byte);
    (value < accepted).then(|| value % length)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn accepted_bytes_map_equally_to_each_character_without_modulo_bias() {
        for (length, expected_per_character) in [
            (10, 25),
            (26, 9),
            (32, 8),
            (36, 7),
            (52, 4),
            (62, 4),
            (94, 2),
        ] {
            let mut counts = vec![0; length];
            for byte in 0..=u8::MAX {
                if let Some(index) = index_from_byte(byte, length) {
                    counts[index] += 1;
                }
            }
            assert!(counts.iter().all(|&count| count == expected_per_character));
        }
        assert_eq!(index_from_byte(187, 94), Some(93));
        assert_eq!(index_from_byte(188, 94), None);
        assert_eq!(index_from_byte(255, 94), None);
    }

    #[test]
    fn candidate_missing_a_selected_class_is_discarded_in_full() {
        let password = generate_with_entropy(
            &PasswordOptions {
                length: 4,
                ..Default::default()
            },
            |output| {
                output.fill(0); // First candidate is AAAA, and must be discarded.
                output[4..8].copy_from_slice(&[0, 26, 52, 62]); // Next is Aa0!.
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(password.expose(), "Aa0!");
        assert_eq!(format!("{password:?}"), "GeneratedPassword([REDACTED])");
    }

    #[test]
    fn entropy_failure_after_partial_generation_returns_no_password() {
        let mut calls = 0;
        let result = generate_with_entropy(
            &PasswordOptions {
                length: 100,
                uppercase: false,
                lowercase: false,
                digits: true,
                symbols: false,
            },
            |output| {
                calls += 1;
                if calls == 1 {
                    output.fill(0);
                    Ok(())
                } else {
                    Err(Error::EntropyFailed)
                }
            },
        );
        assert!(matches!(result, Err(Error::EntropyFailed)));
    }

    #[test]
    fn invalid_configuration_does_not_request_entropy() {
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
            let result =
                generate_with_entropy(&options, |_| panic!("invalid request consumed entropy"));
            assert!(matches!(result, Err(Error::InvalidConfiguration)));
        }
        assert!(matches!(
            generate_with_entropy(
                &PasswordOptions {
                    length: usize::MAX,
                    ..Default::default()
                },
                |_| panic!("oversized request consumed entropy")
            ),
            Err(Error::ResourceLimit)
        ));
    }

    #[test]
    fn repeated_sampling_or_candidate_rejection_is_bounded() {
        let rejected_bytes = generate_with_entropy(&PasswordOptions::default(), |output| {
            output.fill(255);
            Ok(())
        });
        assert!(matches!(rejected_bytes, Err(Error::ResourceLimit)));
        let missing_classes = generate_with_entropy(
            &PasswordOptions {
                length: 4,
                ..Default::default()
            },
            |output| {
                output.fill(0);
                Ok(())
            },
        );
        assert!(matches!(missing_classes, Err(Error::ResourceLimit)));
    }

    #[test]
    fn symbols_cover_exactly_ascii_punctuation_without_spaces_or_controls() {
        // Thirty-two byte indexes select every entry in the symbol-only pool.
        let password = generate_with_entropy(
            &PasswordOptions {
                length: 32,
                uppercase: false,
                lowercase: false,
                digits: false,
                symbols: true,
            },
            |output| {
                for (i, byte) in output.iter_mut().enumerate() {
                    *byte = i as u8;
                }
                Ok(())
            },
        )
        .unwrap();
        let mut actual = password.expose().as_bytes().to_vec();
        actual.sort_unstable();
        let expected: Vec<u8> = (0..=127u8).filter(u8::is_ascii_punctuation).collect();
        assert_eq!(actual, expected);
    }
}
